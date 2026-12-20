use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tokio::task::JoinSet;

use crate::domain::RequestId;
use crate::proxy::admission::{AdmissionControl, AdmissionPermit};
use crate::proxy::error::GatewayError;
use crate::proxy::gateway::{Exchange, Session, boxed, error_response};
use crate::telemetry::Metrics;

pub mod admin;
pub mod auth;
pub mod config;
pub mod credential_debug;
pub mod credentials;
pub mod crypto;
pub mod debug_chat;
pub mod diagnostics;
pub mod domain;
pub mod events;
pub mod local_state;
pub mod logging;
pub mod model_rewrite;
pub mod persistence;
pub mod provider_models;
pub mod providers;
pub mod proxy;
pub mod routing;
pub mod telemetry;

pub type ResponseBody = Full<Bytes>;
#[derive(Clone, Copy, Debug)]
pub struct ConnectionSettings {
    pub capacity: usize,
    pub buffer_bytes: usize,
    pub header_timeout: Duration,
    pub idle_timeout: Duration,
}
impl Default for ConnectionSettings {
    fn default() -> Self {
        Self {
            capacity: 128,
            buffer_bytes: 65536,
            header_timeout: Duration::from_secs(10),
            idle_timeout: Duration::from_secs(60),
        }
    }
}
impl ConnectionSettings {
    pub fn data(config: &config::Config) -> Self {
        Self {
            capacity: config.data_max_connections(),
            buffer_bytes: config.http_buffer_bytes(),
            header_timeout: config.downstream_header_timeout(),
            idle_timeout: config.stream_idle_timeout(),
        }
    }
    pub fn control(config: &config::Config) -> Self {
        Self {
            capacity: config.admin_max_connections(),
            ..Self::data(config)
        }
    }
}

/// Applies all registered schema migrations before either listening socket is bound.
pub trait MigrationRunner: Send + Sync {
    fn run(&self) -> impl Future<Output = io::Result<()>> + Send;
}

/// Authenticates requests entering the data-plane route tree.
pub trait DataPlaneAuthenticator: Send + Sync + 'static {
    fn authenticate(&self, request: &Request<Incoming>) -> bool;
}

/// Serves admitted requests and returns any connection-owned upgraded session.
pub trait DataPlaneService: Send + Sync + 'static {
    fn connection_settings(&self) -> ConnectionSettings {
        ConnectionSettings::default()
    }
    fn serve(
        &self,
        request: Request<Incoming>,
        peer: SocketAddr,
        permit: AdmissionPermit,
        id: RequestId,
        metrics: Metrics,
    ) -> impl Future<Output = Exchange> + Send;
}

impl<T: DataPlaneAuthenticator> DataPlaneService for T {
    async fn serve(
        &self,
        request: Request<Incoming>,
        _peer: SocketAddr,
        _permit: AdmissionPermit,
        id: RequestId,
        metrics: Metrics,
    ) -> Exchange {
        let error = if self.authenticate(&request) {
            GatewayError::UnsupportedRoute
        } else {
            GatewayError::InvalidGatewayCredential
        };
        metrics.record_failure(error.category());
        (error_response(error, &id), None)
    }
}

/// Authenticates requests entering the control-plane route tree.
pub trait ControlPlaneAuthenticator: Send + Sync + 'static {
    fn authenticate(&self, request: &Request<Incoming>) -> bool;
}

/// Serves one request on the isolated administration plane.
pub trait ControlPlaneService: Send + Sync + 'static {
    fn connection_settings(&self) -> ConnectionSettings {
        ConnectionSettings::default()
    }
    fn serve(
        &self,
        request: Request<Incoming>,
        metrics: Metrics,
    ) -> impl Future<Output = Response<ResponseBody>> + Send;
}

pub struct AuthenticatedControl<C>(C);

impl<C> ControlPlaneService for AuthenticatedControl<C>
where
    C: ControlPlaneAuthenticator,
{
    async fn serve(&self, request: Request<Incoming>, metrics: Metrics) -> Response<ResponseBody> {
        control_route(request, &self.0, metrics).await
    }
}

/// Both listeners, the service bound to each plane, and the drain budget.
///
/// Schema migration, key recovery, and account bootstrap stay with the caller
/// when that work must observe the migrated schema before this value exists.
/// [`Planes::start`] runs migrations itself for a caller whose only preparation
/// is the schema, and it does that before either socket is bound and before a
/// health probe is started.
pub struct Planes<D, C> {
    data_address: SocketAddr,
    control_address: SocketAddr,
    data: D,
    control: C,
    admission: AdmissionControl,
    metrics: Metrics,
    drain_timeout: Duration,
    health: Option<crate::providers::health::HealthProber>,
}

/// The request-log bus, the worker that drains it, and how long that drain may take.
pub struct RequestLogs<L> {
    pub events: crate::events::EventBus,
    pub worker: crate::logging::LogWriter<L>,
    pub flush_timeout: Duration,
}

/// Satisfies the log-store bound on the path that has no request-log worker.
struct NoRequestLog;

impl crate::logging::LogStore for NoRequestLog {
    async fn write_batch(
        &self,
        _events: &[crate::logging::LogEvent],
    ) -> Result<(), crate::persistence::RepositoryError> {
        Ok(())
    }
}

impl<D, C> Planes<D, C> {
    pub fn new(
        data_address: SocketAddr,
        control_address: SocketAddr,
        data: D,
        control: C,
        admission: AdmissionControl,
        drain_timeout: Duration,
    ) -> Self {
        Self {
            data_address,
            control_address,
            data,
            control,
            admission,
            metrics: Metrics::default(),
            drain_timeout,
            health: None,
        }
    }

    pub fn with_metrics(mut self, metrics: Metrics) -> Self {
        self.metrics = metrics;
        self
    }

    pub fn with_health(mut self, health: crate::providers::health::HealthProber) -> Self {
        self.health = Some(health);
        self
    }
}

impl<D, A> Planes<D, AuthenticatedControl<A>>
where
    A: ControlPlaneAuthenticator,
{
    /// A control plane that serves health, a session gate, and the exposition.
    pub fn session_gated(
        data_address: SocketAddr,
        control_address: SocketAddr,
        data: D,
        control: A,
        admission: AdmissionControl,
        drain_timeout: Duration,
    ) -> Self {
        Self::new(
            data_address,
            control_address,
            data,
            AuthenticatedControl(control),
            admission,
            drain_timeout,
        )
    }
}

impl<D, C> Planes<D, C>
where
    D: DataPlaneService,
    C: ControlPlaneService,
{
    /// Binds both listeners and serves until `shutdown` has drained.
    pub async fn bind<S>(self, shutdown: S) -> io::Result<BoundPlanes>
    where
        S: Future<Output = io::Result<()>>,
    {
        finish::<D, C, S, NoRequestLog>(self, shutdown, None).await
    }

    /// [`bind`](Self::bind), with the request-log worker stopped after the drain.
    pub async fn bind_with<S, L>(self, shutdown: S, logs: RequestLogs<L>) -> io::Result<BoundPlanes>
    where
        S: Future<Output = io::Result<()>>,
        L: crate::logging::LogStore,
    {
        finish(self, shutdown, Some(logs)).await
    }

    /// Runs `migrations` to completion, then [`bind`](Self::bind).
    pub async fn start<M, S>(self, migrations: M, shutdown: S) -> io::Result<BoundPlanes>
    where
        M: MigrationRunner,
        S: Future<Output = io::Result<()>>,
    {
        migrations.run().await?;
        self.bind(shutdown).await
    }

    /// Runs `migrations` to completion, then [`bind_with`](Self::bind_with).
    pub async fn start_with<M, S, L>(
        self,
        migrations: M,
        shutdown: S,
        logs: RequestLogs<L>,
    ) -> io::Result<BoundPlanes>
    where
        M: MigrationRunner,
        S: Future<Output = io::Result<()>>,
        L: crate::logging::LogStore,
    {
        migrations.run().await?;
        self.bind_with(shutdown, logs).await
    }
}

/// Serves both planes, then stops the probe and flushes the request log.
///
/// The probe is told to stop when shutdown resolves, so it issues nothing new
/// while connections drain. The log writer is flushed next, and the probe is
/// joined after that with the same bound. A task that outlasts the bound is
/// aborted. A probe holds nothing the log writer reads, so the flush is not
/// delayed by a probe that is still in flight.
async fn finish<D, C, S, L>(
    mut planes: Planes<D, C>,
    shutdown: S,
    logs: Option<RequestLogs<L>>,
) -> io::Result<BoundPlanes>
where
    D: DataPlaneService,
    C: ControlPlaneService,
    S: Future<Output = io::Result<()>>,
    L: crate::logging::LogStore,
{
    let drain_timeout = planes.drain_timeout;
    let health = planes.health.take();
    let flush_timeout = logs.as_ref().map(|logs| logs.flush_timeout);
    let (stop, stopped) = watch::channel(false);
    let prober_task = health.map(|health| tokio::spawn(Arc::new(health).run(stopped)));

    let (events, worker_task) = match logs {
        Some(RequestLogs { events, worker, .. }) => {
            (Some(events), Some(tokio::spawn(worker.run())))
        }
        None => (None, None),
    };

    let result = listen(planes, async {
        let result = shutdown.await;
        let _ = stop.send(true);
        result
    })
    .await;

    // Dropping the bus closes the worker after every connection task has
    // finished. An aborted worker records what it did not persist on its own
    // subscriber counters; nothing synthesizes a completion event.
    drop(events);
    if let Some(mut worker_task) = worker_task {
        let timeout = flush_timeout.expect("a request-log worker has a flush timeout");
        if tokio::time::timeout(timeout, &mut worker_task)
            .await
            .is_err()
        {
            worker_task.abort();
            let _ = worker_task.await;
        }
    }
    if let Some(mut prober_task) = prober_task {
        let _ = stop.send(true);
        let timeout = flush_timeout.unwrap_or(drain_timeout);
        if tokio::time::timeout(timeout, &mut prober_task)
            .await
            .is_err()
        {
            prober_task.abort();
            let _ = prober_task.await;
        }
    }
    result
}

async fn listen<D, C, S>(planes: Planes<D, C>, shutdown: S) -> io::Result<BoundPlanes>
where
    D: DataPlaneService,
    C: ControlPlaneService,
    S: Future<Output = io::Result<()>>,
{
    let data_listener = TcpListener::bind(planes.data_address).await?;
    let control_listener = TcpListener::bind(planes.control_address).await?;
    let bound = BoundPlanes {
        data: data_listener.local_addr()?,
        control: control_listener.local_addr()?,
    };

    serve(
        data_listener,
        control_listener,
        Arc::new(planes.data),
        Arc::new(planes.control),
        Arc::new(planes.admission),
        planes.metrics,
        shutdown,
        planes.drain_timeout,
    )
    .await?;
    Ok(bound)
}

/// Closed authentication used until the corresponding credential verifier is installed.
#[derive(Clone, Copy, Debug, Default)]
pub struct RejectAll;

impl DataPlaneAuthenticator for RejectAll {
    fn authenticate(&self, _request: &Request<Incoming>) -> bool {
        false
    }
}

impl ControlPlaneAuthenticator for RejectAll {
    fn authenticate(&self, _request: &Request<Incoming>) -> bool {
        false
    }
}

#[derive(Debug)]
pub struct BoundPlanes {
    pub data: SocketAddr,
    pub control: SocketAddr,
}

/// Completes when the process should enter graceful shutdown.
///
/// Unix deployments treat SIGINT and SIGTERM as the same stop request, so
/// interactive interrupt and orchestrated termination share drain and flush.
/// Other platforms wait for the interactive interrupt equivalent.
pub async fn wait_for_shutdown_signal() -> io::Result<()> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut interrupt = signal(SignalKind::interrupt())?;
        let mut terminate = signal(SignalKind::terminate())?;
        tokio::select! {
            _ = interrupt.recv() => {}
            _ = terminate.recv() => {}
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        tokio::signal::ctrl_c().await
    }
}

#[allow(clippy::too_many_arguments)]
async fn serve<D, C, S>(
    data_listener: TcpListener,
    control_listener: TcpListener,
    data_authenticator: Arc<D>,
    control_authenticator: Arc<C>,
    admission: Arc<AdmissionControl>,
    metrics: Metrics,
    shutdown: S,
    drain_timeout: Duration,
) -> io::Result<()>
where
    D: DataPlaneService,
    C: ControlPlaneService,
    S: Future<Output = io::Result<()>>,
{
    let mut connections = JoinSet::new();
    let (stop_connections, stop_receiver) = watch::channel(false);
    let data_permits = Arc::new(Semaphore::new(
        data_authenticator.connection_settings().capacity,
    ));
    let control_permits = Arc::new(Semaphore::new(
        control_authenticator.connection_settings().capacity,
    ));
    tokio::pin!(shutdown);

    let shutdown_result = loop {
        tokio::select! {
            result = &mut shutdown => break result,
            result = data_listener.accept() => {
                let (stream, _) = result?;
                let Ok(permit) = Arc::clone(&data_permits).try_acquire_owned() else {
                    drop(stream);
                    continue;
                };
                spawn_data_connection(
                    &mut connections,
                    stream,
                    Arc::clone(&data_authenticator),
                    Arc::clone(&admission),
                    metrics.clone(),
                    stop_receiver.clone(),
                    permit,
                );
            }
            result = control_listener.accept() => {
                let (stream, _) = result?;
                let Ok(permit) = Arc::clone(&control_permits).try_acquire_owned() else {
                    drop(stream);
                    continue;
                };
                spawn_control_connection(
                    &mut connections,
                    stream,
                    Arc::clone(&control_authenticator),
                    metrics.clone(),
                    stop_receiver.clone(),
                    permit,
                );
            }
            Some(_) = connections.join_next(), if !connections.is_empty() => {}
        }
    };

    drop(data_listener);
    drop(control_listener);
    let _ = stop_connections.send(true);

    if tokio::time::timeout(drain_timeout, async {
        while connections.join_next().await.is_some() {}
    })
    .await
    .is_err()
    {
        connections.abort_all();
        while connections.join_next().await.is_some() {}
    }

    shutdown_result
}

fn spawn_data_connection<D>(
    connections: &mut JoinSet<()>,
    stream: TcpStream,
    authenticator: Arc<D>,
    admission: Arc<AdmissionControl>,
    metrics: Metrics,
    mut stop: watch::Receiver<bool>,
    permit: OwnedSemaphorePermit,
) where
    D: DataPlaneService,
{
    connections.spawn(async move {
        let _permit = permit;
        let peer = match stream.peer_addr() {
            Ok(peer) => peer,
            Err(_) => return,
        };
        let session: Arc<std::sync::Mutex<Option<Session>>> = Arc::default();
        let session_slot = session.clone();
        let settings = authenticator.connection_settings();
        let mut builder = http1::Builder::new();
        builder
            .timer(hyper_util::rt::TokioTimer::new())
            .header_read_timeout(settings.header_timeout)
            .max_buf_size(settings.buffer_bytes.max(8192));
        let connection = builder
            .serve_connection(
                TokioIo::new(crate::proxy::transport::BoundedIo::new(
                    stream,
                    settings.buffer_bytes,
                    settings.idle_timeout,
                )),
                service_fn(move |request| {
                    let authenticator = authenticator.clone();
                    let admission = admission.clone();
                    let metrics = metrics.clone();
                    let session_slot = session_slot.clone();
                    async move {
                        let (response, relay) =
                            data_route(request, authenticator, admission, metrics, peer).await;
                        if let Some(relay) = relay {
                            *session_slot.lock().expect("session lock") = Some(relay);
                        }
                        Ok::<_, hyper::Error>(response)
                    }
                }),
            )
            .with_upgrades();
        tokio::pin!(connection);
        tokio::select! {
            _ = &mut connection => {}
            _ = stop.changed() => {
                connection.as_mut().graceful_shutdown();
                let _ = connection.await;
            }
        }
        let relay = session.lock().expect("session lock").take();
        if let Some(relay) = relay {
            relay.await;
        }
    });
}

fn spawn_control_connection<C>(
    connections: &mut JoinSet<()>,
    stream: TcpStream,
    authenticator: Arc<C>,
    metrics: Metrics,
    mut stop: watch::Receiver<bool>,
    permit: OwnedSemaphorePermit,
) where
    C: ControlPlaneService,
{
    connections.spawn(async move {
        let _permit = permit;
        let settings = authenticator.connection_settings();
        let mut builder = http1::Builder::new();
        builder
            .timer(hyper_util::rt::TokioTimer::new())
            .header_read_timeout(settings.header_timeout)
            .max_buf_size(settings.buffer_bytes.max(8192));
        let connection = builder.serve_connection(
            TokioIo::new(crate::proxy::transport::BoundedIo::new(
                stream,
                settings.buffer_bytes,
                settings.idle_timeout,
            )),
            service_fn(move |request| {
                let authenticator = Arc::clone(&authenticator);
                let metrics = metrics.clone();
                async move { Ok::<_, hyper::Error>(authenticator.serve(request, metrics).await) }
            }),
        );
        tokio::pin!(connection);
        tokio::select! {
            _ = &mut connection => {}
            _ = stop.changed() => {
                connection.as_mut().graceful_shutdown();
                let _ = connection.await;
            }
        }
    });
}

/// Routes one data-plane request.
///
/// Admission precedes authentication so an overloaded gateway performs no
/// credential lookup and never queues work. The permit is held for the whole
/// request and released on every exit path, including cancellation.
async fn data_route<D>(
    request: Request<Incoming>,
    authenticator: Arc<D>,
    admission: Arc<AdmissionControl>,
    metrics: Metrics,
    peer: SocketAddr,
) -> Exchange
where
    D: DataPlaneService,
{
    if is_health_request(&request) {
        return (
            text_response(StatusCode::OK, "data plane ok\n").map(boxed),
            None,
        );
    }
    let id = RequestId::generate();
    let permit = match admission.try_admit() {
        Ok(permit) => permit,
        Err(error) => return (error_response(error, &id), None),
    };
    authenticator
        .serve(request, peer, permit, id, metrics)
        .await
}

async fn control_route<C>(
    request: Request<Incoming>,
    authenticator: &C,
    metrics: Metrics,
) -> Response<ResponseBody>
where
    C: ControlPlaneAuthenticator,
{
    if is_health_request(&request) {
        return text_response(StatusCode::OK, "control plane ok\n");
    }
    if !authenticator.authenticate(&request) {
        return text_response(StatusCode::UNAUTHORIZED, "unauthorized\n");
    }
    if request.method() == Method::GET && request.uri().path() == "/metrics" {
        return metrics_response(&metrics);
    }
    text_response(StatusCode::NOT_FOUND, "not found\n")
}

fn metrics_response(metrics: &Metrics) -> Response<ResponseBody> {
    Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "text/plain; version=0.0.4; charset=utf-8")
        .body(Full::new(Bytes::from(metrics.render())))
        .expect("the metrics response is valid")
}

fn is_health_request(request: &Request<Incoming>) -> bool {
    request.method() == Method::GET && request.uri().path() == "/healthz"
}

fn text_response(status: StatusCode, body: &'static str) -> Response<ResponseBody> {
    Response::builder()
        .status(status)
        .header("content-type", "text/plain; charset=utf-8")
        .body(Full::new(Bytes::from_static(body.as_bytes())))
        .expect("static response is valid")
}
