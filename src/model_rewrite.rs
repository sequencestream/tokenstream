//! Resolves the caller-facing model name after the provider is already selected.
//!
//! The proxy core does not depend on this module. A request body is scanned
//! through a bounded prefix for a single top-level JSON string named `model`.
//! Only the credential's custom model names are accepted; each is replaced by
//! the selected provider's upstream model. A JSON object without a `model`
//! receives the credential's default custom model. An empty body passes
//! through, and every other body is refused. The scan tracks strings and
//! nesting. It does not validate the rest of the payload. The unread remainder
//! of an HTTP body streams through unchanged.
//!
//! A WebSocket client message is checked only when it carries a top-level
//! `model`; a message without one is forwarded unchanged.

use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use http_body_util::BodyExt;
use hyper::HeaderMap;
use hyper::body::{Body, Frame, SizeHint};

use crate::domain::{ModelLookup, ModelRewriteFailure, ModelTable};

/// How many leading body bytes the HTTP rewrite will scan.
///
/// The bound is what keeps a request from buffering an entire payload. A body
/// whose top-level `model` cannot be found within this prefix is refused.
pub const MODEL_PREFIX_LIMIT: usize = 64 * 1024;

/// A failure while preparing a body for the proxy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PrepareError {
    /// The model field cannot be forwarded as it is.
    Rewrite(ModelRewriteFailure),
    /// The prefix could not be read.
    Read,
}

/// A request body after the model decision, ready for the proxy to stream.
///
/// `Original` is the untouched downstream body, used when nothing was read.
/// `Prefixed` replays the bytes the adapter already had to read, then the
/// unread remainder.
pub struct RewrittenBody<B> {
    state: BodyState<B>,
    length_changed: bool,
}

enum BodyState<B> {
    Original(B),
    Prefixed {
        pending: std::collections::VecDeque<Bytes>,
        rest: B,
        trailers: Option<HeaderMap>,
    },
}

impl<B> RewrittenBody<B> {
    fn original(body: B) -> Self {
        Self {
            state: BodyState::Original(body),
            length_changed: false,
        }
    }

    /// Whether the replacement changed the number of body bytes.
    ///
    /// The caller drops the client's content length when this is true, because
    /// that length no longer describes the bytes the upstream will receive.
    pub fn length_changed(&self) -> bool {
        self.length_changed
    }
}

impl<B> Body for RewrittenBody<B>
where
    B: Body<Data = Bytes> + Unpin,
{
    type Data = Bytes;
    type Error = B::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        match &mut this.state {
            BodyState::Original(body) => Pin::new(body).poll_frame(context),
            BodyState::Prefixed {
                pending,
                rest,
                trailers,
            } => {
                if let Some(chunk) = pending.pop_front()
                    && !chunk.is_empty()
                {
                    return Poll::Ready(Some(Ok(Frame::data(chunk))));
                }
                if !rest.is_end_stream() {
                    return Pin::new(rest).poll_frame(context);
                }
                match Pin::new(rest).poll_frame(context) {
                    Poll::Ready(None) => {
                        if let Some(trailers) = trailers.take() {
                            Poll::Ready(Some(Ok(Frame::trailers(trailers))))
                        } else {
                            Poll::Ready(None)
                        }
                    }
                    other => other,
                }
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        match &self.state {
            BodyState::Original(body) => body.is_end_stream(),
            BodyState::Prefixed {
                pending,
                rest,
                trailers,
            } => pending.is_empty() && rest.is_end_stream() && trailers.is_none(),
        }
    }

    fn size_hint(&self) -> SizeHint {
        match &self.state {
            BodyState::Original(body) => body.size_hint(),
            BodyState::Prefixed { pending, rest, .. } => {
                let extra = pending.iter().map(|chunk| chunk.len() as u64).sum();
                add_len(rest.size_hint(), extra)
            }
        }
    }
}

fn add_len(hint: SizeHint, extra: u64) -> SizeHint {
    let mut combined = SizeHint::new();
    combined.set_lower(hint.lower().saturating_add(extra));
    if let Some(upper) = hint.upper() {
        combined.set_upper(upper.saturating_add(extra));
    }
    combined
}

/// Rewrites a complete client text message.
///
/// `Ok(None)` means the message is forwarded unchanged. `Ok(Some)` is the
/// replacement. A message without a top-level `model` is forwarded unchanged,
/// and a model is never injected. A message longer than the HTTP prefix is
/// scanned only through that prefix; when no model decision is reached there,
/// the message is refused because a later `model` would escape the allowlist.
pub fn rewrite_text(table: &ModelTable, text: &str) -> Result<Option<String>, ModelRewriteFailure> {
    let bytes = text.as_bytes();
    let truncated = bytes.len() > MODEL_PREFIX_LIMIT;
    let (head, tail) = if truncated {
        bytes.split_at(MODEL_PREFIX_LIMIT)
    } else {
        (bytes, &[][..])
    };
    let decision =
        decide(head, table, Mode::Message { truncated }, true)?.unwrap_or(Decision::Passthrough);
    match decision {
        Decision::Passthrough => Ok(None),
        Decision::Replace(mut replaced) => {
            replaced.extend_from_slice(tail);
            let rewritten =
                String::from_utf8(replaced).map_err(|_| ModelRewriteFailure::Invalid)?;
            if rewritten == text {
                Ok(None)
            } else {
                Ok(Some(rewritten))
            }
        }
    }
}

/// Reads at most [`MODEL_PREFIX_LIMIT`] bytes and decides the rewrite.
///
/// Reading stops as soon as the prefix decides the outcome. An empty body is
/// returned without change.
pub async fn prepare<B>(table: &ModelTable, mut body: B) -> Result<RewrittenBody<B>, PrepareError>
where
    B: Body<Data = Bytes> + Unpin,
{
    let mut buffered = Vec::new();
    let mut overflow = Bytes::new();
    let mut trailers = None;
    loop {
        // `None` means the prefix is undecided, not that the body failed. A
        // body failure is the `frame()` error below.
        match decide(&buffered, table, Mode::Request, false) {
            Ok(Some(decision)) => {
                return Ok(apply(body, buffered, overflow, trailers, decision));
            }
            Ok(None) => {}
            Err(error) => return Err(PrepareError::Rewrite(error)),
        }
        if buffered.len() >= MODEL_PREFIX_LIMIT {
            break;
        }
        match body.frame().await {
            None => break,
            Some(Err(_)) => return Err(PrepareError::Read),
            Some(Ok(frame)) => match frame.into_data() {
                Ok(data) if data.is_empty() => {}
                Ok(data) => {
                    let room = MODEL_PREFIX_LIMIT - buffered.len();
                    if data.len() > room {
                        buffered.extend_from_slice(&data[..room]);
                        overflow = data.slice(room..);
                        break;
                    }
                    buffered.extend_from_slice(&data);
                }
                Err(frame) => {
                    if let Ok(headers) = frame.into_trailers() {
                        trailers = Some(headers);
                    }
                    break;
                }
            },
        }
    }

    let decision = decide(&buffered, table, Mode::Request, true)
        .map_err(PrepareError::Rewrite)?
        .unwrap_or(Decision::Passthrough);
    Ok(apply(body, buffered, overflow, trailers, decision))
}

fn apply<B>(
    body: B,
    buffered: Vec<u8>,
    overflow: Bytes,
    trailers: Option<HeaderMap>,
    decision: Decision,
) -> RewrittenBody<B> {
    match decision {
        Decision::Passthrough => finish(body, Bytes::from(buffered), overflow, trailers, false),
        Decision::Replace(replaced) => {
            let changed = replaced.len() != buffered.len();
            finish(body, Bytes::from(replaced), overflow, trailers, changed)
        }
    }
}

fn finish<B>(
    body: B,
    prefix: Bytes,
    overflow: Bytes,
    trailers: Option<HeaderMap>,
    length_changed: bool,
) -> RewrittenBody<B> {
    if prefix.is_empty() && overflow.is_empty() && trailers.is_none() {
        return RewrittenBody::original(body);
    }
    let mut pending = std::collections::VecDeque::new();
    if !prefix.is_empty() {
        pending.push_back(prefix);
    }
    if !overflow.is_empty() {
        pending.push_back(overflow);
    }
    RewrittenBody {
        state: BodyState::Prefixed {
            pending,
            rest: body,
            trailers,
        },
        length_changed,
    }
}

enum Decision {
    Passthrough,
    Replace(Vec<u8>),
}

/// What is being scanned, which decides how a payload without a model is treated.
#[derive(Clone, Copy)]
enum Mode {
    /// An HTTP request body: a JSON object without a model receives the
    /// default, and anything other than an empty body or a JSON object is
    /// refused.
    Request,
    /// A WebSocket client message: only a top-level model is checked.
    /// `truncated` means the scanned bytes are a prefix of a longer message.
    Message { truncated: bool },
}

/// Decides the rewrite from the bytes read so far.
///
/// `Ok(None)` means a later byte could still change the outcome; it is only
/// returned while `finished` is false.
fn decide(
    bytes: &[u8],
    table: &ModelTable,
    mode: Mode,
    finished: bool,
) -> Result<Option<Decision>, ModelRewriteFailure> {
    let mut scan = Scan::new(bytes, table);
    let halt = scan.walk();
    let settled = match halt {
        Halt::Reject(error) => return Err(error),
        Halt::NeedMore { .. } if !finished => return Ok(None),
        Halt::NeedMore { inside_model: true } => return Err(ModelRewriteFailure::Invalid),
        other => other,
    };
    if let Some(hit) = &scan.hit {
        return Ok(Some(Decision::Replace(splice(bytes, hit))));
    }
    let decision = match (mode, settled) {
        (Mode::Request, Halt::Closed { open, empty }) => {
            Decision::Replace(splice(bytes, &injection(table, open, empty)?))
        }
        (Mode::Request, Halt::NotObject) => return Err(ModelRewriteFailure::NotAllowed),
        (Mode::Request, Halt::Malformed) => return Err(ModelRewriteFailure::Invalid),
        (Mode::Request, _) if bytes.iter().all(u8::is_ascii_whitespace) => Decision::Passthrough,
        (Mode::Request, _) => return Err(ModelRewriteFailure::Invalid),
        (Mode::Message { truncated: true }, Halt::NeedMore { .. }) => {
            return Err(ModelRewriteFailure::Invalid);
        }
        (Mode::Message { .. }, _) => Decision::Passthrough,
    };
    Ok(Some(decision))
}

/// The default model inserted as the first member of an object without one.
fn injection(
    table: &ModelTable,
    open: usize,
    empty: bool,
) -> Result<Replacement, ModelRewriteFailure> {
    let upstream = match table.default_model() {
        ModelLookup::Upstream(upstream) => upstream,
        ModelLookup::Unavailable => return Err(ModelRewriteFailure::Unavailable),
        ModelLookup::NotAllowed => return Err(ModelRewriteFailure::NotAllowed),
    };
    let mut text = b"\"model\":".to_vec();
    text.extend_from_slice(quote(upstream).as_bytes());
    if !empty {
        text.push(b',');
    }
    Ok(Replacement {
        start: open + 1,
        end: open + 1,
        text,
    })
}

struct Replacement {
    start: usize,
    end: usize,
    text: Vec<u8>,
}

fn quote(value: &str) -> String {
    serde_json::to_string(value).expect("a Rust string is always a JSON string")
}

fn splice(bytes: &[u8], replacement: &Replacement) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        bytes.len() - (replacement.end - replacement.start) + replacement.text.len(),
    );
    out.extend_from_slice(&bytes[..replacement.start]);
    out.extend_from_slice(&replacement.text);
    out.extend_from_slice(&bytes[replacement.end..]);
    out
}

struct Scan<'a> {
    input: &'a [u8],
    index: usize,
    table: &'a ModelTable,
    model_seen: bool,
    hit: Option<Replacement>,
}

enum Halt {
    /// The first significant byte does not open a JSON object.
    NotObject,
    /// The top-level object broke structurally before it closed.
    Malformed,
    /// The top-level object opened at `open` closed; `empty` when it had no member.
    Closed {
        open: usize,
        empty: bool,
    },
    /// The bytes ended before the scan could settle.
    NeedMore {
        inside_model: bool,
    },
    Reject(ModelRewriteFailure),
}

enum Stop {
    NeedMore,
    Invalid,
}

enum Skip {
    Done,
    NeedMore,
    Confused,
}

const NEED_MORE: Halt = Halt::NeedMore {
    inside_model: false,
};

impl<'a> Scan<'a> {
    fn new(input: &'a [u8], table: &'a ModelTable) -> Self {
        Self {
            input,
            index: 0,
            table,
            model_seen: false,
            hit: None,
        }
    }

    fn walk(&mut self) -> Halt {
        if self.skip_ws().is_err() {
            return NEED_MORE;
        }
        if self.peek() != Some(b'{') {
            return Halt::NotObject;
        }
        let open = self.index;
        self.index += 1;
        self.top_object(open)
    }

    /// Reads one top-level object, recording at most one `model` string.
    ///
    /// A second `model`, a `model` whose value is not a string, and a name that
    /// is not a custom model on this provider reject.
    fn top_object(&mut self, open: usize) -> Halt {
        let mut empty = true;
        loop {
            if self.skip_ws().is_err() {
                return NEED_MORE;
            }
            match self.peek() {
                Some(b'}') if empty => {
                    return Halt::Closed { open, empty };
                }
                Some(b'"') => {}
                Some(_) => return Halt::Malformed,
                None => return NEED_MORE,
            }
            let key = match self.decode_string() {
                Ok(key) => key,
                Err(Stop::NeedMore) => return NEED_MORE,
                Err(Stop::Invalid) => return Halt::Malformed,
            };
            empty = false;
            let is_model = key == "model";
            if is_model {
                if self.model_seen {
                    return Halt::Reject(ModelRewriteFailure::Invalid);
                }
                self.model_seen = true;
            }
            if self.skip_ws().is_err() {
                return NEED_MORE;
            }
            if self.peek() != Some(b':') {
                return Halt::Malformed;
            }
            self.index += 1;
            if self.skip_ws().is_err() {
                return NEED_MORE;
            }
            if is_model {
                if self.peek() != Some(b'"') {
                    return Halt::Reject(ModelRewriteFailure::Invalid);
                }
                let start = self.index;
                let decoded = match self.decode_string() {
                    Ok(value) => value,
                    Err(Stop::NeedMore) => return Halt::NeedMore { inside_model: true },
                    Err(Stop::Invalid) => return Halt::Reject(ModelRewriteFailure::Invalid),
                };
                let end = self.index;
                match self.table.lookup(&decoded) {
                    ModelLookup::Upstream(upstream) => {
                        self.hit = Some(Replacement {
                            start,
                            end,
                            text: quote(upstream).into_bytes(),
                        });
                    }
                    ModelLookup::Unavailable => {
                        return Halt::Reject(ModelRewriteFailure::Unavailable);
                    }
                    ModelLookup::NotAllowed => {
                        return Halt::Reject(ModelRewriteFailure::NotAllowed);
                    }
                }
            } else {
                match self.skip_value() {
                    Skip::Done => {}
                    Skip::NeedMore => return NEED_MORE,
                    Skip::Confused => return Halt::Malformed,
                }
            }
            if self.skip_ws().is_err() {
                return NEED_MORE;
            }
            match self.peek() {
                Some(b',') => self.index += 1,
                Some(b'}') => return Halt::Closed { open, empty },
                Some(_) => return Halt::Malformed,
                None => return NEED_MORE,
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.input.get(self.index).copied()
    }

    fn bump(&mut self) -> Result<u8, Stop> {
        let byte = *self.input.get(self.index).ok_or(Stop::NeedMore)?;
        self.index += 1;
        Ok(byte)
    }

    fn bump_raw(&mut self) -> Option<u8> {
        let byte = self.input.get(self.index).copied()?;
        self.index += 1;
        Some(byte)
    }

    fn skip_ws(&mut self) -> Result<(), ()> {
        while self.index < self.input.len() && self.input[self.index].is_ascii_whitespace() {
            self.index += 1;
        }
        if self.index >= self.input.len() {
            Err(())
        } else {
            Ok(())
        }
    }

    fn decode_string(&mut self) -> Result<String, Stop> {
        if self.bump()? != b'"' {
            return Err(Stop::Invalid);
        }
        let mut decoded = String::new();
        loop {
            match self.bump()? {
                b'"' => return Ok(decoded),
                b'\\' => decoded.push(self.decode_escape()?),
                byte if byte < 0x20 => return Err(Stop::Invalid),
                byte if byte < 0x80 => decoded.push(byte as char),
                _ => {
                    self.index -= 1;
                    decoded.push(self.decode_utf8()?);
                }
            }
        }
    }

    fn decode_escape(&mut self) -> Result<char, Stop> {
        match self.bump()? {
            b'"' => Ok('"'),
            b'\\' => Ok('\\'),
            b'/' => Ok('/'),
            b'b' => Ok('\u{0008}'),
            b'f' => Ok('\u{000c}'),
            b'n' => Ok('\n'),
            b'r' => Ok('\r'),
            b't' => Ok('\t'),
            b'u' => self.decode_unicode(),
            _ => Err(Stop::Invalid),
        }
    }

    fn decode_unicode(&mut self) -> Result<char, Stop> {
        let unit = self.hex4()?;
        if (0xD800..=0xDBFF).contains(&unit) {
            if self.bump()? != b'\\' || self.bump()? != b'u' {
                return Err(Stop::Invalid);
            }
            let low = self.hex4()?;
            if !(0xDC00..=0xDFFF).contains(&low) {
                return Err(Stop::Invalid);
            }
            let value = 0x10000 + (((u32::from(unit) - 0xD800) << 10) | (u32::from(low) - 0xDC00));
            return char::from_u32(value).ok_or(Stop::Invalid);
        }
        if (0xDC00..=0xDFFF).contains(&unit) {
            return Err(Stop::Invalid);
        }
        char::from_u32(u32::from(unit)).ok_or(Stop::Invalid)
    }

    fn hex4(&mut self) -> Result<u16, Stop> {
        let mut value = 0u16;
        for _ in 0..4 {
            let digit = match self.bump()? {
                byte @ b'0'..=b'9' => byte - b'0',
                byte @ b'a'..=b'f' => byte - b'a' + 10,
                byte @ b'A'..=b'F' => byte - b'A' + 10,
                _ => return Err(Stop::Invalid),
            };
            value = (value << 4) | u16::from(digit);
        }
        Ok(value)
    }

    fn decode_utf8(&mut self) -> Result<char, Stop> {
        let rest = &self.input[self.index..];
        let first = *rest.first().ok_or(Stop::NeedMore)?;
        let width = if first & 0b1110_0000 == 0b1100_0000 {
            2
        } else if first & 0b1111_0000 == 0b1110_0000 {
            3
        } else if first & 0b1111_1000 == 0b1111_0000 {
            4
        } else {
            return Err(Stop::Invalid);
        };
        if rest.len() < width {
            return Err(Stop::NeedMore);
        }
        let text = std::str::from_utf8(&rest[..width]).map_err(|_| Stop::Invalid)?;
        let ch = text.chars().next().ok_or(Stop::Invalid)?;
        self.index += width;
        Ok(ch)
    }

    fn skip_value(&mut self) -> Skip {
        match self.peek() {
            None => Skip::NeedMore,
            Some(b'"') => self.skip_string(),
            Some(b'{' | b'[') => self.skip_container(),
            Some(b'-' | b'0'..=b'9' | b't' | b'f' | b'n') => self.skip_atom(),
            Some(_) => Skip::Confused,
        }
    }

    fn skip_string(&mut self) -> Skip {
        if self.bump_raw() != Some(b'"') {
            return Skip::Confused;
        }
        loop {
            let Some(byte) = self.bump_raw() else {
                return Skip::NeedMore;
            };
            if byte == b'\\' {
                if self.bump_raw().is_none() {
                    return Skip::NeedMore;
                }
                continue;
            }
            if byte == b'"' {
                return Skip::Done;
            }
        }
    }

    fn skip_container(&mut self) -> Skip {
        if !matches!(self.bump_raw(), Some(b'{' | b'[')) {
            return Skip::Confused;
        }
        let mut depth = 1usize;
        let mut in_string = false;
        let mut escaped = false;
        while depth > 0 {
            let Some(byte) = self.bump_raw() else {
                return Skip::NeedMore;
            };
            if in_string {
                if escaped {
                    escaped = false;
                } else if byte == b'\\' {
                    escaped = true;
                } else if byte == b'"' {
                    in_string = false;
                }
                continue;
            }
            match byte {
                b'"' => in_string = true,
                b'{' | b'[' => depth += 1,
                b'}' | b']' => depth -= 1,
                _ => {}
            }
        }
        Skip::Done
    }

    fn skip_atom(&mut self) -> Skip {
        let start = self.index;
        while self.index < self.input.len() {
            let byte = self.input[self.index];
            if byte.is_ascii_whitespace()
                || matches!(byte, b',' | b'}' | b']' | b'{' | b'[' | b'"' | b':')
            {
                break;
            }
            self.index += 1;
        }
        if self.index == start {
            Skip::Confused
        } else if self.index >= self.input.len() {
            Skip::NeedMore
        } else {
            Skip::Done
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::{BodyExt, Empty, Full};

    fn table() -> ModelTable {
        let mut table = ModelTable::default();
        table.insert("coding".to_owned(), Some("gpt-5.2-codex".to_owned()), true);
        table.insert("writing".to_owned(), None, false);
        table
    }

    async fn prepared(table: &ModelTable, body: &'static [u8]) -> Result<Vec<u8>, PrepareError> {
        let rewritten = prepare(table, Full::new(Bytes::from_static(body))).await?;
        Ok(rewritten.collect().await.expect("body").to_bytes().to_vec())
    }

    #[test]
    fn a_custom_model_replaces_only_the_top_level_model_string() {
        let rewritten = rewrite_text(
            &table(),
            r#"{"input":{"model":"coding"},"model":"coding","n":1}"#,
        )
        .expect("rewrite");
        assert_eq!(
            rewritten.as_deref(),
            Some(r#"{"input":{"model":"coding"},"model":"gpt-5.2-codex","n":1}"#)
        );
    }

    #[test]
    fn a_raw_upstream_name_and_an_unknown_name_are_not_allowed() {
        for body in [
            r#"{"model":"gpt-5.2-codex","messages":[]}"#,
            r#"{"model":"unknown"}"#,
        ] {
            assert_eq!(
                rewrite_text(&table(), body),
                Err(ModelRewriteFailure::NotAllowed)
            );
        }
        assert_eq!(
            rewrite_text(&ModelTable::default(), r#"{"model":"coding"}"#),
            Err(ModelRewriteFailure::NotAllowed)
        );
    }

    #[test]
    fn a_message_without_a_model_passes_through_and_is_never_injected() {
        assert_eq!(
            rewrite_text(&table(), r#"{"messages":[]}"#).expect("missing"),
            None
        );
        assert_eq!(rewrite_text(&table(), "not-json").expect("text"), None);
        assert_eq!(rewrite_text(&table(), "{not-json").expect("broken"), None);
    }

    #[test]
    fn a_custom_model_without_a_target_and_an_ambiguous_model_fail() {
        assert_eq!(
            rewrite_text(&table(), r#"{"model":"writing"}"#),
            Err(ModelRewriteFailure::Unavailable)
        );
        assert_eq!(
            rewrite_text(&table(), r#"{"model":1}"#),
            Err(ModelRewriteFailure::Invalid)
        );
        assert_eq!(
            rewrite_text(&table(), r#"{"model":"coding","model":"coding"}"#),
            Err(ModelRewriteFailure::Invalid)
        );
    }

    #[test]
    fn escapes_are_decoded_for_matching_and_reencoded_for_the_upstream_name() {
        let mut quoted = ModelTable::default();
        quoted.insert("coding".to_owned(), Some("gpt\"5".to_owned()), true);
        let rewritten = rewrite_text(&quoted, r#"{"model":"cod\u0069ng"}"#).expect("escaped name");
        assert_eq!(rewritten.as_deref(), Some(r#"{"model":"gpt\"5"}"#));
    }

    #[test]
    fn a_message_whose_model_cannot_be_found_within_the_prefix_is_refused() {
        let padding = "x".repeat(MODEL_PREFIX_LIMIT);
        let body = format!(r#"{{"pad":"{padding}","model":"coding"}}"#);
        assert_eq!(
            rewrite_text(&table(), &body),
            Err(ModelRewriteFailure::Invalid)
        );
    }

    #[test]
    fn a_completed_model_is_rewritten_when_the_object_runs_past_the_prefix() {
        let padding = "x".repeat(MODEL_PREFIX_LIMIT);
        let body = format!(r#"{{"model":"coding","pad":"{padding}"}}"#);
        let rewritten = rewrite_text(&table(), &body).expect("early model");
        let expected = format!(r#"{{"model":"gpt-5.2-codex","pad":"{padding}"}}"#);
        assert_eq!(rewritten.as_deref(), Some(expected.as_str()));
    }

    #[test]
    fn a_cut_model_string_fails_and_a_found_model_survives_later_breakage() {
        assert_eq!(
            rewrite_text(&table(), r#"{"model":"cod"#),
            Err(ModelRewriteFailure::Invalid)
        );
        let rewritten = rewrite_text(&table(), r#"{"model":"coding",}"#).expect("trailing comma");
        assert_eq!(rewritten.as_deref(), Some(r#"{"model":"gpt-5.2-codex",}"#));
        let nested = rewrite_text(
            &table(),
            r#"{"messages":[{"content":"say \"model\""}],"model":"coding"}"#,
        )
        .expect("messages");
        assert_eq!(
            nested.as_deref(),
            Some(r#"{"messages":[{"content":"say \"model\""}],"model":"gpt-5.2-codex"}"#)
        );
        let escaped_key =
            rewrite_text(&table(), r#"{"mod\u0065l":"coding"}"#).expect("escaped key");
        assert_eq!(
            escaped_key.as_deref(),
            Some(r#"{"mod\u0065l":"gpt-5.2-codex"}"#)
        );
    }

    #[tokio::test]
    async fn an_empty_body_is_not_read_into_a_prefix() {
        let rewritten = prepare(&table(), Empty::<Bytes>::new())
            .await
            .expect("prepare");
        assert!(!rewritten.length_changed());
        assert!(matches!(rewritten.state, BodyState::Original(_)));
    }

    #[tokio::test]
    async fn a_request_without_a_model_receives_the_default_upstream_model() {
        assert_eq!(
            prepared(&table(), br#"{"n":1}"#).await.expect("default"),
            br#"{"model":"gpt-5.2-codex","n":1}"#
        );
        assert_eq!(
            prepared(&table(), br#" { } "#).await.expect("empty object"),
            br#" {"model":"gpt-5.2-codex" } "#
        );
    }

    #[tokio::test]
    async fn a_request_without_a_usable_default_is_refused() {
        let mut unavailable = ModelTable::default();
        unavailable.insert("writing".to_owned(), None, true);
        assert_eq!(
            prepared(&unavailable, br#"{"n":1}"#).await,
            Err(PrepareError::Rewrite(ModelRewriteFailure::Unavailable))
        );
        assert_eq!(
            prepared(&ModelTable::default(), br#"{"n":1}"#).await,
            Err(PrepareError::Rewrite(ModelRewriteFailure::NotAllowed))
        );
    }

    #[tokio::test]
    async fn a_request_that_is_not_one_json_object_is_refused() {
        assert_eq!(
            prepared(&table(), b"not-json").await,
            Err(PrepareError::Rewrite(ModelRewriteFailure::NotAllowed))
        );
        assert_eq!(
            prepared(&table(), br#"[{"model":"coding"}]"#).await,
            Err(PrepareError::Rewrite(ModelRewriteFailure::NotAllowed))
        );
        for malformed in [&br#"{"n":1"#[..], br#"{"n" 1}"#, br#"{"n":1,}"#] {
            assert_eq!(
                prepare(&table(), Full::new(Bytes::from_static(malformed)))
                    .await
                    .err(),
                Some(PrepareError::Rewrite(ModelRewriteFailure::Invalid))
            );
        }
    }

    #[tokio::test]
    async fn a_request_whose_model_lies_past_the_prefix_is_refused() {
        let padding = "x".repeat(MODEL_PREFIX_LIMIT);
        let body = format!(r#"{{"pad":"{padding}","model":"coding"}}"#);
        assert_eq!(
            prepare(&table(), Full::new(Bytes::from(body))).await.err(),
            Some(PrepareError::Rewrite(ModelRewriteFailure::Invalid))
        );
    }

    #[tokio::test]
    async fn a_chunked_body_keeps_the_bytes_after_the_replaced_model() {
        let body = Full::new(Bytes::from_static(
            br#"{"model":"coding","messages":["keep"]}"#,
        ));
        let rewritten = prepare(&table(), body).await.expect("prepare");
        assert!(rewritten.length_changed());
        let collected = rewritten.collect().await.expect("body").to_bytes();
        assert_eq!(
            collected.as_ref(),
            br#"{"model":"gpt-5.2-codex","messages":["keep"]}"#
        );
    }
}
