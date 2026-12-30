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
        pending: [Bytes; 2],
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
                if let Some(chunk) = pending.iter_mut().find(|chunk| !chunk.is_empty()) {
                    return Poll::Ready(Some(Ok(Frame::data(std::mem::take(chunk)))));
                }
                if let Some(headers) = trailers.take() {
                    return Poll::Ready(Some(Ok(Frame::trailers(headers))));
                }
                Pin::new(rest).poll_frame(context)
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
            } => pending.iter().all(Bytes::is_empty) && rest.is_end_stream() && trailers.is_none(),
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
    let head = &bytes[..bytes.len().min(MODEL_PREFIX_LIMIT)];
    let mut scan = Scan::default();
    let halt = scan.walk(head, table);
    match scan.resolve(halt, table, Mode::Message { truncated })? {
        Decision::Passthrough => Ok(None),
        Decision::Replace(hit) => {
            if bytes[hit.start..hit.end] == hit.text {
                return Ok(None);
            }
            String::from_utf8(splice(bytes, &hit))
                .map(Some)
                .map_err(|_| ModelRewriteFailure::Invalid)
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
    let mut scan = Scan::default();
    let mut buffered = Vec::new();
    let mut overflow = Bytes::new();
    let mut trailers = None;
    let halt = loop {
        let Some(frame) = body.frame().await else {
            break Halt::NeedMore;
        };
        let data = match frame.map_err(|_| PrepareError::Read)?.into_data() {
            Ok(data) if data.is_empty() => continue,
            Ok(data) => data,
            Err(frame) => {
                trailers = frame.into_trailers().ok();
                break Halt::NeedMore;
            }
        };
        let take = data.len().min(MODEL_PREFIX_LIMIT - buffered.len());
        buffered.extend_from_slice(&data[..take]);
        let halt = scan.walk(&buffered, table);
        if !matches!(halt, Halt::NeedMore) || buffered.len() == MODEL_PREFIX_LIMIT {
            overflow = data.slice(take..);
            break halt;
        }
    };

    let length_changed = match scan
        .resolve(halt, table, Mode::Request)
        .map_err(PrepareError::Rewrite)?
    {
        Decision::Passthrough if buffered.is_empty() && trailers.is_none() => {
            return Ok(RewrittenBody::original(body));
        }
        Decision::Passthrough => false,
        Decision::Replace(hit) => {
            let old_len = hit.end - hit.start;
            let changed = hit.text.len() != old_len;
            buffered.reserve_exact(hit.text.len().saturating_sub(old_len));
            buffered.splice(hit.start..hit.end, hit.text);
            changed
        }
    };
    Ok(RewrittenBody {
        state: BodyState::Prefixed {
            pending: [Bytes::from(buffered), overflow],
            rest: body,
            trailers,
        },
        length_changed,
    })
}

enum Decision {
    Passthrough,
    Replace(Replacement),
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

/// Offsets refer to the growing prefix, so reallocating it between frames is safe.
#[derive(Default)]
struct Scan {
    index: usize,
    open: usize,
    phase: Phase,
    decoded: String,
    hit: Option<Replacement>,
}

#[derive(Default)]
enum Phase {
    #[default]
    Start,
    Key {
        first: bool,
    },
    KeyString,
    Colon {
        model: bool,
    },
    Value {
        model: bool,
    },
    ModelString {
        start: usize,
    },
    Skipping(IgnoredValue),
    Separator,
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
    NeedMore,
    Reject(ModelRewriteFailure),
}

enum Stop {
    NeedMore,
    Invalid,
}

impl Scan {
    /// Resolve only when the scan stops, at EOF, or at the prefix bound.
    fn resolve(
        self,
        halt: Halt,
        table: &ModelTable,
        mode: Mode,
    ) -> Result<Decision, ModelRewriteFailure> {
        if let Halt::Reject(error) = halt {
            return Err(error);
        }
        if let Some(hit) = self.hit {
            return Ok(Decision::Replace(hit));
        }
        match (mode, halt) {
            (_, Halt::NeedMore) if matches!(self.phase, Phase::ModelString { .. }) => {
                Err(ModelRewriteFailure::Invalid)
            }
            (Mode::Request, Halt::Closed { open, empty }) => {
                injection(table, open, empty).map(Decision::Replace)
            }
            (Mode::Request, Halt::NotObject) => Err(ModelRewriteFailure::NotAllowed),
            (Mode::Request, Halt::NeedMore) if matches!(self.phase, Phase::Start) => {
                Ok(Decision::Passthrough)
            }
            (Mode::Request, _) | (Mode::Message { truncated: true }, Halt::NeedMore) => {
                Err(ModelRewriteFailure::Invalid)
            }
            (Mode::Message { .. }, _) => Ok(Decision::Passthrough),
        }
    }

    /// Resume at the first unread byte. Only a split escape or UTF-8 character
    /// can require rereading bytes, at most one surrogate pair.
    fn walk(&mut self, input: &[u8], table: &ModelTable) -> Halt {
        use Phase::*;
        while let Some(&byte) = input.get(self.index) {
            match &mut self.phase {
                Skipping(value) => {
                    if !value.advance(input, &mut self.index) {
                        break;
                    }
                    self.phase = Separator;
                    continue;
                }
                KeyString | ModelString { .. } => {
                    if let Err(halt) = self.read_string(input, table) {
                        return halt;
                    }
                    continue;
                }
                _ if byte.is_ascii_whitespace() => {}
                Start => {
                    if byte != b'{' {
                        return Halt::NotObject;
                    }
                    self.open = self.index;
                    self.phase = Key { first: true };
                }
                Key { first: true } if byte == b'}' => {
                    return Halt::Closed {
                        open: self.open,
                        empty: true,
                    };
                }
                Key { .. } if byte == b'"' => self.phase = KeyString,
                Colon { model } if byte == b':' => self.phase = Value { model: *model },
                Value { model: true } => {
                    if byte != b'"' {
                        return Halt::Reject(ModelRewriteFailure::Invalid);
                    }
                    self.phase = ModelString { start: self.index };
                }
                Value { model: false } => {
                    self.phase = Skipping(match byte {
                        b'"' => IgnoredValue::Nested {
                            depth: 0,
                            string: true,
                            escaped: false,
                        },
                        b'{' | b'[' => IgnoredValue::Nested {
                            depth: 1,
                            string: false,
                            escaped: false,
                        },
                        b'-' | b'0'..=b'9' | b't' | b'f' | b'n' => IgnoredValue::Atom,
                        _ => return Halt::Malformed,
                    });
                }
                Separator if byte == b',' => self.phase = Key { first: false },
                Separator if byte == b'}' => {
                    return Halt::Closed {
                        open: self.open,
                        empty: false,
                    };
                }
                _ => return Halt::Malformed,
            }
            self.index += 1;
        }
        Halt::NeedMore
    }

    fn read_string(&mut self, input: &[u8], table: &ModelTable) -> Result<(), Halt> {
        use Phase::*;
        let mut cursor = Cursor {
            input,
            index: self.index,
        };
        let result = cursor.read_string(&mut self.decoded);
        self.index = cursor.index;
        match result {
            Err(Stop::NeedMore) => return Err(Halt::NeedMore),
            Err(Stop::Invalid) if matches!(self.phase, KeyString) => {
                return Err(Halt::Malformed);
            }
            Err(Stop::Invalid) => return Err(Halt::Reject(ModelRewriteFailure::Invalid)),
            Ok(()) => {}
        }
        if let ModelString { start } = self.phase {
            let upstream = match table.lookup(&self.decoded) {
                ModelLookup::Upstream(name) => name,
                ModelLookup::Unavailable => {
                    return Err(Halt::Reject(ModelRewriteFailure::Unavailable));
                }
                ModelLookup::NotAllowed => {
                    return Err(Halt::Reject(ModelRewriteFailure::NotAllowed));
                }
            };
            self.hit = Some(Replacement {
                start,
                end: self.index,
                text: quote(upstream).into_bytes(),
            });
            self.phase = Separator;
        } else {
            let model = self.decoded == "model";
            if model && self.hit.is_some() {
                return Err(Halt::Reject(ModelRewriteFailure::Invalid));
            }
            self.phase = Colon { model };
        }
        self.decoded.clear();
        Ok(())
    }
}

/// Only structure matters for values other than a top-level model.
enum IgnoredValue {
    Atom,
    Nested {
        depth: usize,
        string: bool,
        escaped: bool,
    },
}

impl IgnoredValue {
    fn advance(&mut self, input: &[u8], index: &mut usize) -> bool {
        let Self::Nested {
            depth,
            string,
            escaped,
        } = self
        else {
            while let Some(&byte) = input.get(*index) {
                if byte.is_ascii_whitespace()
                    || matches!(byte, b',' | b'}' | b']' | b'{' | b'[' | b'"' | b':')
                {
                    return true;
                }
                *index += 1;
            }
            return false;
        };
        while let Some(&byte) = input.get(*index) {
            *index += 1;
            if *string {
                if *escaped {
                    *escaped = false;
                } else if byte == b'\\' {
                    *escaped = true;
                } else if byte == b'"' {
                    *string = false;
                    if *depth == 0 {
                        return true;
                    }
                }
            } else {
                match byte {
                    b'"' => *string = true,
                    b'{' | b'[' => *depth += 1,
                    b'}' | b']' => {
                        *depth -= 1;
                        if *depth == 0 {
                            return true;
                        }
                    }
                    _ => {}
                }
            }
        }
        false
    }
}

struct Cursor<'a> {
    input: &'a [u8],
    index: usize,
}

impl Cursor<'_> {
    fn read_string(&mut self, decoded: &mut String) -> Result<(), Stop> {
        loop {
            let start = self.index;
            let ch = match self.bump()? {
                b'"' => return Ok(()),
                b'\\' => self.decode_escape(),
                byte if byte < 0x20 => return Err(Stop::Invalid),
                byte if byte < 0x80 => Ok(byte as char),
                _ => {
                    self.index = start;
                    self.decode_utf8()
                }
            };
            match ch {
                Ok(ch) => decoded.push(ch),
                Err(error) => {
                    self.index = start;
                    return Err(error);
                }
            }
        }
    }

    fn bump(&mut self) -> Result<u8, Stop> {
        let byte = *self.input.get(self.index).ok_or(Stop::NeedMore)?;
        self.index += 1;
        Ok(byte)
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
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::{BodyExt, Empty, Full, StreamBody};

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
    async fn single_byte_frames_preserve_strings_nesting_and_model_decisions() {
        let mut models = table();
        models.insert("中😃".into(), Some("short".into()), false);
        let input = r#" { "a":true,"x":[{"model":"ignored","s":"\"}"}],"y":"\\","mod\u0065l" : "中\uD83D\uDE03" }"#;
        let expected = input.replace(r#"中\uD83D\uDE03"#, "short");
        let frames = input
            .as_bytes()
            .iter()
            .map(|&byte| Ok::<_, std::convert::Infallible>(Frame::data(Bytes::from(vec![byte]))));
        let body = StreamBody::new(futures_util::stream::iter(frames));
        let rewritten = prepare(&models, body).await.unwrap();
        assert!(rewritten.length_changed());
        assert_eq!(rewritten.collect().await.unwrap().to_bytes(), expected);
    }

    #[tokio::test]
    async fn fragmented_invalid_models_fail_before_reading_the_next_frame() {
        for (head, tail) in [
            (r#"{"model":"coding","mod"#, r#"\u0065l""#),
            (r#"{"model":"\uD83D"#, r#"\u0041"#),
            (r#"{"model":"cod\"#, "q"),
        ] {
            let frames = [head, tail]
                .into_iter()
                .map(|s| {
                    Ok::<_, std::convert::Infallible>(Frame::data(Bytes::from_static(s.as_bytes())))
                })
                .chain(std::iter::once_with(|| panic!("read past rejection")));
            let body = StreamBody::new(futures_util::stream::iter(frames));
            assert_eq!(
                prepare(&table(), body).await.err(),
                Some(PrepareError::Rewrite(ModelRewriteFailure::Invalid))
            );
        }
    }

    #[tokio::test]
    async fn replay_keeps_trailers_after_a_whitespace_prefix() {
        let mut trailers = HeaderMap::new();
        trailers.insert("x-test", "end".parse().unwrap());
        let frames = [
            Ok::<_, std::convert::Infallible>(Frame::data(Bytes::from_static(b" "))),
            Ok(Frame::trailers(trailers.clone())),
        ];
        let body = StreamBody::new(futures_util::stream::iter(frames));
        let mut rewritten = prepare(&table(), body).await.unwrap();
        let data = rewritten.frame().await.unwrap().unwrap();
        assert_eq!(data.data_ref().unwrap().as_ref(), b" ");
        let end = rewritten.frame().await.unwrap().unwrap();
        assert_eq!(end.trailers_ref(), Some(&trailers));
        assert!(rewritten.frame().await.is_none());
    }

    #[tokio::test]
    async fn replay_preserves_overflow_and_exact_size() {
        let prefix = format!(
            r#"{{"model":"coding","text":"{}"}}"#,
            "z".repeat(MODEL_PREFIX_LIMIT)
        );
        let body = Full::new(Bytes::copy_from_slice(prefix.as_bytes()));
        let expected = prefix.replace("coding", "gpt-5.2-codex");
        let rewritten = prepare(&table(), body).await.unwrap();
        assert_eq!(rewritten.size_hint().exact(), Some(expected.len() as u64));
        assert_eq!(rewritten.collect().await.unwrap().to_bytes(), expected);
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
