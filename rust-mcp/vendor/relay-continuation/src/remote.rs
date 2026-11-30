//! Durable remote continuation exchanges. The sender owns one pending interval
//! until a matching receiver acknowledgement and local cursor publication settle.
//! Receiver replay state is committed by the existing note journal, not transport.
use crate::{note, session_key::SessionKeys};
use fs2::FileExt;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

pub type Error = Box<dyn std::error::Error>;

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn hex_id(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Byte offsets refer to the caller's source. Complete lines retain the existing
/// UTF-8 decoding behaviour; an offset is not inferred from the encoded RPC size.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Interval {
    pub from: u64,
    pub through: u64,
    pub lines: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Exchange {
    pub version: u8,
    pub sender: String,
    pub sequence: u64,
    pub payload: Value,
    pub interval: Option<Interval>,
}

impl Exchange {
    pub fn session(&self) -> io::Result<&str> {
        self.payload["session_id"].as_str().ok_or_else(|| invalid("no session_id"))
    }

    pub fn validate(&self) -> io::Result<()> {
        if self.version != 1 || !hex_id(&self.sender) || self.sequence == 0 || !self.payload.is_object() {
            return Err(invalid("remote_exchange_invalid"));
        }
        self.session()?;
        if self.interval.as_ref().is_some_and(|i| i.through < i.from
            || (!i.lines.is_empty() && !i.lines.ends_with('\n'))) {
            return Err(invalid("remote_exchange_interval_invalid"));
        }
        Ok(())
    }

    pub(crate) fn receipt(&self) -> io::Result<Receipt> {
        self.validate()?;
        // Sort object keys independently of serde_json's optional preserve_order
        // feature. The digest binds the event and exact interval, never note text.
        fn ordered(value: Value) -> Value {
            match value {
                Value::Object(object) => {
                    let sorted: std::collections::BTreeMap<_, _> = object.into_iter().collect();
                    Value::Object(sorted.into_iter().map(|(k, v)| (k, ordered(v))).collect())
                }
                Value::Array(array) => Value::Array(array.into_iter().map(ordered).collect()),
                other => other,
            }
        }
        let bytes = serde_json::to_vec(&ordered(serde_json::to_value(self)?))?;
        Ok(Receipt {
            version: 1, sender: self.sender.clone(), sequence: self.sequence,
            request_sha256: format!("{:x}", Sha256::digest(bytes)),
            consumed_through: if note::consumes_transcript(&self.payload) {
                self.interval.as_ref().map(|i| i.through)
            } else { None },
        })
    }
}

/// The receiver retains the latest committed exchange for each durable sender.
/// A sender cannot admit its successor until its own pending exchange settles.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    pub version: u8,
    pub sender: String,
    pub sequence: u64,
    pub request_sha256: String,
    pub consumed_through: Option<u64>,
}

impl Receipt {
    pub(crate) fn validate(&self) -> io::Result<()> {
        if self.version != 1 || !hex_id(&self.sender) || self.sequence == 0 || !hex_id(&self.request_sha256) {
            return Err(invalid("remote_receipt_invalid"));
        }
        Ok(())
    }

    /// True is the next new exchange; false is an exact committed replay.
    pub(crate) fn follows(&self, previous: Option<&Self>) -> io::Result<bool> {
        self.validate()?;
        match previous {
            None if self.sequence == 1 => Ok(true),
            Some(old) => {
                old.validate()?;
                if old.sender != self.sender { return Err(invalid("remote_sender_mismatch")); }
                if old.sequence == self.sequence {
                    if old == self { Ok(false) } else { Err(invalid("remote_exchange_changed_input")) }
                } else if old.sequence.checked_add(1) == Some(self.sequence) {
                    Ok(true)
                } else { Err(invalid("remote_exchange_sequence_unexpected")) }
            }
            _ => Err(invalid("remote_exchange_sequence_unexpected")),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Acknowledgement {
    pub stdout: Option<String>,
    pub exchange: Receipt,
}

impl Acknowledgement {
    fn validate(&self, pending: &Exchange) -> io::Result<()> {
        if self.exchange != pending.receipt()? {
            return Err(invalid("remote_acknowledgement_mismatch"));
        }
        Ok(())
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct SenderState {
    version: u8,
    session: String,
    sender: String,
    next_sequence: u64,
    pending: Option<Exchange>,
}

impl SenderState {
    fn create(session: &str) -> io::Result<Self> {
        let mut bytes = [0u8; 32];
        getrandom::getrandom(&mut bytes).map_err(|e| io::Error::other(e.to_string()))?;
        let sender: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        Ok(Self { version: 1, session: session.to_owned(), sender, next_sequence: 1, pending: None })
    }

    fn validate(&self, session: &str) -> io::Result<()> {
        if self.version != 1 || self.session != session || !hex_id(&self.sender) || self.next_sequence == 0 {
            return Err(invalid("remote_sender_state_invalid"));
        }
        if let Some(pending) = &self.pending {
            pending.validate()?;
            if pending.session()? != session || pending.sender != self.sender || pending.sequence != self.next_sequence {
                return Err(invalid("remote_pending_binding_invalid"));
            }
        }
        Ok(())
    }
}

fn read_cursor(keys: &SessionKeys, session: &str) -> io::Result<u64> {
    match fs::read_to_string(keys.file(session, "cursor")) {
        Ok(value) => value.trim().parse().map_err(|_| invalid("remote_source_cursor_invalid")),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(0),
        Err(error) => Err(error),
    }
}

fn interval(keys: &SessionKeys, session: &str, payload: &Value) -> io::Result<Option<Interval>> {
    let Some(path) = payload["transcript_path"].as_str().map(PathBuf::from).filter(|p| p.is_file()) else {
        return Ok(None);
    };
    let mut offset = read_cursor(keys, session)?;
    let mut source = File::open(path)?;
    let length = source.metadata()?.len();
    if offset > length { offset = 0; } // existing shorter-transcript behaviour
    source.seek(SeekFrom::Start(offset))?;
    let mut bytes = Vec::new();
    source.take(length - offset).read_to_end(&mut bytes)?;
    let Some(end) = bytes.iter().rposition(|b| *b == b'\n') else {
        return Ok(Some(Interval { from: offset, through: offset, lines: String::new() }));
    };
    bytes.truncate(end + 1);
    Ok(Some(Interval { from: offset, through: offset + end as u64 + 1,
        lines: String::from_utf8_lossy(&bytes).into_owned() }))
}

fn save(keys: &SessionKeys, session: &str, state: &SenderState) -> io::Result<()> {
    let path = keys.file(session, "exchange");
    keys.prepare_parent(&path)?;
    // A pending exchange contains user words, unlike the old decimal cursor.
    // Its stage is private from creation, including during an interrupted write.
    note::write_private_atomic(&path, &serde_json::to_vec(state)?)
}

fn settle(keys: &SessionKeys, session: &str, state: &mut SenderState, ack: &Acknowledgement) -> io::Result<()> {
    let pending = state.pending.as_ref().ok_or_else(|| invalid("remote_pending_required"))?;
    ack.validate(pending)?;
    let next = state.next_sequence.checked_add(1).ok_or_else(|| invalid("remote_sequence_exhausted"))?;
    if let Some(offset) = ack.exchange.consumed_through {
        let path = keys.file(session, "cursor");
        keys.prepare_parent(&path)?;
        note::write_atomic(&path, offset.to_string().as_bytes())?;
    }
    // If either publication fails, the durable pending exchange remains available
    // for exact retry. Cursor publication always precedes pending settlement.
    state.pending = None;
    state.next_sequence = next;
    save(keys, session, state)
}

fn current_was_recovered(previous: &Exchange, current_payload: &Value,
                         current_interval: &Option<Interval>, ack: &Acknowledgement) -> bool {
    if previous.payload != *current_payload { return false; }
    match ack.exchange.consumed_through {
        Some(through) => current_interval.as_ref().is_none_or(|i|
            i.from == through && i.through == through && i.lines.is_empty()),
        None => previous.interval == *current_interval,
    }
}

/// One hook invocation. The callback owns only transport; it cannot advance the
/// cursor or replace the identity of a pending exchange. Different sessions use
/// different OS locks, while every invocation of the same session is serialised.
pub fn run<F>(state_dir: &Path, payload: &Value, mut send: F) -> Result<Option<String>, Error>
where F: FnMut(&Exchange) -> Result<Acknowledgement, Error> {
    let session = payload["session_id"].as_str().ok_or("no session_id")?;
    let keys = SessionKeys::open(state_dir)?;
    let lock_path = keys.file(session, "lock");
    keys.prepare_parent(&lock_path)?;
    let lock = OpenOptions::new().read(true).write(true).create(true).truncate(false).open(lock_path)?;
    FileExt::lock_exclusive(&lock)?;
    let mut state: SenderState = match fs::read(keys.file(session, "exchange")) {
        Ok(bytes) => serde_json::from_slice(&bytes)?,
        Err(error) if error.kind() == io::ErrorKind::NotFound => SenderState::create(session)?,
        Err(error) => return Err(error.into()),
    };
    state.validate(session)?;
    let recovered = if let Some(pending) = state.pending.clone() {
        let ack = send(&pending)?;
        settle(&keys, session, &mut state, &ack)?;
        Some((pending, ack))
    } else { None };
    let current = interval(&keys, session, payload)?;
    if let Some((previous, ack)) = recovered {
        if current_was_recovered(&previous, payload, &current, &ack) { return Ok(ack.stdout); }
        // A different current event, or a newly completed source interval, still
        // needs its own exchange. Never print the old event's stdout in its place.
    }
    let pending = Exchange { version: 1, sender: state.sender.clone(), sequence: state.next_sequence,
        payload: payload.clone(), interval: current };
    pending.validate()?;
    state.pending = Some(pending.clone());
    save(&keys, session, &state)?;
    let ack = send(&pending)?;
    settle(&keys, session, &mut state, &ack)?;
    Ok(ack.stdout)
}
