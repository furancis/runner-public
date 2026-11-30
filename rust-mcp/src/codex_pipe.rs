//! One owned Codex app-tools exchange. A timeout settles local I/O; it does not
//! establish whether the existing Desktop owner accepted a remote effect.
use serde_json::{json, Value};
use std::{
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

type Result<T> = std::result::Result<T, String>;
const FRAME_LIMIT: usize = 8 * 1024 * 1024;
const CANCELLED: &str = "codex_app_tools_cancelled_outcome_unknown";
const DEADLINE: &str = "Timed out waiting for Codex app-tools response; remote outcome may be unknown";

/// The original caller's budget and cancellation signal. A nested method can
/// shorten this deadline, but preparation, partial I/O and catalogue lookup do
/// not start a fresh budget.
#[derive(Clone, Copy)]
pub(crate) struct Control<'a> {
    pub(crate) deadline: Instant,
    cancel: &'a AtomicBool,
}
impl<'a> Control<'a> {
    pub(crate) fn new(deadline: Instant, cancel: &'a AtomicBool) -> Self {
        Self { deadline, cancel }
    }
    pub(crate) fn within(self, timeout: Duration) -> Self {
        Self { deadline: self.deadline.min(Instant::now() + timeout), ..self }
    }
    pub(crate) fn cancel_signal(self) -> &'a AtomicBool { self.cancel }
    pub(crate) fn check(self) -> Result<()> {
        if self.cancel.load(Ordering::SeqCst) {
            return Err(CANCELLED.into());
        }
        if Instant::now() >= self.deadline {
            return Err(DEADLINE.into());
        }
        Ok(())
    }
    #[cfg(windows)]
    fn wait_millis(self) -> Result<u32> {
        self.check()?;
        // A short wait also observes the existing job/request cancellation flag.
        let left = self.deadline.saturating_duration_since(Instant::now());
        Ok(left.as_millis().saturating_add(1).min(25) as u32)
    }
}

/// Each transfer returns only after its own I/O has completed or cancellation
/// has settled. The framing layer never detaches an operation or retries a frame.
pub(crate) trait ByteIo {
    fn read_some(&mut self, bytes: &mut [u8], control: Control<'_>) -> Result<usize>;
    fn write_some(&mut self, bytes: &[u8], control: Control<'_>) -> Result<usize>;
}
pub(crate) struct Exchange<'a, T: ByteIo> {
    io: Option<T>,
    control: Control<'a>,
}
impl<'a, T: ByteIo> Exchange<'a, T> {
    #[cfg(test)]
    fn from_io(io: T, control: Control<'a>) -> Self { Self { io: Some(io), control } }
    pub(crate) fn request(&mut self, id: u32, method: &str, params: Value) -> Result<Value> {
        let result = match self.io.as_mut() {
            Some(io) => request(io, self.control, id, method, params),
            None => Err("Codex app tools pipe closed".into()),
        };
        // A partial/uncertain frame cannot be reused as the next request's stream.
        if result.is_err() { self.io.take(); }
        result
    }
}
fn write_all<T: ByteIo>(io: &mut T, mut bytes: &[u8], control: Control<'_>) -> Result<()> {
    while !bytes.is_empty() {
        control.check()?;
        let count = io.write_some(bytes, control)?;
        if count == 0 { return Err("Codex app tools pipe closed".into()); }
        bytes = &bytes[count..];
    }
    Ok(())
}
fn read_exact<T: ByteIo>(io: &mut T, mut bytes: &mut [u8], control: Control<'_>) -> Result<()> {
    while !bytes.is_empty() {
        control.check()?;
        let count = io.read_some(bytes, control)?;
        if count == 0 { return Err("Codex app tools pipe closed".into()); }
        bytes = &mut bytes[count..];
    }
    Ok(())
}
fn request<T: ByteIo>(io: &mut T, control: Control<'_>, id: u32, method: &str, params: Value) -> Result<Value> {
    control.check()?;
    let body = serde_json::to_vec(&json!({"jsonrpc":"2.0","id":id,"method":method,"params":params}))
        .map_err(|e| e.to_string())?;
    if body.len() > FRAME_LIMIT { return Err("Codex app tools request was too large".into()); }
    write_all(io, &(body.len() as u32).to_le_bytes(), control)?;
    write_all(io, &body, control)?;
    loop {
        let mut header = [0u8; 4];
        read_exact(io, &mut header, control)?;
        let count = u32::from_le_bytes(header) as usize;
        if count > FRAME_LIMIT { return Err("Codex app tools response was too large".into()); }
        let mut body = vec![0; count];
        read_exact(io, &mut body, control)?;
        let response: Value = serde_json::from_slice(&body).map_err(|e| e.to_string())?;
        if response["id"] != id { continue; }
        control.check()?;
        if let Some(error) = response.get("error") {
            return Err(error["message"].as_str().map(str::to_owned).unwrap_or_else(|| error.to_string()));
        }
        return response.get("result").cloned().ok_or("Codex app-tools returned an invalid result".into());
    }
}

#[cfg(windows)]
mod windows {
    use super::*;
    use std::{fs::{File, OpenOptions}, mem::zeroed, os::windows::{fs::OpenOptionsExt, io::{AsRawHandle, FromRawHandle, OwnedHandle}}, ptr::{null, null_mut}};
    use windows_sys::Win32::{
        Foundation::{GetLastError, ERROR_IO_PENDING, ERROR_IO_INCOMPLETE, WAIT_TIMEOUT},
        Storage::FileSystem::{ReadFile, WriteFile, FILE_FLAG_OVERLAPPED},
        System::{IO::{CancelIoEx, GetOverlappedResult, GetOverlappedResultEx, OVERLAPPED}, Threading::CreateEventW},
    };

    pub(crate) struct Pipe(File);
    impl<'a> Exchange<'a, Pipe> {
        pub(crate) fn open(path: &str, control: Control<'a>) -> Result<Self> {
            control.check()?;
            // Discovery only accepts local named pipes. A busy local instance
            // fails immediately; do not add a reconnect or WaitNamedPipe loop.
            let file = OpenOptions::new().read(true).write(true)
                .custom_flags(FILE_FLAG_OVERLAPPED).open(path)
                .map_err(|e| format!("Codex app tools pipe: {e}"))?;
            control.check()?;
            Ok(Self { io: Some(Pipe(file)), control })
        }
    }
    struct Pending<'a> {
        file: &'a File,
        overlapped: Box<OVERLAPPED>,
        _event: OwnedHandle,
        active: bool,
    }
    impl<'a> Pending<'a> {
        fn new(file: &'a File) -> Result<Self> {
            let event = unsafe { CreateEventW(null(), 1, 0, null()) };
            if event.is_null() { return Err(format!("codex_pipe_event:win32:{}", unsafe { GetLastError() })); }
            let event = unsafe { OwnedHandle::from_raw_handle(event as _) };
            let mut overlapped: Box<OVERLAPPED> = Box::new(unsafe { zeroed() });
            overlapped.hEvent = event.as_raw_handle() as _;
            Ok(Self { file, overlapped, _event: event, active: false })
        }
        fn settle_cancel(&mut self) {
            if !self.active { return; }
            unsafe {
                // ERROR_NOT_FOUND can mean completion won the cancellation race.
                // Either way, wait for completion before releasing OVERLAPPED or
                // the caller's borrowed buffer. CancelIoEx alone is not a join.
                CancelIoEx(self.file.as_raw_handle() as _, &*self.overlapped);
                let mut count = 0;
                GetOverlappedResult(self.file.as_raw_handle() as _, &*self.overlapped, &mut count, 1);
            }
            self.active = false;
        }
        fn complete(&mut self, started: i32, control: Control<'_>) -> Result<usize> {
            if started == 0 {
                let error = unsafe { GetLastError() };
                if error != ERROR_IO_PENDING { return Err(format!("Codex app tools pipe:win32:{error}")); }
            }
            self.active = true;
            loop {
                let wait = match control.wait_millis() {
                    Ok(wait) => wait,
                    Err(error) => { self.settle_cancel(); return Err(error); }
                };
                let mut count = 0;
                let done = unsafe { GetOverlappedResultEx(self.file.as_raw_handle() as _, &*self.overlapped, &mut count, wait, 0) };
                if done != 0 {
                    self.active = false;
                    control.check()?;
                    return Ok(count as usize);
                }
                let error = unsafe { GetLastError() };
                if matches!(error, WAIT_TIMEOUT | ERROR_IO_INCOMPLETE) { continue; }
                self.settle_cancel();
                return Err(format!("Codex app tools pipe:win32:{error}"));
            }
        }
    }
    impl Drop for Pending<'_> { fn drop(&mut self) { self.settle_cancel(); } }
    impl ByteIo for Pipe {
        fn read_some(&mut self, bytes: &mut [u8], control: Control<'_>) -> Result<usize> {
            control.check()?;
            let mut pending = Pending::new(&self.0)?;
            let started = unsafe { ReadFile(self.0.as_raw_handle() as _, bytes.as_mut_ptr(), bytes.len() as u32, null_mut(), &mut *pending.overlapped) };
            pending.complete(started, control)
        }
        fn write_some(&mut self, bytes: &[u8], control: Control<'_>) -> Result<usize> {
            control.check()?;
            let mut pending = Pending::new(&self.0)?;
            let started = unsafe { WriteFile(self.0.as_raw_handle() as _, bytes.as_ptr(), bytes.len() as u32, null_mut(), &mut *pending.overlapped) };
            pending.complete(started, control)
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use crate::read_requests::ReadRequests;
    use std::{io::{Read, Write}, os::{fd::AsRawFd, unix::net::UnixStream}, sync::{mpsc, Arc}};

    struct Socket(UnixStream);
    fn pair() -> (Socket, UnixStream) {
        let (client, peer) = UnixStream::pair().unwrap();
        let capacity: libc::c_int = 4096;
        assert_eq!(unsafe { libc::setsockopt(client.as_raw_fd(), libc::SOL_SOCKET, libc::SO_SNDBUF,
            (&capacity as *const libc::c_int).cast(), std::mem::size_of_val(&capacity) as _) }, 0);
        client.set_read_timeout(Some(Duration::from_millis(20))).unwrap();
        client.set_write_timeout(Some(Duration::from_millis(20))).unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        (Socket(client), peer)
    }
    fn retry(error: &std::io::Error) -> bool {
        matches!(error.kind(), std::io::ErrorKind::Interrupted | std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut)
    }
    impl ByteIo for Socket {
        fn read_some(&mut self, bytes: &mut [u8], control: Control<'_>) -> Result<usize> {
            loop {
                control.check()?;
                match self.0.read(bytes) {
                    Ok(count) => { control.check()?; return Ok(count); }
                    Err(error) if retry(&error) => {}
                    Err(error) => return Err(error.to_string()),
                }
            }
        }
        fn write_some(&mut self, bytes: &[u8], control: Control<'_>) -> Result<usize> {
            loop {
                control.check()?;
                match self.0.write(bytes) {
                    Ok(count) => { control.check()?; return Ok(count); }
                    Err(error) if retry(&error) => {}
                    Err(error) => return Err(error.to_string()),
                }
            }
        }
    }
    fn read_frame(peer: &mut UnixStream) -> Value {
        let mut head = [0; 4]; peer.read_exact(&mut head).unwrap();
        let mut body = vec![0; u32::from_le_bytes(head) as usize];
        peer.read_exact(&mut body).unwrap();
        serde_json::from_slice(&body).unwrap()
    }
    fn send_frame(peer: &mut UnixStream, value: &Value) {
        let body = serde_json::to_vec(value).unwrap();
        peer.write_all(&(body.len() as u32).to_le_bytes()).unwrap();
        peer.write_all(&body).unwrap();
    }

    #[test]
    fn two_stage_exchange_preserves_payload_and_response_identity() {
        let (io, mut peer) = pair();
        let server_nonce = uuid::Uuid::new_v4().to_string();
        let expected_nonce = server_nonce.clone();
        let receiver = std::thread::spawn(move || {
            let list = read_frame(&mut peer);
            send_frame(&mut peer, &json!({"id":99,"result":"unrelated response"}));
            send_frame(&mut peer, &json!({"id":1,"result":{"tools":[{"name":"read_thread"}]}}));
            let call = read_frame(&mut peer);
            send_frame(&mut peer, &json!({"id":2,"result":{"nonce":server_nonce}}));
            (list, call)
        });
        let cancel = AtomicBool::new(false);
        let mut exchange = Exchange::from_io(io, Control::new(Instant::now() + Duration::from_secs(2), &cancel));
        assert_eq!(exchange.request(1, "tools/list", json!({"threadStartKind":"all"})).unwrap()["tools"][0]["name"], "read_thread");
        let call_id = uuid::Uuid::new_v4().to_string();
        assert_eq!(exchange.request(2, "tools/call", json!({"callId":call_id,"threadId":"bound-thread"})).unwrap()["nonce"], expected_nonce);
        let (list, call) = receiver.join().unwrap();
        assert_eq!(list, json!({"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"threadStartKind":"all"}}));
        assert_eq!(call["params"], json!({"callId":call_id,"threadId":"bound-thread"}));
        assert_eq!(call["id"], 2);
    }

    #[test]
    fn blocked_write_uses_original_shorter_budget_and_cannot_replay() {
        let (io, mut peer) = pair();
        let cancel = AtomicBool::new(false);
        let start = Instant::now();
        let control = Control::new(start + Duration::from_millis(150), &cancel).within(Duration::from_secs(5));
        let mut exchange = Exchange::from_io(io, control);
        let error = exchange.request(1, "tools/call", json!({"text":"x".repeat(2 * 1024 * 1024)})).unwrap_err();
        assert!(error.contains("Timed out"), "{error}");
        assert!(start.elapsed() < Duration::from_millis(900));
        assert_eq!(exchange.request(2, "tools/call", json!({"text":"must not replay"})).unwrap_err(), "Codex app tools pipe closed");
        let mut observed = Vec::new(); peer.read_to_end(&mut observed).unwrap();
        assert!(observed.len() > 4 && observed.len() < 2 * 1024 * 1024);
        let declared = u32::from_le_bytes(observed[..4].try_into().unwrap()) as usize;
        assert!(observed.len() - 4 < declared, "stalled peer unexpectedly received a complete frame");
    }

    #[test]
    fn partial_response_progress_does_not_reset_deadline() {
        let (io, mut peer) = pair();
        let receiver = std::thread::spawn(move || {
            let request = read_frame(&mut peer);
            let body = serde_json::to_vec(&json!({"id":1,"result":"a sufficiently long response"})).unwrap();
            peer.write_all(&(body.len() as u32).to_le_bytes()).unwrap();
            let mut delivered = 0;
            for byte in body.iter().take(5) {
                if peer.write_all(&[*byte]).is_err() { break; }
                delivered += 1;
                std::thread::sleep(Duration::from_millis(75));
            }
            (request, delivered)
        });
        let cancel = AtomicBool::new(false);
        let start = Instant::now();
        let mut exchange = Exchange::from_io(io, Control::new(start + Duration::from_millis(150), &cancel));
        assert!(exchange.request(1, "tools/list", json!({})).unwrap_err().contains("Timed out"));
        assert!(start.elapsed() < Duration::from_millis(900));
        let (request, delivered) = receiver.join().unwrap();
        assert_eq!(request["method"], "tools/list");
        assert!(delivered < 5, "response writer continued after local connection settlement");
    }

    #[test]
    fn cancellation_settles_a_full_pipe_without_releasing_the_reader() {
        let (io, mut peer) = pair();
        let cancel = Arc::new(AtomicBool::new(false));
        let signal = cancel.clone();
        let (release, held) = mpsc::channel();
        let reader = std::thread::spawn(move || {
            let mut header = [0; 4]; peer.read_exact(&mut header).unwrap();
            std::thread::sleep(Duration::from_millis(50));
            signal.store(true, Ordering::SeqCst);
            held.recv_timeout(Duration::from_secs(2)).unwrap();
            let mut body = Vec::new(); peer.read_to_end(&mut body).unwrap();
            (header, body.len())
        });
        let start = Instant::now();
        let mut exchange = Exchange::from_io(io, Control::new(start + Duration::from_secs(5), &cancel));
        assert_eq!(exchange.request(1, "tools/call", json!({"text":"x".repeat(2 * 1024 * 1024)})).unwrap_err(), CANCELLED);
        assert!(start.elapsed() < Duration::from_millis(900));
        release.send(()).unwrap();
        let (header, received) = reader.join().unwrap();
        assert!(received < u32::from_le_bytes(header) as usize);
    }

    #[tokio::test(flavor="multi_thread", worker_threads=2)]
    async fn owner_shutdown_joins_detached_read_and_fences_replacement() {
        let owner = Arc::new(ReadRequests::default());
        let (io, mut peer) = pair();
        let (started, ready) = tokio::sync::oneshot::channel();
        let (release, held) = mpsc::channel();
        let reader = std::thread::spawn(move || {
            let mut header = [0; 4]; peer.read_exact(&mut header).unwrap();
            let _ = started.send(());
            held.recv_timeout(Duration::from_secs(2)).unwrap();
            let mut rest = Vec::new(); peer.read_to_end(&mut rest).unwrap();
            (u32::from_le_bytes(header) as usize, rest.len())
        });
        let request_owner = owner.clone();
        drop(tokio::spawn(async move {
            let deadline = Instant::now() + Duration::from_secs(5);
            request_owner.run(move |cancel| {
                Exchange::from_io(io, Control::new(deadline, cancel)).request(1, "tools/call", json!({"text":"x".repeat(2 * 1024 * 1024)}))
            }).await
        })); // RMCP-style detached waiter: the owner must still retain the worker.
        ready.await.unwrap();
        owner.begin_shutdown();
        let drain = owner.clone();
        tokio::task::spawn_blocking(move || drain.shutdown()).await.unwrap();
        release.send(()).unwrap();
        let (expected, received) = reader.join().unwrap();
        assert!(received < expected, "late frame completed after owner shutdown");
        let (mut late, mut observer) = UnixStream::pair().unwrap();
        let error = owner.run(move |_| {
            late.write_all(b"forbidden replacement").unwrap(); Ok(json!({}))
        }).await.unwrap_err();
        assert_eq!(error, "runner_read_owner_stopped");
        let mut effect = Vec::new(); observer.read_to_end(&mut effect).unwrap();
        assert!(effect.is_empty());
    }

    #[tokio::test(flavor="multi_thread", worker_threads=2)]
    async fn request_drop_and_owner_stop_wait_for_the_same_real_join() {
        let owner = Arc::new(ReadRequests::default());
        let (mut worker_pipe, mut peer) = UnixStream::pair().unwrap();
        worker_pipe.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let (started, ready) = tokio::sync::oneshot::channel();
        let request_owner = owner.clone();
        let request = tokio::spawn(async move {
            request_owner.run(move |cancel| {
                let _ = started.send(());
                while !cancel.load(Ordering::SeqCst) { std::thread::sleep(Duration::from_millis(1)); }
                worker_pipe.write_all(b"C").unwrap();
                let mut release = [0]; worker_pipe.read_exact(&mut release).unwrap();
                Err::<Value, _>(CANCELLED.into())
            }).await
        });
        ready.await.unwrap();
        request.abort();
        let mut observed = [0]; peer.read_exact(&mut observed).unwrap();
        assert_eq!(&observed, b"C");
        let (stopped, completion) = mpsc::channel();
        let drain = owner.clone();
        let shutdown = std::thread::spawn(move || { drain.shutdown(); stopped.send(()).unwrap(); });
        assert!(completion.recv_timeout(Duration::from_millis(75)).is_err(), "owner acknowledged an in-progress request join");
        peer.write_all(b"R").unwrap();
        completion.recv_timeout(Duration::from_secs(1)).unwrap();
        shutdown.join().unwrap();
        assert!(request.await.unwrap_err().is_cancelled());
        let mut tail = Vec::new(); peer.read_to_end(&mut tail).unwrap();
        assert!(tail.is_empty());
    }

    #[test]
    fn oversized_request_never_publishes_a_header() {
        let (io, mut peer) = pair();
        let cancel = AtomicBool::new(false);
        let mut exchange = Exchange::from_io(io, Control::new(Instant::now() + Duration::from_secs(2), &cancel));
        assert_eq!(exchange.request(1, "tools/call", json!({"text":"x".repeat(FRAME_LIMIT)})).unwrap_err(), "Codex app tools request was too large");
        let mut observed = Vec::new(); peer.read_to_end(&mut observed).unwrap();
        assert!(observed.is_empty());
    }
}

#[cfg(all(test, windows))]
mod windows_tests {
    use super::*;
    use std::{fs::File, io::{Read, Write}, os::windows::io::{AsRawHandle, FromRawHandle}, ptr::{null, null_mut}};
    use windows_sys::Win32::{Foundation::{GetLastError, ERROR_PIPE_CONNECTED, INVALID_HANDLE_VALUE}, System::Pipes::{CreateNamedPipeW, ConnectNamedPipe, PIPE_TYPE_BYTE, PIPE_WAIT, PIPE_REJECT_REMOTE_CLIENTS}};

    fn server() -> (String, File) {
        let name = format!(r"\\.\pipe\runner-codex-deadline-test-{}", uuid::Uuid::new_v4().simple());
        let wide: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
        let raw = unsafe { CreateNamedPipeW(wide.as_ptr(), 3, PIPE_TYPE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS, 1, 4096, 4096, 0, null()) };
        assert_ne!(raw, INVALID_HANDLE_VALUE);
        (name, unsafe { File::from_raw_handle(raw as _) })
    }
    fn connect(server: &File) {
        if unsafe { ConnectNamedPipe(server.as_raw_handle() as _, null_mut()) } == 0 {
            assert_eq!(unsafe { GetLastError() }, ERROR_PIPE_CONNECTED);
        }
    }
    fn remaining(server: &mut File) -> Vec<u8> {
        let mut observed = Vec::new(); let mut part = [0; 4096];
        loop { match server.read(&mut part) {
            Ok(0) => break,
            Ok(count) => observed.extend_from_slice(&part[..count]),
            Err(error) if error.raw_os_error() == Some(109) => break,
            Err(error) => panic!("fixture pipe read: {error}"),
        }}
        observed
    }
    #[test]
    fn overlapped_full_write_settles_before_delayed_reader_release() {
        let (name, mut server) = server();
        let client = std::thread::spawn(move || {
            let cancel = AtomicBool::new(false);
            let start = Instant::now();
            let control = Control::new(start + Duration::from_millis(150), &cancel).within(Duration::from_secs(5));
            let mut exchange = Exchange::open(&name, control).unwrap();
            let error = exchange.request(1, "tools/call", json!({"text":"x".repeat(2 * 1024 * 1024)})).unwrap_err();
            (start.elapsed(), error)
        });
        connect(&server);
        // Finite fail-safe: a broken implementation is released, then fails the
        // timing/readback assertions instead of hanging the qualification host.
        std::thread::sleep(Duration::from_secs(1));
        let observed = remaining(&mut server);
        let (elapsed, error) = client.join().unwrap();
        assert!(elapsed < Duration::from_millis(700), "{elapsed:?}");
        assert!(error.contains("Timed out"), "{error}");
        assert!(observed.len() >= 4 && observed.len() < 2 * 1024 * 1024);
    }
    #[test]
    fn overlapped_partial_reply_settles_before_peer_close() {
        let (name, mut server) = server();
        let client = std::thread::spawn(move || {
            let cancel = AtomicBool::new(false); let start = Instant::now();
            let mut exchange = Exchange::open(&name, Control::new(start + Duration::from_millis(200), &cancel)).unwrap();
            let error = exchange.request(1, "tools/list", json!({})).unwrap_err();
            (start.elapsed(), error)
        });
        connect(&server);
        let mut header = [0; 4]; server.read_exact(&mut header).unwrap();
        let mut body = vec![0; u32::from_le_bytes(header) as usize]; server.read_exact(&mut body).unwrap();
        assert_eq!(serde_json::from_slice::<Value>(&body).unwrap()["method"], "tools/list");
        server.write_all(&100u32.to_le_bytes()).unwrap(); server.write_all(b"{").unwrap();
        std::thread::sleep(Duration::from_secs(1)); drop(server);
        let (elapsed, error) = client.join().unwrap();
        assert!(elapsed < Duration::from_millis(700), "{elapsed:?}");
        assert!(error.contains("Timed out"), "{error}");
    }
}
