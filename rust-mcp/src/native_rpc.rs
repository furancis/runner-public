//! Single native router for registered Runner RPC methods. No interpreter adapter.
use serde_json::Value;
use std::{sync::atomic::AtomicBool, time::{Duration, Instant}};

/// "read" or "write" for a registered native method; None when unknown.
pub fn access(method:&str)->Option<&'static str>{
    #[cfg(windows)]
    if let Some(kind)=crate::rpc_native::access(method){return Some(kind);}
    crate::dsh::access(method)
}

/// Execute a registered method. None means the method is not registered.
pub async fn call(method:&str,params:&Value)->Option<Result<Value,String>>{
    if access(method)? == "read" {
        let reads = crate::read_requests::ReadRequests::default();
        return Some(read_owned(&reads, method, params).await);
    }
    #[cfg(windows)]
    if crate::rpc_native::is_codex(method) {
        // A non-host caller still retains its worker until this future settles.
        let reads = crate::read_requests::ReadRequests::default();
        return Some(codex_call(&reads, method, params).await);
    }
    #[cfg(windows)]
    if crate::rpc_native::access(method).is_some(){
        let (m,p)=(method.to_owned(),params.clone());
        return Some(tokio::task::spawn_blocking(move||crate::rpc_native::call(&m,&p))
            .await.map_err(|_|"native_rpc_worker_failed".to_string()).and_then(|v|v.unwrap_or_else(||Err("Unknown registered Runner method".into()))));
    }
    crate::dsh::call(method,params).await
}

/// The host's direct read entry. Registration never grants mutation authority.
pub(crate) async fn read_owned(
    reads: &crate::read_requests::ReadRequests, method: &str, params: &Value,
) -> Result<Value, String> {
    match access(method) {
        Some("read") => {},
        Some(_) => return Err("native_rpc_write_requires_scheduler".into()),
        None => return Err("Unknown registered Runner method".into()),
    }
    #[cfg(windows)]
    if crate::rpc_native::is_codex(method) {
        return codex_call(reads, method, params).await;
    }
    #[cfg(windows)]
    if crate::rpc_native::access(method).is_some() {
        let (method, params) = (method.to_owned(), params.clone());
        return reads.run(move |_| crate::rpc_native::call(&method, &params)
            .unwrap_or_else(|| Err("Unknown registered Runner method".into())))
            .await.map_err(|error| if error == "native_read_worker_failed" {
                "native_rpc_worker_failed".into()
            } else { error });
    }
    reads.run_async(async {
        crate::dsh::call(method, params).await
            .unwrap_or_else(|| Err("Unknown registered Runner method".into()))
    }).await
}

#[cfg(windows)]
pub(crate) async fn codex_call(reads: &crate::read_requests::ReadRequests, method: &str, params: &Value) -> Result<Value,String> {
    let deadline = Instant::now() + crate::rpc_native::codex_timeout(params);
    let (method, params) = (method.to_owned(), params.clone());
    reads.run(move |cancel| {
        crate::rpc_native::call_codex(&method, &params, crate::codex_pipe::Control::new(deadline, cancel))
    }).await
}

/// Blocking form for scheduled jobs. A missed deadline is an unknown outcome and is never retried.
pub fn call_blocking(method:&str,params:&Value,timeout:Duration,cancel:&AtomicBool)->Result<Value,String>{
    access(method).ok_or("Unknown registered Runner method")?;
    if crate::dsh::access(method).is_some() {
        // This is already the scheduled operation's worker. Its local HTTP
        // exchange must settle before the native terminal receipt can publish.
        let deadline = Instant::now() + timeout;
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()
            .map_err(|e| e.to_string())?;
        return runtime.block_on(crate::dsh::call_controlled(method, params, deadline, cancel));
    }
    #[cfg(windows)]
    if crate::rpc_native::is_codex(method) {
        // Already inside the native job's worker. Keep this exact operation's
        // deadline/cancel signal through preparation and all pipe I/O; do not
        // create a detached nested worker after returning an unknown receipt.
        let deadline = Instant::now() + timeout;
        let result = crate::rpc_native::call_codex(method, params, crate::codex_pipe::Control::new(deadline, cancel));
        return if Instant::now() >= deadline && !cancel.load(std::sync::atomic::Ordering::SeqCst) {
            Err("native_rpc_outcome_unknown_deadline".into())
        } else { result };
    }
    #[cfg(windows)]
    {
        let deadline = Instant::now() + timeout;
        owned_call(deadline, cancel, || {
            if crate::rpc_native::is_voice_asset(method, params) {
                crate::rpc_native::call_voice_asset_controlled(params, deadline, cancel)
            } else {
                // Ordinary Win32/file calls cannot be pre-empted. They remain
                // with this worker until return, before a terminal receipt.
                crate::rpc_native::call(method, params)
                    .unwrap_or_else(|| Err("Unknown registered Runner method".into()))
            }
        })
    }
    #[cfg(not(windows))]
    Err("Unknown registered Runner method".into())
}

#[cfg(any(windows, test))]
fn owned_call<T>(
    deadline: Instant, cancel: &AtomicBool,
    work: impl FnOnce() -> Result<T, String> + std::panic::UnwindSafe,
) -> Result<T, String> {
    let check = || {
        if cancel.load(std::sync::atomic::Ordering::SeqCst) {
            Err("native_rpc_outcome_unknown_cancelled".to_string())
        } else if Instant::now() >= deadline {
            Err("native_rpc_outcome_unknown_deadline".to_string())
        } else { Ok(()) }
    };
    check()?;
    // Preserve the former spawn_blocking panic-to-error boundary without a
    // detached worker that can continue after this operation's receipt.
    let result = std::panic::catch_unwind(work)
        .unwrap_or_else(|_| Err("native_rpc_worker_failed".into()));
    check()?;
    result
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test] fn unknown_methods_are_not_registered(){
        assert!(access("runner.unknown").is_none());
        assert_eq!(call_blocking("runner.unknown",&serde_json::json!({}),Duration::from_secs(1),&AtomicBool::new(false)).unwrap_err(),"Unknown registered Runner method");
    }
    #[test] fn dsh_methods_are_classified(){
        assert_eq!(access("dsh.session.list"),Some("read"));
        assert_eq!(access("dsh.session.send"),Some("write"));
    }
    #[tokio::test] async fn direct_read_router_refuses_write_before_transport(){
        let listener=std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let params=serde_json::json!({"port":listener.local_addr().unwrap().port(),
            "session_id":uuid::Uuid::new_v4().to_string(),"text":uuid::Uuid::new_v4().to_string()});
        let reads=crate::read_requests::ReadRequests::default();
        assert_eq!(read_owned(&reads,"dsh.session.send",&params).await.unwrap_err(),"native_rpc_write_requires_scheduler");
        assert_eq!(listener.accept().unwrap_err().kind(),std::io::ErrorKind::WouldBlock);
    }
}

#[cfg(test)]
mod owned_call_tests {
    use super::*;
    use std::{io::{Read, Write}, net::{TcpListener, TcpStream}, sync::{Arc, mpsc}, thread};

    #[test]
    fn native_rpc_owned_os_call_settles_before_cancelled_return() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let marker = *uuid::Uuid::new_v4().as_bytes();
        let cancel = Arc::new(AtomicBool::new(false));
        let worker_cancel = cancel.clone();
        let (returned_tx, returned_rx) = mpsc::sync_channel(1);
        let worker = thread::spawn(move || {
            let result = owned_call(Instant::now() + Duration::from_secs(5), &worker_cancel, || {
                let mut stream = TcpStream::connect(address).map_err(|e| e.to_string())?;
                stream.set_read_timeout(Some(Duration::from_secs(3))).map_err(|e| e.to_string())?;
                let mut bytes = [0u8; 16];
                stream.read_exact(&mut bytes).map_err(|e| e.to_string())?;
                stream.write_all(&bytes).map_err(|e| e.to_string())?;
                Ok(bytes)
            });
            returned_tx.send(result).unwrap();
        });
        let until = Instant::now() + Duration::from_secs(3);
        let (mut stream, peer) = loop {
            match listener.accept() {
                Ok(connection) => break connection,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(Instant::now() < until, "owned worker did not connect");
                    thread::sleep(Duration::from_millis(2));
                }
                Err(error) => panic!("private accept: {error}"),
            }
        };
        assert!(peer.ip().is_loopback());
        stream.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        cancel.store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(matches!(returned_rx.recv_timeout(Duration::from_millis(100)), Err(mpsc::RecvTimeoutError::Timeout)));
        stream.write_all(&marker).unwrap();
        let mut observed = [0u8; 16];
        stream.read_exact(&mut observed).unwrap();
        assert_eq!(observed, marker);
        assert_eq!(returned_rx.recv_timeout(Duration::from_secs(2)).unwrap().unwrap_err(), "native_rpc_outcome_unknown_cancelled");
        let mut byte = [0u8; 1];
        assert_eq!(stream.read(&mut byte).unwrap(), 0);
        worker.join().unwrap();
    }
    #[test]
    fn native_rpc_owned_call_preserves_error_and_panic_settlement() {
        let cancel = AtomicBool::new(false);
        let deadline = Instant::now() + Duration::from_secs(2);
        let error: Result<(), String> = owned_call(deadline, &cancel, || Err("original native error".into()));
        assert_eq!(error.unwrap_err(), "original native error");
        let panic: Result<(), String> = owned_call(deadline, &cancel, || panic!("private worker panic"));
        assert_eq!(panic.unwrap_err(), "native_rpc_worker_failed");
    }
}
