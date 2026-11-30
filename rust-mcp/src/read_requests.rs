//! Retained request workers under the existing native runtime owner.
use std::{future::Future, pin::Pin, sync::{atomic::{AtomicBool, Ordering}, Arc, Condvar, Mutex}, task::{Context, Poll}, thread::JoinHandle};
type Result<T> = std::result::Result<T, String>;

struct Worker {
    cancel: Arc<AtomicBool>,
    // Keep this lock through join: a simultaneous request drop and owner stop
    // must both wait, even after one of them has taken the JoinHandle.
    join: Mutex<Option<JoinHandle<()>>>,
}
impl Worker {
    fn cancel(&self) { self.cancel.store(true, Ordering::SeqCst); }
    fn join(&self) {
        let mut join = self.join.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(worker) = join.take() { let _ = worker.join(); }
    }
}
#[derive(Default)]
struct ReadState {
    stopping: bool,
    workers: Vec<Arc<Worker>>,
    async_requests: usize,
}

/// Direct request work belongs to the existing App/RuntimeTasks owner. RMCP
/// detaches handlers, so a frontend's service-loop handle cannot own these
/// operations. Each consumer retains its own budget and cancellation mechanism.
/// Retention grants no authority; admitted mutation jobs stay with the scheduler.
pub(crate) struct ReadRequests {
    state: Mutex<ReadState>,
    shutdown_join: Mutex<()>,
    stopped: tokio::sync::watch::Sender<bool>,
    async_finished: Condvar,
}
impl Default for ReadRequests {
    fn default() -> Self {
        let (stopped, _) = tokio::sync::watch::channel(false);
        Self { state: Default::default(), shutdown_join: Default::default(),
            stopped, async_finished: Condvar::new() }
    }
}
struct Request<'a> { owner: &'a ReadRequests, worker: Arc<Worker> }
impl Drop for Request<'_> {
    fn drop(&mut self) {
        self.worker.cancel();
        self.worker.join();
        self.owner.state.lock().unwrap_or_else(|e| e.into_inner())
            .workers.retain(|worker| !Arc::ptr_eq(worker, &self.worker));
    }
}
struct AsyncRequest<'a> { owner: &'a ReadRequests }
impl Drop for AsyncRequest<'_> {
    fn drop(&mut self) { self.owner.finish_async(); }
}

/// This final field keeps the owner alive while the retained future, its captured
/// App/Engine resources and any undelivered result are destroyed.
struct RetainedCompletion { owner: Arc<ReadRequests> }
impl Drop for RetainedCompletion {
    fn drop(&mut self) { self.owner.finish_async(); }
}

/// Explicit destruction order also applies to a task dropped before its first
/// poll. Do not rely on an async block's capture layout for the owner barrier.
struct RetainedWork<F, T> {
    work: Option<Pin<Box<F>>>,
    reply: Option<tokio::sync::oneshot::Sender<Result<T>>>,
    _completion: RetainedCompletion,
}
impl<F, T> Future for RetainedWork<F, T>
where F: Future<Output = Result<T>> {
    type Output = ();
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let this = self.get_mut();
        let outcome = match this.work.as_mut().expect("retained work already completed").as_mut().poll(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(outcome) => outcome,
        };
        drop(this.work.take());
        // A caller may have disappeared. Dispose of the returned unsent value
        // here, before completion can acknowledge local quiescence.
        if let Some(reply) = this.reply.take() { drop(reply.send(outcome)); }
        Poll::Ready(())
    }
}
impl<F, T> Drop for RetainedWork<F, T> {
    fn drop(&mut self) {
        drop(self.work.take());
        drop(self.reply.take());
        // _completion is the final field and drops only after the work/reply.
        // Its independent Arc prevents a captured last App from recursively
        // entering ReadRequests::drop while this registration is still active.
    }
}
impl ReadRequests {
    fn finish_async(&self) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.async_requests -= 1;
        self.async_finished.notify_all();
    }

    /// Model-bearing work is drain-only: losing its caller cannot discard the
    /// original provider outcome or its receipt/accounting continuation. The
    /// existing Tokio driver runs that exact future once until it settles.
    pub(crate) async fn run_retained<T, F>(self: &Arc<Self>, work: F) -> Result<T>
    where T: Send + 'static, F: Future<Output = Result<T>> + Send + 'static {
        let runtime = tokio::runtime::Handle::try_current()
            .map_err(|_| "native_read_worker_unavailable")?;
        let (reply, receive) = tokio::sync::oneshot::channel();
        let retained = {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if state.stopping { return Err("runner_read_owner_stopped".into()); }
            state.async_requests += 1;
            RetainedWork { work: Some(Box::pin(work)), reply: Some(reply),
                _completion: RetainedCompletion { owner: self.clone() } }
        };
        // Admission has already registered the completion barrier. Shutdown may
        // begin before the first poll, but it still waits for this exact work.
        // The caller owns only the receiver, never an abort handle for the task.
        drop(runtime.spawn(retained));
        receive.await.map_err(|_| "native_read_worker_failed".to_string())?
    }

    /// Poll cancellation-safe work on its original async driver. The actual
    /// future and its resources are destroyed before its completion is recorded.
    pub(crate) async fn run_async<T>(&self, work: impl Future<Output = Result<T>>) -> Result<T> {
        let (request, mut stopped) = {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if state.stopping { return Err("runner_read_owner_stopped".into()); }
            state.async_requests += 1;
            // Subscribe under the admission lock. The watch value persists even
            // if shutdown precedes the first poll of the cancellation branch.
            (AsyncRequest { owner: self }, self.stopped.subscribe())
        };
        let outcome = {
            let work = work;
            tokio::pin!(work);
            tokio::select! {
                biased;
                _ = async {
                    loop {
                        if *stopped.borrow_and_update() { break; }
                        if stopped.changed().await.is_err() { break; }
                    }
                } => Err("runner_read_owner_stopped".into()),
                result = &mut work => result,
            }
        };
        // This is outside the future's lexical scope, including on unwind.
        drop(request);
        outcome
    }
    pub(crate) async fn run<T, F>(&self, work: F) -> Result<T>
    where T: Send + 'static, F: FnOnce(&AtomicBool) -> Result<T> + Send + 'static {
        let (send, receive) = tokio::sync::oneshot::channel();
        let request = {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if state.stopping { return Err("runner_read_owner_stopped".into()); }
            let cancel = Arc::new(AtomicBool::new(false));
            let signal = cancel.clone();
            let join = std::thread::Builder::new().name("runner-read".into())
                .spawn(move || { let _ = send.send(work(&signal)); })
                .map_err(|_| "native_read_worker_unavailable")?;
            let worker = Arc::new(Worker { cancel, join: Mutex::new(Some(join)) });
            state.workers.push(worker.clone());
            Request { owner: self, worker }
        };
        let outcome = receive.await.map_err(|_| "native_read_worker_failed".to_string());
        // Settlement precedes a returned result as well as future cancellation.
        drop(request);
        outcome?
    }
    pub(crate) fn begin_shutdown(&self) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.stopping = true;
        self.stopped.send_replace(true);
        for worker in &state.workers { worker.cancel(); }
    }
    /// Called from the existing blocking shutdown join while Tokio still drives
    /// registered async operations. Do not wait on the async driver itself.
    pub(crate) fn shutdown(&self) {
        self.begin_shutdown();
        let _join = self.shutdown_join.lock().unwrap_or_else(|e| e.into_inner());
        let workers = {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            std::mem::take(&mut state.workers)
        };
        for worker in workers { worker.join(); }
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        while state.async_requests != 0 {
            state = self.async_finished.wait(state).unwrap_or_else(|e| e.into_inner());
        }
    }
}
impl Drop for ReadRequests { fn drop(&mut self) { self.shutdown(); } }

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::{io::{AsyncReadExt, AsyncWriteExt}, net::{TcpListener, TcpStream}};
    use std::time::Duration;

    async fn held_read(owner: Arc<ReadRequests>, panic_after_input: bool)
        -> (tokio::task::JoinHandle<Result<()>>, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let marker = *uuid::Uuid::new_v4().as_bytes();
        let request = tokio::spawn(async move {
            owner.run_async(async move {
                let mut stream = TcpStream::connect(address).await.map_err(|e| e.to_string())?;
                stream.write_all(&marker).await.map_err(|e| e.to_string())?;
                let mut byte = [0u8; 1];
                stream.read_exact(&mut byte).await.map_err(|e| e.to_string())?;
                if panic_after_input { panic!("private direct read panic"); }
                stream.write_all(b"successor").await.map_err(|e| e.to_string())?;
                Ok(())
            }).await
        });
        let (mut peer, _) = listener.accept().await.unwrap();
        let mut observed = [0u8; 16];
        peer.read_exact(&mut observed).await.unwrap();
        assert_eq!(observed, marker);
        (request, peer)
    }

    #[tokio::test]
    async fn direct_async_shutdown_settles_held_socket_with_runtime_alive() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let owner = Arc::new(ReadRequests::default());
            let (request, mut peer) = held_read(owner.clone(), false).await;
            let draining = owner.clone();
            tokio::task::spawn_blocking(move || draining.shutdown()).await.unwrap();
            // The original Tokio driver is still running. The peer independently
            // observes closure without releasing its held input or stopping it.
            let mut byte = [0u8; 1];
            assert_eq!(peer.read(&mut byte).await.unwrap(), 0);
            assert_eq!(request.await.unwrap().unwrap_err(), "runner_read_owner_stopped");
            let effect = tempfile::tempdir().unwrap();
            let path = effect.path().join("late-admission");
            assert_eq!(owner.run_async(async {
                std::fs::write(&path, b"must not run").map_err(|e| e.to_string())
            }).await.unwrap_err(), "runner_read_owner_stopped");
            assert!(!path.exists());
        }).await.expect("direct async ownership fixture did not settle");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn direct_async_drain_waits_for_actual_socket_destruction() {
        use std::sync::mpsc;
        struct HeldSocketDrop {
            socket: Option<TcpStream>,
            entered: mpsc::Sender<()>,
            release: mpsc::Receiver<()>,
        }
        impl Drop for HeldSocketDrop {
            fn drop(&mut self) {
                let _ = self.entered.send(());
                // Test-only finite gate: the actual socket remains owned until
                // the independent observer releases its destruction.
                let _ = self.release.recv_timeout(Duration::from_secs(5));
                drop(self.socket.take());
            }
        }
        struct ReleaseAndJoin {
            release: Option<mpsc::Sender<()>>,
            join: Option<std::thread::JoinHandle<()>>,
        }
        impl Drop for ReleaseAndJoin {
            fn drop(&mut self) {
                if let Some(release) = self.release.take() { let _ = release.send(()); }
                if let Some(join) = self.join.take() { let _ = join.join(); }
            }
        }
        tokio::time::timeout(Duration::from_secs(8), async {
            let owner = Arc::new(ReadRequests::default());
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let marker = *uuid::Uuid::new_v4().as_bytes();
            let (entered, drop_entered) = mpsc::channel();
            let (release, released) = mpsc::channel();
            let reader = owner.clone();
            let request = tokio::spawn(async move {
                reader.run_async(async move {
                    let socket = TcpStream::connect(address).await.map_err(|e| e.to_string())?;
                    let mut resource = HeldSocketDrop { socket: Some(socket), entered, release: released };
                    let stream = resource.socket.as_mut().unwrap();
                    stream.write_all(&marker).await.map_err(|e| e.to_string())?;
                    let mut byte = [0u8; 1];
                    stream.read_exact(&mut byte).await.map_err(|e| e.to_string())?;
                    Ok(())
                }).await
            });
            let (mut peer, _) = listener.accept().await.unwrap();
            let mut observed = [0u8; 16];
            peer.read_exact(&mut observed).await.unwrap();
            assert_eq!(observed, marker);
            let (finished, completion) = mpsc::channel();
            let join = std::thread::spawn(move || { owner.shutdown(); let _ = finished.send(()); });
            let mut cleanup = ReleaseAndJoin { release: Some(release), join: Some(join) };
            drop_entered.recv_timeout(Duration::from_secs(2)).unwrap();
            let mut byte = [0u8; 1];
            assert_eq!(peer.try_read(&mut byte).unwrap_err().kind(), std::io::ErrorKind::WouldBlock);
            assert_eq!(completion.recv_timeout(Duration::from_millis(100)), Err(mpsc::RecvTimeoutError::Timeout),
                "owner drain returned while a direct operation still owned its actual socket");
            cleanup.release.take().unwrap().send(()).unwrap();
            completion.recv_timeout(Duration::from_secs(2)).unwrap();
            cleanup.join.take().unwrap().join().unwrap();
            assert_eq!(peer.read(&mut byte).await.unwrap(), 0);
            assert_eq!(request.await.unwrap().unwrap_err(), "runner_read_owner_stopped");
        }).await.expect("direct async destruction-order fixture did not settle");
    }

    #[tokio::test]
    async fn direct_async_caller_drop_and_panic_settle_resources_before_drain() {
        tokio::time::timeout(Duration::from_secs(5), async {
            for panic_after_input in [false, true] {
                let owner = Arc::new(ReadRequests::default());
                let (request, mut peer) = held_read(owner.clone(), panic_after_input).await;
                if panic_after_input { peer.write_all(b"p").await.unwrap(); }
                else { request.abort(); }
                let error = request.await.unwrap_err();
                assert_eq!(error.is_panic(), panic_after_input);
                assert_eq!(error.is_cancelled(), !panic_after_input);
                let draining = owner.clone();
                tokio::task::spawn_blocking(move || draining.shutdown()).await.unwrap();
                let mut byte = [0u8; 1];
                assert_eq!(peer.read(&mut byte).await.unwrap(), 0);
            }
        }).await.expect("direct request drop fixture did not settle");
    }
}

#[cfg(test)]
mod retained_tests {
    use super::*;
    use std::{io::Read, net::{TcpListener as StdListener, TcpStream as StdStream},
        sync::mpsc, task::{Wake, Waker}, time::Duration};
    use tokio::{io::{AsyncReadExt, AsyncWriteExt}, net::{TcpListener, TcpStream}};

    struct ReleaseAndJoin {
        release: Option<mpsc::Sender<()>>,
        joins: Vec<std::thread::JoinHandle<()>>,
    }
    impl Drop for ReleaseAndJoin {
        fn drop(&mut self) {
            if let Some(release) = self.release.take() { let _ = release.send(()); }
            for join in self.joins.drain(..) { let _ = join.join(); }
        }
    }
    struct HeldSocketDrop {
        socket: Option<StdStream>,
        entered: mpsc::Sender<()>,
        release: mpsc::Receiver<()>,
    }
    impl Drop for HeldSocketDrop {
        fn drop(&mut self) {
            let _ = self.entered.send(());
            // Only this private test controls destruction. A finite fallback
            // also releases the actual socket if the observer assertion fails.
            let _ = self.release.recv_timeout(Duration::from_secs(5));
            drop(self.socket.take());
        }
    }
    fn socket_pair() -> (StdStream, StdStream) {
        let listener = StdListener::bind("127.0.0.1:0").unwrap();
        let stream = StdStream::connect(listener.local_addr().unwrap()).unwrap();
        let (peer, _) = listener.accept().unwrap();
        peer.set_read_timeout(Some(Duration::from_millis(100))).unwrap();
        (stream, peer)
    }
    fn still_open(peer: &mut StdStream) {
        let mut byte = [0u8; 1];
        assert!(matches!(peer.read(&mut byte), Err(e)
            if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut)),
            "owner returned while its held real socket was being destroyed");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn retained_async_settlement_survives_caller_loss_error_and_panic() {
        tokio::time::timeout(Duration::from_secs(12), async {
            for (abandon, outcome) in [(false, "ok"), (true, "ok"), (false, "error"), (false, "panic")] {
                let owner = Arc::new(ReadRequests::default());
                let directory = tempfile::tempdir().unwrap();
                let receipt = directory.path().join("settled");
                let forbidden = directory.path().join("late-admission");
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let address = listener.local_addr().unwrap();
                let request_marker = *uuid::Uuid::new_v4().as_bytes();
                let response_marker = *uuid::Uuid::new_v4().as_bytes();
                let work_owner = owner.clone();
                let saved = receipt.clone();
                let mut caller = Some(tokio::spawn(async move {
                    work_owner.run_retained(async move {
                        let mut stream = TcpStream::connect(address).await.map_err(|e| e.to_string())?;
                        stream.write_all(&request_marker).await.map_err(|e| e.to_string())?;
                        let mut response = [0u8; 16];
                        tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut response))
                            .await.map_err(|_| "private_peer_not_released")?.map_err(|e| e.to_string())?;
                        // An independently released peer supplies these bytes.
                        // This real local settlement is after its held response.
                        std::fs::write(&saved, response).map_err(|e| e.to_string())?;
                        match outcome {
                            "error" => Err("private_accounted_error".to_string()),
                            "panic" => panic!("private retained panic after observed response"),
                            _ => Ok(response),
                        }
                    }).await
                }));
                let (mut peer, _) = listener.accept().await.unwrap();
                let mut observed = [0u8; 16];
                peer.read_exact(&mut observed).await.unwrap();
                assert_eq!(observed, request_marker);
                if abandon {
                    let request = caller.take().unwrap();
                    request.abort();
                    assert!(request.await.unwrap_err().is_cancelled());
                }
                owner.begin_shutdown();
                assert_eq!(owner.run_retained(async move {
                    std::fs::write(forbidden, b"must not execute").map_err(|e| e.to_string())
                }).await.unwrap_err(), "runner_read_owner_stopped");
                assert!(!directory.path().join("late-admission").exists());
                let (finished, completion) = mpsc::channel();
                let draining = owner.clone();
                let join = std::thread::spawn(move || { draining.shutdown(); let _ = finished.send(()); });
                let mut cleanup = ReleaseAndJoin { release: None, joins: vec![join] };
                assert!(!receipt.exists());
                assert_eq!(completion.recv_timeout(Duration::from_millis(100)), Err(mpsc::RecvTimeoutError::Timeout));
                let mut byte = [0u8; 1];
                assert_eq!(peer.try_read(&mut byte).unwrap_err().kind(), std::io::ErrorKind::WouldBlock);
                peer.write_all(&response_marker).await.unwrap();
                completion.recv_timeout(Duration::from_secs(3)).unwrap();
                for join in cleanup.joins.drain(..) { join.join().unwrap(); }
                // Observe the external effects at owner completion, before any
                // await of the caller can mask an early completion registration.
                assert_eq!(std::fs::read(&receipt).unwrap(), response_marker);
                assert_eq!(peer.read(&mut byte).await.unwrap(), 0);
                if let Some(caller) = caller {
                    let result = caller.await.unwrap();
                    match outcome {
                        "error" => assert_eq!(result.unwrap_err(), "private_accounted_error"),
                        "panic" => assert_eq!(result.unwrap_err(), "native_read_worker_failed"),
                        _ => assert_eq!(result.unwrap(), response_marker),
                    }
                }
            }
        }).await.expect("retained settlement fixture did not settle");
    }

    #[test]
    fn retained_unpolled_task_destroys_work_before_completion() {
        struct Noop;
        impl Wake for Noop { fn wake(self: Arc<Self>) {} }
        let owner = Arc::new(ReadRequests::default());
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let (socket, mut peer) = socket_pair();
        let (entered, drop_entered) = mpsc::channel();
        let (release, released) = mpsc::channel();
        let resource = HeldSocketDrop { socket: Some(socket), entered, release: released };
        let polled = Arc::new(AtomicBool::new(false));
        let observed_poll = polled.clone();
        let work = async move {
            observed_poll.store(true, Ordering::SeqCst);
            let _resource = resource;
            std::future::pending::<Result<()>>().await
        };
        let mut caller = Box::pin(owner.run_retained(work));
        let entered_runtime = runtime.enter();
        let waker = Waker::from(Arc::new(Noop));
        let mut context = Context::from_waker(&waker);
        assert!(matches!(caller.as_mut().poll(&mut context), Poll::Pending));
        drop(entered_runtime);
        // The current-thread driver has not run: the actual admitted task is
        // queued, and its original future has never been polled.
        assert!(!polled.load(Ordering::SeqCst));
        drop(caller);
        let (finished, completion) = mpsc::channel();
        let draining = owner.clone();
        let drain = std::thread::spawn(move || { draining.shutdown(); let _ = finished.send(()); });
        let destroy = std::thread::spawn(move || drop(runtime));
        let mut cleanup = ReleaseAndJoin { release: Some(release), joins: vec![destroy, drain] };
        drop_entered.recv_timeout(Duration::from_secs(2)).unwrap();
        assert!(!polled.load(Ordering::SeqCst));
        still_open(&mut peer);
        assert_eq!(completion.recv_timeout(Duration::from_millis(100)), Err(mpsc::RecvTimeoutError::Timeout));
        cleanup.release.take().unwrap().send(()).unwrap();
        completion.recv_timeout(Duration::from_secs(2)).unwrap();
        for join in cleanup.joins.drain(..) { join.join().unwrap(); }
        let mut byte = [0u8; 1];
        assert_eq!(peer.read(&mut byte).unwrap(), 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn retained_undelivered_result_is_destroyed_before_completion() {
        let owner = Arc::new(ReadRequests::default());
        let (socket, mut peer) = socket_pair();
        let (entered, drop_entered) = mpsc::channel();
        let (release, released) = mpsc::channel();
        let resource = HeldSocketDrop { socket: Some(socket), entered, release: released };
        let (started, begun) = tokio::sync::oneshot::channel();
        let (settle, settled) = tokio::sync::oneshot::channel();
        let task_owner = owner.clone();
        let caller = tokio::spawn(async move {
            task_owner.run_retained(async move {
                let _ = started.send(());
                settled.await.map_err(|_| "private_settlement_not_released")?;
                Ok(resource)
            }).await
        });
        begun.await.unwrap();
        caller.abort();
        let cancelled = caller.await;
        assert!(matches!(cancelled, Err(error) if error.is_cancelled()));
        let (finished, completion) = mpsc::channel();
        let draining = owner.clone();
        let join = std::thread::spawn(move || { draining.shutdown(); let _ = finished.send(()); });
        let mut cleanup = ReleaseAndJoin { release: Some(release), joins: vec![join] };
        settle.send(()).unwrap();
        // This is the actual result's Drop, not the already completed future.
        // Its receiver disappeared, but its resource cannot outlive the owner.
        drop_entered.recv_timeout(Duration::from_secs(2)).unwrap();
        still_open(&mut peer);
        assert_eq!(completion.recv_timeout(Duration::from_millis(100)), Err(mpsc::RecvTimeoutError::Timeout));
        cleanup.release.take().unwrap().send(()).unwrap();
        completion.recv_timeout(Duration::from_secs(2)).unwrap();
        for join in cleanup.joins.drain(..) { join.join().unwrap(); }
        let mut byte = [0u8; 1];
        assert_eq!(peer.read(&mut byte).unwrap(), 0);
    }
}
