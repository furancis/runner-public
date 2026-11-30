#![cfg_attr(windows, windows_subsystem = "windows")]
//! Optional, task-lifetime Evcxr adapter. No listener or independent scheduler.
//! Trusted Rust code retains the caller's privileges; IDs are scope bindings, not a sandbox.
use runner_mcp::{platform::OwnedProcess, process_policy::ProcessLimits};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{collections::{BTreeMap, HashMap}, env, fs::{self, File}, io::{self, BufRead, Read, Write},
    path::PathBuf, sync::{Arc, atomic::{AtomicBool, Ordering}, mpsc::{self, Receiver, SyncSender}},
    thread, time::{Duration, Instant}};
use uuid::Uuid;

const EVCXR_SHA: &str = "6bde9ca5868b80a51f285f3b68450a574eaaa8f41ee0ae07f636dcc5adec207c";
const MAX_REQUEST: usize = 1_048_576;
const MAX_OUTPUT: usize = 1_048_576;
const PROMPT: &[u8] = b"\x1b[33m>> \x1b[0m";
type Result<T> = std::result::Result<T, String>;


// Reuse the resident's kernel-mutex pattern, scoped to one task/session rather than globally.
#[cfg(windows)] struct SessionLease(windows_sys::Win32::Foundation::HANDLE);
#[cfg(windows)] impl SessionLease {
    fn acquire(task:&str,session:&str)->Result<Self>{
        use windows_sys::Win32::{Foundation::{CloseHandle,GetLastError,ERROR_ALREADY_EXISTS},System::Threading::CreateMutexW};
        let key=hex::encode(Sha256::digest(format!("{task}\0{session}").as_bytes()));
        let name:Vec<u16>=format!("Local\\RunnerRustRepl-{key}").encode_utf16().chain(Some(0)).collect();
        unsafe {let handle=CreateMutexW(std::ptr::null(),0,name.as_ptr());
            if handle.is_null(){return Err("session_lease_unavailable".into());}
            if GetLastError()==ERROR_ALREADY_EXISTS {CloseHandle(handle);return Err("session_already_owned".into());}
            Ok(Self(handle))}
    }
}
#[cfg(windows)] impl Drop for SessionLease {fn drop(&mut self){unsafe{windows_sys::Win32::Foundation::CloseHandle(self.0);}}}
#[cfg(not(windows))] struct SessionLease;
#[cfg(not(windows))] impl SessionLease {fn acquire(_: &str,_: &str)->Result<Self>{Err("qualified_windows_host_required".into())}}

struct Options { task: String, session: String, cwd: PathBuf, scratch: PathBuf, evcxr: PathBuf }
fn identifier(value: &str) -> bool { !value.is_empty() && value.len() <= 240 && !value.contains('\0') }
impl Options {
    fn parse() -> Result<Self> {
        let args: Vec<String> = env::args().skip(1).collect();
        if args.len() != 10 { return Err("expected --task ID --session ID --cwd DIR --scratch DIR --evcxr EXE".into()); }
        let mut values = HashMap::new();
        for pair in args.chunks(2) {
            if !["--task","--session","--cwd","--scratch","--evcxr"].contains(&pair[0].as_str()) || values.insert(pair[0].clone(),pair[1].clone()).is_some() {
                return Err("unknown_or_duplicate_argument".into());
            }
        }
        let get=|key: &str| values.get(key).cloned().ok_or_else(||format!("missing_argument:{key}"));
        let result=Self {task:get("--task")?,session:get("--session")?,cwd:PathBuf::from(get("--cwd")?),scratch:PathBuf::from(get("--scratch")?),evcxr:PathBuf::from(get("--evcxr")?)};
        if !identifier(&result.task) || !identifier(&result.session) {return Err("invalid_owner_identity".into());}
        if !result.cwd.is_absolute() || !result.cwd.is_dir() || !result.scratch.is_absolute() || !result.evcxr.is_absolute() {return Err("existing_absolute_cwd_and_absolute_runtime_paths_required".into());}
        if hex::encode(Sha256::digest(fs::read(&result.evcxr).map_err(|e|e.to_string())?)) != EVCXR_SHA {return Err("evcxr_binary_identity_mismatch".into());}
        Ok(result)
    }
}

enum Stream { Out(Vec<u8>), Err(Vec<u8>), Closed }
fn drain(mut file: File, out: bool, sender: SyncSender<Stream>) -> Result<thread::JoinHandle<()>> {
    thread::Builder::new().name((if out {"evcxr-stdout"} else {"evcxr-stderr"}).into()).spawn(move || {
        let mut bytes=[0u8;8192];
        loop {
            match file.read(&mut bytes) {
                Ok(0)|Err(_) => {let _=sender.send(Stream::Closed);break;},
                Ok(n) => {let value=if out {Stream::Out(bytes[..n].to_vec())} else {Stream::Err(bytes[..n].to_vec())}; if sender.send(value).is_err(){break;}}
            }
        }
    }).map_err(|_|"evaluator_stream_closed".into())
}
struct Capture { out: Vec<u8>, err: Vec<u8>, seen_out: u64, seen_err: u64, tail: Vec<u8>, statuses: Vec<bool>, nonce_seen: bool, previous: u8, limit: usize }
impl Capture {
    fn new(limit: usize) -> Self {Self{out:Vec::new(),err:Vec::new(),seen_out:0,seen_err:0,tail:Vec::new(),statuses:Vec::new(),nonce_seen:false,previous:0,limit}}
    fn append(&mut self, bytes: &[u8], stdout: bool, nonce: &[u8]) {
        if !stdout {
            self.seen_err+=bytes.len() as u64;
            self.err.extend_from_slice(&bytes[..bytes.len().min(self.limit.saturating_sub(self.err.len()))]); return;
        }
        self.seen_out+=bytes.len() as u64;
        self.out.extend_from_slice(&bytes[..bytes.len().min(self.limit.saturating_sub(self.out.len()))]);
        for &byte in bytes {
            if self.previous==0xc2 && (byte==0x91 || byte==0x92) && self.statuses.len()<16 {self.statuses.push(byte==0x91);}
            self.previous=byte;
        }
        self.tail.extend_from_slice(bytes);
        if !nonce.is_empty() && self.tail.windows(nonce.len()).any(|w|w==nonce) {self.nonce_seen=true;}
        if self.tail.len()>512 {self.tail.drain(..self.tail.len()-512);}
    }
    fn finished(&self) -> bool {self.nonce_seen && self.statuses.len()>=2 && (self.tail.ends_with(PROMPT)||self.tail.ends_with(b">> "))}
}
fn clean(bytes: &[u8]) -> String {
    let value=String::from_utf8_lossy(bytes);
    let bytes=value.as_bytes(); let mut result=String::new(); let mut i=0;
    while i<bytes.len() {
        if bytes[i..].starts_with(b"\x1b[") {
            let mut j=i+2;
            while j<bytes.len() && (0x30..=0x3f).contains(&bytes[j]) {j+=1;}
            while j<bytes.len() && (0x20..=0x2f).contains(&bytes[j]) {j+=1;}
            if j<bytes.len() && (0x40..=0x7e).contains(&bytes[j]) {i=j+1;continue;}
        }
        let c=value[i..].chars().next().unwrap();result.push(c);i+=c.len_utf8();
    }
    result.replace("\u{91}>> ", "").replace("\u{92}>> ", "").trim().to_owned()
}
fn bounded(text: String, bytes: usize) -> (String,bool) {
    if text.len()<=bytes {return (text,false);}
    let mut end=bytes;while !text.is_char_boundary(end){end-=1;}(text[..end].to_owned(),true)
}
fn timing(text: &str, label: &str) -> Option<u64> {
    let starts=std::iter::once(0).chain(text.match_indices('\n').map(|(i,_)|i+1));
    for start in starts {
        let mut positions=vec![start]; let mut pos=start;
        for c in text[start..].chars() { if !runner_mcp::char_classes::is_space(c) {break;} pos+=c.len_utf8();positions.push(pos); }
        for pos in positions.into_iter().rev() {
            let Some(after)=text[pos..].strip_prefix(label).and_then(|s|s.strip_prefix(": ")) else {continue;};
            let end=after.char_indices().take_while(|(_,c)|runner_mcp::char_classes::is_decimal(*c)).map(|(i,c)|i+c.len_utf8()).last().unwrap_or(0);
            if end==0 {continue;}
            let Some(tail)=after[end..].strip_prefix("ms") else {continue;};
            let line_end=tail.trim_start_matches(|c|runner_mcp::char_classes::is_space(c) && c!='\n');
            if line_end.is_empty() || line_end.starts_with('\n') {
                return after[..end].parse().ok();
            }
        }
    }
    None
}
fn has_compile_diagnostic(text: &str) -> bool {
    text.as_bytes().windows(7).any(|w| w[0]==b'[' && w[1]==b'E' && w[2..6].iter().all(u8::is_ascii_digit) && w[6]==b']')
}
#[cfg(test)]
mod parser_tests {
    use super::*;
    #[test]
    fn ansi_sequences_and_malformed_suffixes() {
        assert_eq!(clean(b"  \x1b[31mred\x1b[0m \x1b[?25l!  "), "red !");
        assert_eq!(clean(b"a\x1b[31 b\x1b[?broken"), "aroken");
        assert_eq!(clean(b"a\x1b[31"), "a\x1b[31");
        assert_eq!(clean("\u{91}>> hello \u{92}>> ".as_bytes()), "hello");
    }
    #[test]
    fn timing_captures_first_complete_line() {
        assert_eq!(timing("noise\n  Final compile: 42ms  \n", "Final compile"), Some(42));
        assert_eq!(timing("Execution: 7ms suffix\nExecution: 5ms", "Execution"), Some(5));
        assert_eq!(timing("\n label\npart: 9ms\n", "label\npart"), Some(9));
        assert_eq!(timing("xExecution: 3ms", "Execution"), None);
        assert_eq!(timing("Execution: １２ms\nExecution: 3ms", "Execution"), None);
        assert_eq!(timing("Execution: 18446744073709551616ms", "Execution"), None);
    }
    #[test]
    fn compile_diagnostic_four_ascii_digits() {
        for text in ["[E0123]", "error[E9999]", "prefix[E0000]tail"] { assert!(has_compile_diagnostic(text)); }
        for text in ["[E123]", "[E12345]", "[e1234]", "[E１２３４]"] { assert!(!has_compile_diagnostic(text)); }
    }
}
struct Evaluated { success: bool, stdout: String, stderr: String, out_seen: u64, err_seen: u64, out_truncated: bool, err_truncated: bool, compile_ms: Option<u64>, execution_ms: Option<u64> }
struct Runtime {
    process: OwnedProcess,
    stream: Receiver<Stream>,
    readers: Vec<thread::JoinHandle<()>>,
    scratch: PathBuf,
}
impl Runtime {
    fn start(options: &Options) -> Result<Self> {
        fs::create_dir_all(&options.scratch).map_err(|e|e.to_string())?;
        let scratch=options.scratch.join(format!("rust-{}",Uuid::new_v4()));
        fs::create_dir(&scratch).map_err(|e|e.to_string())?;
        let temp=scratch.join("temp");let config=scratch.join("config");
        fs::create_dir(&temp).map_err(|e|e.to_string())?;fs::create_dir(&config).map_err(|e|e.to_string())?;
        let mut environment: BTreeMap<String,String>=env::vars().collect();
        for (name,path) in [("TEMP",&temp),("TMP",&temp),("EVCXR_CONFIG_DIR",&config)] {environment.retain(|key,_|!key.eq_ignore_ascii_case(name));environment.insert(name.into(),path.to_string_lossy().into());}
        environment.insert("CARGO_TERM_COLOR".into(),"never".into());
        environment.insert("GIT_TERMINAL_PROMPT".into(),"0".into());environment.insert("GCM_INTERACTIVE".into(),"Never".into());
        let args=vec!["--disable-readline".into(),"--ide-mode".into()];
        // These local limits never lift any stricter inherited Runner/Node limit.
        let process=match OwnedProcess::spawn_with_limits(&options.evcxr,&args,&environment,&options.cwd,ProcessLimits::default()) {
            Ok(process)=>process,Err(error)=>{let _=fs::remove_dir_all(&scratch);return Err(error);}
        };
        let(tx,stream)=mpsc::sync_channel(32);
        // Own the process and scratch before starting any reader, so a partial
        // startup failure follows the same cleanup as an invalidated runtime.
        let mut runtime=Self{process,stream,readers:Vec::new(),scratch};
        let stdout=runtime.process.stdout.take().ok_or("stdout_missing")?;
        runtime.readers.push(drain(stdout,true,tx.clone())?);
        let stderr=runtime.process.stderr.take().ok_or("stderr_missing")?;
        runtime.readers.push(drain(stderr,false,tx)?);
        Ok(runtime)
    }
    fn evaluate(&mut self, code: &str, deadline: Instant, cancelled: &AtomicBool, output_limit: usize) -> Result<Evaluated> {
        let nonce=format!("RUNNER_RUST_BARRIER_{}",Uuid::new_v4().simple());
        let wire=format!("{}\n\"{}\"\n",code.replace('\r',"").replace('\n',"\u{2028}"),nonce);
        let interrupted=|| {
            if cancelled.load(Ordering::SeqCst) {Some("parent_closed")}
            else if Instant::now()>=deadline {Some("evaluation_timeout")}
            else {None}
        };
        if let Some(error)=interrupted() {self.process.terminate();return Err(error.into());}
        let Some(mut stdin)=self.process.stdin.take() else {
            self.process.terminate();return Err("evaluator_stdin_closed".into());
        };
        let (written,write_result)=mpsc::sync_channel(1);
        let writer=match thread::Builder::new().name("evcxr-stdin".into()).spawn(move || {
            let result=stdin.write_all(wire.as_bytes()).and_then(|_|stdin.flush());
            let _=written.send((stdin,result));
        }) {
            Ok(writer)=>writer,
            Err(_)=>{self.process.terminate();return Err("evaluator_stdin_closed".into());}
        };
        let mut returned_stdin=None;
        let mut capture=Capture::new((output_limit+2048).max(65536).min(MAX_OUTPUT+2048));
        let outcome=(|| -> Result<()> {
            loop {
                if let Some(error)=interrupted() {return Err(error.into());}
                if returned_stdin.is_none() {
                    match write_result.try_recv() {
                        Ok((stdin,Ok(())))=>returned_stdin=Some(stdin),
                        Ok((_,Err(_)))|Err(mpsc::TryRecvError::Disconnected)=>
                            return Err("evaluator_stdin_closed".into()),
                        Err(mpsc::TryRecvError::Empty)=>{},
                    }
                }
                if returned_stdin.is_some() && capture.finished() {break;}
                // Drain output while the input writer is pending. A full
                // bounded output channel must not prevent the peer reading.
                let wait=Duration::from_millis(25).min(deadline.saturating_duration_since(Instant::now()));
                match self.stream.recv_timeout(wait) {
                    Ok(Stream::Out(bytes))=>capture.append(&bytes,true,nonce.as_bytes()),
                    Ok(Stream::Err(bytes))=>capture.append(&bytes,false,nonce.as_bytes()),
                    Ok(Stream::Closed)=> {if self.process.exited(){return Err("evaluator_exited".into());}},
                    Err(mpsc::RecvTimeoutError::Disconnected)=>return Err("evaluator_stream_closed".into()),
                    Err(mpsc::RecvTimeoutError::Timeout)=> {if self.process.exited(){return Err("evaluator_exited".into());}}
                }
            }
            // Drain already queued stderr without admitting another command.
            for _ in 0..32 {let Ok(event)=self.stream.try_recv() else {break;};match event {
                Stream::Out(bytes)=>capture.append(&bytes,true,nonce.as_bytes()),
                Stream::Err(bytes)=>capture.append(&bytes,false,nonce.as_bytes()),Stream::Closed=>{}
            }}
            if let Some(error)=interrupted() {return Err(error.into());}
            if capture.statuses.len()!=2 || capture.statuses[1]!=true {return Err("protocol_corruption".into());}
            Ok(())
        })();
        // Killing the owned tree releases a blocked input write. Never join
        // that worker first or return a still-running invalidated evaluator.
        if outcome.is_err() {self.process.terminate();}
        if writer.join().is_err() {
            self.process.terminate();return Err("evaluator_stdin_closed".into());
        }
        outcome?;
        self.process.stdin=returned_stdin;
        let full=String::from_utf8_lossy(&capture.out);
        let barrier=format!("\"{nonce}\"");
        let prefix=full.find(&barrier).map_or(full.as_ref(),|index|&full[..index]);
        let stdout=clean(prefix.as_bytes());let stderr=clean(&capture.err);
        let compile_ms=timing(&stdout,"Final compile");let execution_ms=timing(&stdout,"Execution");
        let (stdout,out_cut)=bounded(stdout,output_limit);let(stderr,err_cut)=bounded(stderr,output_limit);
        Ok(Evaluated{success:capture.statuses[0],stdout,stderr,out_seen:capture.seen_out,err_seen:capture.seen_err,
            out_truncated:out_cut||capture.seen_out>capture.out.len() as u64,err_truncated:err_cut||capture.seen_err>capture.err.len() as u64,compile_ms,execution_ms})
    }
}
impl Drop for Runtime {
    fn drop(&mut self){
        self.process.terminate();
        // A reader may be blocked sending to the bounded channel. Releasing
        // the receiver must precede joining it, even after the peer is dead.
        let (_,empty)=mpsc::sync_channel(1);
        drop(std::mem::replace(&mut self.stream,empty));
        let end=Instant::now()+Duration::from_secs(2);
        while !self.process.tree_exited() && Instant::now()<end {thread::sleep(Duration::from_millis(10));}
        for reader in self.readers.drain(..) {let _=reader.join();}
        let _=fs::remove_dir_all(&self.scratch);
    }
}
struct State { options: Options, generation: String, runtime: Option<Runtime>, reset_required: bool, receipts: HashMap<String,(String,Value)> }
impl State {
    fn new(options: Options)->Self {Self{options,generation:Uuid::new_v4().to_string(),runtime:None,reset_required:false,receipts:HashMap::new()}}
    fn invalidate(&mut self){self.runtime.take();self.reset_required=true;self.generation=Uuid::new_v4().to_string();}
    fn finish(&self,mut response:Value,id:&str)->Value {
        response["request_id"]=json!(id);response["task_id"]=json!(self.options.task);response["session_id"]=json!(self.options.session);
        response["current_generation"]=json!(self.generation);response["initialized"]=json!(self.runtime.is_some());response["reset_required"]=json!(self.reset_required);response
    }
    fn call(&mut self,input:Value,cancelled:&AtomicBool)->Value {
        let id=input.get("request_id").and_then(Value::as_str).unwrap_or("").to_owned();
        if input["task_id"].as_str()!=Some(self.options.task.as_str()) || input["session_id"].as_str()!=Some(self.options.session.as_str()) {return json!({"ok":false,"error":"owner_mismatch","request_id":id});}
        if !identifier(&id) {return self.finish(json!({"ok":false,"error":"invalid_request_id"}),&id);}
        let digest=hex::encode(Sha256::digest(serde_json::to_vec(&input).unwrap()));
        if let Some((old,receipt))=self.receipts.get(&id) {
            if old!=&digest {return self.finish(json!({"ok":false,"error":"request_id_conflict"}),&id);}
            let mut response=receipt.clone();response["replayed"]=json!(true);return self.finish(response,&id);
        }
        let op=input["op"].as_str().unwrap_or("");
        let response=if op!="describe" && input["generation"].as_str()!=Some(self.generation.as_str()) {
            json!({"ok":false,"error":"stale_generation"})
        } else {self.execute(op,&input,cancelled)};
        let response=self.finish(response,&id);self.receipts.insert(id,(digest,response.clone()));response
    }
    fn execute(&mut self,op:&str,input:&Value,cancelled:&AtomicBool)->Value {
        match op {
            "describe"=>json!({"ok":true,"adapter":"runner-rust-repl/v1","evcxr":"0.22.0","generation":self.generation,"helper_pid":std::process::id(),"evaluator_pid":self.runtime.as_ref().map(|r|r.process.pid),"heap_durable":false,"auto_replay":false,"sandbox":"inherits caller; not an independent OS sandbox","resource_usage":self.runtime.as_ref().and_then(|r|r.process.resource_usage().ok())}),
            "reset"=>{self.runtime.take();self.reset_required=false;self.generation=Uuid::new_v4().to_string();json!({"ok":true,"generation":self.generation,"heap_cleared":true})},
            "release"=>{self.invalidate();json!({"ok":true,"released":true})},
            "evaluate"=>self.evaluate(input,cancelled),
            _=>json!({"ok":false,"error":"unknown_operation"})
        }
    }
    fn evaluate(&mut self,input:&Value,cancelled:&AtomicBool)->Value {
        if self.reset_required {return json!({"ok":false,"error":"reset_required","invalidated":true});}
        let Some(code)=input["code"].as_str() else{return json!({"ok":false,"error":"code_required"});};
        if code.trim().is_empty() || code.contains('\u{2028}') {return json!({"ok":false,"error":"empty_code_or_reserved_line_separator"});}
        let command=code.trim_start().split_whitespace().next().unwrap_or("");
        if [":clear",":reset",":quit",":restart",":reload"].contains(&command){return json!({"ok":false,"error":"use_explicit_reset_or_release"});}
        let timeout=match input.get("timeout_ms") {None=>120000,Some(v)=>match v.as_u64(){Some(n)=>n,None=>return json!({"ok":false,"error":"invalid_timeout_or_output_limit"})}};
        let limit=match input.get("max_output_bytes") {None=>8192,Some(v)=>match v.as_u64(){Some(n)=>n as usize,None=>return json!({"ok":false,"error":"invalid_timeout_or_output_limit"})}};
        if timeout==0 || timeout>300000 || limit==0 || limit>MAX_OUTPUT {return json!({"ok":false,"error":"invalid_timeout_or_output_limit"});}
        let start=Instant::now();let deadline=start+Duration::from_millis(timeout);let mut startup_ms=0u128;
        if self.runtime.is_none() {
            let runtime=Runtime::start(&self.options).and_then(|mut r|{let result=r.evaluate(":timing",deadline,cancelled,8192)?;if !result.success{return Err("evaluator_initialization_failed".into());}Ok(r)});
            match runtime {Ok(runtime)=>self.runtime=Some(runtime),Err(error)=>{self.invalidate();return json!({"ok":false,"error":error,"invalidated":true,"duration_ms":start.elapsed().as_millis()});}}
            startup_ms=start.elapsed().as_millis();
        }
        match self.runtime.as_mut().unwrap().evaluate(code,deadline,cancelled,limit) {
            Ok(result)=>{
                // The pinned CLI supplies textual compiler diagnostics rather than typed errors.
                // Preserve demonstrated compile failures; other failures conservatively lose the heap.
                let compile_failure=has_compile_diagnostic(&result.stdout)
                    || result.stdout.contains("Error: expected") || result.stderr.contains("error: expected");
                let invalidated=!result.success && !compile_failure;
                if invalidated {self.invalidate();}
                json!({"ok":result.success,"error":if result.success{None}else{Some("evaluation_failed")},"invalidated":invalidated,
                    "stdout":result.stdout,"stderr":result.stderr,"stdout_truncated":result.out_truncated,"stderr_truncated":result.err_truncated,
                    "stdout_bytes_observed":result.out_seen,"stderr_bytes_observed":result.err_seen,"startup_ms":startup_ms,
                    "duration_ms":start.elapsed().as_millis(),"evcxr_reported_compile_ms":result.compile_ms,"evcxr_reported_execution_ms":result.execution_ms})
            },
            Err(error)=>{self.invalidate();json!({"ok":false,"error":error,"invalidated":true,"duration_ms":start.elapsed().as_millis(),"startup_ms":startup_ms})}
        }
    }
}

enum Incoming { Request(Value), Invalid }
fn run()->Result<()> {
    let options=Options::parse()?;let _lease=SessionLease::acquire(&options.task,&options.session)?;let mut state=State::new(options);
    let closed=Arc::new(AtomicBool::new(false));let input_closed=closed.clone();let(tx,rx)=mpsc::sync_channel(4);
    thread::spawn(move||{
        let stdin=io::stdin();let mut reader=stdin.lock();
        loop {
            let mut line=Vec::new();let mut oversized=false;
            loop {
                let available=match reader.fill_buf(){Ok(b)=>b,Err(_)=>{input_closed.store(true,Ordering::SeqCst);return;}};
                if available.is_empty(){input_closed.store(true,Ordering::SeqCst);return;}
                let end=available.iter().position(|b|*b==b'\n').map(|i|i+1).unwrap_or(available.len());
                let newline=available[end-1]==b'\n';
                if !oversized && line.len()+end<=MAX_REQUEST {line.extend_from_slice(&available[..end]);}else{oversized=true;}
                reader.consume(end);if newline{break;}
            }
            let event=if oversized{Incoming::Invalid}else{serde_json::from_slice(&line).map(Incoming::Request).unwrap_or(Incoming::Invalid)};
            if tx.send(event).is_err(){return;}
        }
    });
    let stdout=io::stdout();let mut output=stdout.lock();
    while let Ok(event)=rx.recv(){
        if closed.load(Ordering::SeqCst){break;}
        let response=match event {Incoming::Request(value)=>state.call(value,&closed),Incoming::Invalid=>json!({"ok":false,"error":"invalid_or_oversized_request"})};
        serde_json::to_writer(&mut output,&response).map_err(|e|e.to_string())?;
        output.write_all(b"\n").map_err(|e|e.to_string())?;output.flush().map_err(|e|e.to_string())?;
    }
    state.runtime.take();Ok(())
}
fn main(){if let Err(error)=run(){eprintln!("{}",json!({"ok":false,"error":error}));std::process::exit(1);}}

#[cfg(test)] mod tests {
    use super::*;
    #[test]fn marker_and_barrier_survive_split_chunks(){let mut c=Capture::new(1000);for b in [b"42\n\xc2".as_slice(),b"\x91\x1b[33m>> \x1b[0m\"NON".as_slice(),b"CE\"\n\xc2\x91\x1b[33m>> \x1b[0m".as_slice()]{c.append(b,true,b"NONCE");}assert!(c.finished());assert_eq!(c.statuses,vec![true,true]);}
    #[test]fn output_limit_preserves_utf8(){let(t,cut)=bounded("é😀word".into(),5);assert_eq!(t,"é");assert!(cut);}
    #[test]fn capture_is_bounded_while_counting_all_output(){let mut c=Capture::new(16);c.append(&vec![b'x';1000],true,b"NO");assert_eq!(c.out.len(),16);assert_eq!(c.seen_out,1000);}
}


#[cfg(all(test,target_os="linux"))]
mod native_pipe_tests {
    use super::*;

    // These fixtures exercise the private Runtime on real owned pipes. They do
    // not admit the optional Windows CLI on Linux or replace the pinned Evcxr.
    fn live_identity(pid:u32)->Option<String> {
        let stat=fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        let fields:Vec<_>=stat.rsplit_once(") ")?.1.split_whitespace().collect();
        if matches!(*fields.first()?,"Z"|"X") {return None;}
        fields.get(19).map(|value|value.to_string())
    }
    fn fixture(body:&str,capacity:usize)->(tempfile::TempDir,Runtime,SyncSender<Stream>,String) {
        let root=tempfile::tempdir().unwrap();
        let scratch=root.path().join("runtime-owned");fs::create_dir(&scratch).unwrap();
        let python=PathBuf::from(env::var_os("RUNNER_TEST_PYTHON")
            .expect("RUNNER_TEST_PYTHON must name the fixture interpreter"));
        assert!(env::var_os("RUNNER_CGROUP_ROOT").is_some(),"explicit delegated process custody required");
        let code=format!("import os,sys,time,json,hashlib\nfrom pathlib import Path\nroot=Path(sys.argv[1])\n(root/'ready').write_text(str(os.getpid()))\n{body}");
        let args=vec!["-I".into(),"-B".into(),"-u".into(),"-c".into(),code,
            root.path().to_string_lossy().into_owned()];
        let environment:BTreeMap<String,String>=env::vars().collect();
        let process=OwnedProcess::spawn_with_limits(&python,&args,&environment,root.path(),ProcessLimits::default()).unwrap();
        let(tx,stream)=mpsc::sync_channel(capacity);
        let mut runtime=Runtime{process,stream,readers:Vec::new(),scratch};
        let stdout=runtime.process.stdout.take().unwrap();
        runtime.readers.push(drain(stdout,true,tx.clone()).unwrap());
        let stderr=runtime.process.stderr.take().unwrap();
        runtime.readers.push(drain(stderr,false,tx.clone()).unwrap());
        let end=Instant::now()+Duration::from_secs(5);
        let pid=runtime.process.pid.to_string();
        while !fs::read_to_string(root.path().join("ready")).is_ok_and(|value|value==pid) {
            assert!(Instant::now()<end&&!runtime.process.exited(),"fixture peer never became ready");
            thread::sleep(Duration::from_millis(5));
        }
        let identity=live_identity(runtime.process.pid).expect("fixture peer must have an actual kernel lifetime");
        (root,runtime,tx,identity)
    }
    fn finish(runtime:Runtime,identity:String) {
        let pid=runtime.process.pid;
        let scratch=runtime.scratch.clone();
        let(done,finished)=mpsc::channel();
        thread::spawn(move || {drop(runtime);let _=done.send(());});
        finished.recv_timeout(Duration::from_secs(5)).expect("runtime readers did not settle after owned process termination");
        assert_ne!(live_identity(pid),Some(identity),"the owned peer survived runtime cleanup");
        assert!(!scratch.exists(),"runtime scratch remained after all workers settled");
    }
    fn large_code()->String {format!("/*{}*/ 1+1","x".repeat(589824))}

    #[test]
    #[ignore="requires explicit delegated Linux custody and RUNNER_TEST_PYTHON"]
    fn input_deadline_stops_a_peer_that_never_reads() {
        let(_root,mut runtime,_sender,identity)=fixture("time.sleep(30)\n",32);
        let started=Instant::now();
        let result=runtime.evaluate(&large_code(),started+Duration::from_millis(200),&AtomicBool::new(false),8192);
        assert_eq!(result.err().as_deref(),Some("evaluation_timeout"));
        assert!(started.elapsed()<Duration::from_secs(2),"native deadline waited for the unread pipe");
        assert!(runtime.process.exited(),"evaluate returned before terminating its invalidated peer");
        finish(runtime,identity);
    }

    #[test]
    #[ignore="requires explicit delegated Linux custody and RUNNER_TEST_PYTHON"]
    fn caller_close_stops_a_peer_that_never_reads() {
        let(_root,mut runtime,_sender,identity)=fixture("time.sleep(30)\n",32);
        let closed=Arc::new(AtomicBool::new(false));
        let flag=closed.clone();
        let toggle=thread::spawn(move || {thread::sleep(Duration::from_millis(100));flag.store(true,Ordering::SeqCst);});
        let started=Instant::now();
        let result=runtime.evaluate(&large_code(),started+Duration::from_secs(10),&closed,8192);
        toggle.join().unwrap();
        assert_eq!(result.err().as_deref(),Some("parent_closed"));
        assert!(started.elapsed()<Duration::from_secs(2),"caller close waited for the unread pipe");
        assert!(runtime.process.exited(),"caller-close acknowledgement left its peer running");
        finish(runtime,identity);
    }

    #[test]
    #[ignore="requires explicit delegated Linux custody and RUNNER_TEST_PYTHON"]
    fn large_input_and_output_progress_and_reuse_the_same_pipe() {
        let body=r#"for index in range(2):
    first=sys.stdin.buffer.read(1)
    assert len(first)==1
    sys.stdout.buffer.write(b'x' * 1048576)
    sys.stdout.buffer.flush()
    code=first+sys.stdin.buffer.readline()
    barrier=sys.stdin.buffer.readline()
    (root/f'received-{index}.json').write_text(json.dumps({'bytes':len(code),'sha256':hashlib.sha256(code).hexdigest(),'pid':os.getpid()}))
    sys.stdout.buffer.write(b'\xc2\x91>> ' + barrier + b'\xc2\x91>> ')
    sys.stdout.buffer.flush()
time.sleep(30)
"#;
        let(root,mut runtime,_sender,identity)=fixture(body,32);
        let pid=runtime.process.pid;
        for index in 0..2 {
            let code=format!("{}\n// request {index}",large_code());
            let result=runtime.evaluate(&code,Instant::now()+Duration::from_secs(5),&AtomicBool::new(false),4096).unwrap();
            assert!(result.success&&result.out_truncated);
            assert!(result.out_seen>=1048576);
            let received:Value=serde_json::from_slice(&fs::read(root.path().join(format!("received-{index}.json"))).unwrap()).unwrap();
            let delivered=format!("{}\n",code.replace('\r',"").replace('\n',"\u{2028}"));
            assert_eq!(received["sha256"],hex::encode(Sha256::digest(delivered.as_bytes())));
            assert_eq!(received["bytes"],delivered.len());
            assert_eq!(received["pid"],pid);
            assert_eq!(live_identity(pid).as_deref(),Some(identity.as_str()));
        }
        finish(runtime,identity);
    }

    #[test]
    #[ignore="requires explicit delegated Linux custody and RUNNER_TEST_PYTHON"]
    fn runtime_drop_releases_readers_waiting_on_a_full_channel() {
        let(_root,runtime,sender,identity)=fixture("time.sleep(30)\n",1);
        // Fill the real reader channel before terminating the silent peer.
        // Both OS readers must send EOF to it; joining before Receiver drop
        // would block regardless of which reader reaches that send first.
        sender.send(Stream::Out(vec![b'x'])).unwrap();
        finish(runtime,identity);
    }
}
