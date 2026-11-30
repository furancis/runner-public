//! A retained client of the installed Node/CUA MCP runtime. No evaluator copy.
use crate::{canonical::Canonical,config::Config,files::redact,platform::OwnedProcess,Result};
use serde_json::{json,Value};
use std::{io::{BufRead,BufReader,Read,Write},sync::{Arc,Mutex,atomic::{AtomicBool,Ordering},mpsc::{self,Receiver}},time::{Duration,Instant}};
const MAX_FRAME:usize=8*1024*1024;

// A single writer owns stdin for the life of this kernel. The requesting
// thread must never make a blocking pipe write: a hostile or stalled child
// might stop reading indefinitely. On a write timeout the owning Kernel kills
// its Windows Job Object and invalidates the request, without any replay.
struct InputFrame { bytes:Vec<u8>, ack:mpsc::SyncSender<Result<()>> }
struct BoundedInput { sender:mpsc::SyncSender<InputFrame> }
impl BoundedInput {
    fn new(mut stdin:std::fs::File)->Self {
        let (sender,rx)=mpsc::sync_channel::<InputFrame>(1);
        std::thread::spawn(move||{
            while let Ok(frame)=rx.recv(){
                let result=stdin.write_all(&frame.bytes)
                    .and_then(|_|stdin.flush())
                    .map_err(|e|format!("upstream_write_failed:{e}"));
                let failed=result.is_err();
                let _=frame.ack.send(result);
                if failed { break; }
            }
        });
        Self{sender}
    }
    fn write(&self,bytes:Vec<u8>,deadline:Instant,cancel:&AtomicBool)->Result<()> {
        let (ack_tx,ack_rx)=mpsc::sync_channel(1);
        let mut frame=InputFrame{bytes,ack:ack_tx};
        loop {
            if cancel.load(Ordering::SeqCst){return Err("cell_cancelled_kernel_invalidated_no_replay".into());}
            if Instant::now()>=deadline{return Err("upstream_write_deadline_kernel_invalidated_no_replay".into());}
            match self.sender.try_send(frame) {
                Ok(())=>break,
                Err(mpsc::TrySendError::Full(pending))=>{frame=pending;std::thread::sleep(Duration::from_millis(10));},
                Err(mpsc::TrySendError::Disconnected(_))=>return Err("upstream_writer_disconnected_kernel_invalidated_no_replay".into()),
            }
        }
        loop {
            if cancel.load(Ordering::SeqCst){return Err("cell_cancelled_kernel_invalidated_no_replay".into());}
            let now=Instant::now();
            if now>=deadline{return Err("upstream_write_deadline_kernel_invalidated_no_replay".into());}
            match ack_rx.recv_timeout(deadline.duration_since(now).min(Duration::from_millis(25))){
                Ok(result)=>return result,
                Err(mpsc::RecvTimeoutError::Disconnected)=>return Err("upstream_writer_disconnected_kernel_invalidated_no_replay".into()),
                Err(mpsc::RecvTimeoutError::Timeout)=>{},
            }
        }
    }
}
pub struct Kernel {
    pub canonical:Canonical,
    process:OwnedProcess,
    writer:BoundedInput,
    rx:Receiver<Result<Value>>,
    stderr:Arc<Mutex<String>>,
    seq:u64,
    pub initialize:Value,
    pub tools:Vec<Value>,
    _slot:Option<std::fs::File>,
}
impl Kernel{
 pub fn start(config:&Config,canonical:Canonical,slot:Option<std::fs::File>,cancel:&AtomicBool)->Result<Self>{
    if cancel.load(Ordering::SeqCst){return Err("cell_cancelled_before_start".into());}
    if let Some(reason)=canonical.startup_constraint(){return Err(reason.into());}
    let mut process=OwnedProcess::spawn(&canonical.command,&canonical.args,&canonical.environment(),&config.default_cwd,
        config.kernel_memory_mib,config.kernel_process_limit)?;
    let stdin=process.stdin.take().ok_or("upstream_stdin_missing")?;
    let stdout=process.stdout.take().ok_or("upstream_stdout_missing")?;let stderr_file=process.stderr.take().ok_or("upstream_stderr_missing")?;
    let (tx,rx)=mpsc::sync_channel(32);
    std::thread::spawn(move||{let mut reader=BufReader::new(stdout);loop{
        let mut line=Vec::new();let result=reader.by_ref().take((MAX_FRAME+1)as u64).read_until(b'\n',&mut line);
        match result{Ok(0)=>{let _=tx.send(Err("upstream_stdout_closed".into()));break;},Err(e)=>{let _=tx.send(Err(format!("upstream_read_failed:{e}")));break;},_=>{}}
        if line.len()>MAX_FRAME{let _=tx.send(Err("upstream_frame_limit_exceeded".into()));break;}
        if line.iter().all(u8::is_ascii_whitespace){continue;}
        let value=serde_json::from_slice(&line).map_err(|_|"upstream_non_json_frame".to_string());
        let bad=value.is_err();if tx.send(value).is_err()||bad{break;}
    }});
    let stderr=Arc::new(Mutex::new(String::new()));let tail=stderr.clone();
    std::thread::spawn(move||{let mut f=stderr_file;let mut buffer=[0u8;2048];loop{let n=match f.read(&mut buffer){Ok(0)|Err(_)=>break,Ok(n)=>n};
        if let Ok(mut s)=tail.lock(){s.push_str(&String::from_utf8_lossy(&buffer[..n]));if s.len()>8192{let mut cut=s.len()-8192;while !s.is_char_boundary(cut){cut+=1;}s.drain(..cut);}}
    }});
    let seconds=canonical.startup_timeout_seconds;
    let mut kernel=Self{canonical,process,writer:BoundedInput::new(stdin),rx,stderr,seq:0,initialize:Value::Null,tools:vec![],_slot:slot};
    kernel.initialize=kernel.request("initialize",json!({"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"runner-native-repl-client","version":"0.1.0"}}),seconds,cancel)?;
    kernel.send(json!({"jsonrpc":"2.0","method":"notifications/initialized","params":{}}),
        Instant::now()+Duration::from_secs(seconds.clamp(1,600)),cancel)?;
    let list=kernel.request("tools/list",json!({}),seconds,cancel)?;
    kernel.tools=list["tools"].as_array().ok_or("upstream_tools_missing")?.iter().filter(|tool|{
        tool["name"].as_str().is_some_and(|name|["js","js_reset","turn_ended","js_add_node_module_dir"].contains(&name)
            && kernel.canonical.allows_tool(name))
    }).cloned().collect();
    if !kernel.tools.iter().any(|t|t["name"]=="js"){return Err("canonical_upstream_does_not_expose_js".into());}
    Ok(kernel)
 }
 fn send(&mut self,value:Value,deadline:Instant,cancel:&AtomicBool)->Result<()> {
     let mut bytes=serde_json::to_vec(&value).map_err(|e|e.to_string())?;
     if bytes.len()>MAX_FRAME{return Err("upstream_input_frame_limit".into());}
     bytes.push(b'\n');
     let result=self.writer.write(bytes,deadline,cancel);
     if result.is_err(){self.process.terminate();}
     result
 }
 pub fn request(&mut self,method:&str,params:Value,seconds:u64,cancel:&AtomicBool)->Result<Value>{
     let deadline=Instant::now()+Duration::from_secs(seconds.clamp(1,600));
     self.seq+=1;let id=self.seq;self.send(json!({"jsonrpc":"2.0","id":id,"method":method,"params":params}),deadline,cancel)?;
    loop{if cancel.load(Ordering::SeqCst){self.process.terminate();return Err("cell_cancelled_kernel_invalidated_no_replay".into());}
        if Instant::now()>=deadline{self.process.terminate();return Err(format!("upstream_deadline_kernel_invalidated:{}",self.diagnostics()));}
        match self.rx.recv_timeout(Duration::from_millis(50)){
            Ok(Ok(v))=>{
                if v["id"]==id&&v.get("method").is_none(){if let Some(e)=v.get("error"){return Err(format!("upstream_rpc_error:{}",redact(&e.to_string())));}return v.get("result").cloned().ok_or("upstream_result_missing".into());}
                if v.get("id").is_some()&&v.get("method").is_some(){
                    // Do not invent host services, roots, approvals or native app identity.
                    let reply=if v["method"]=="ping"{json!({"jsonrpc":"2.0","id":v["id"],"result":{}})}else{
                        json!({"jsonrpc":"2.0","id":v["id"],"error":{"code":-32601,"message":"This caller does not provide that host service"}})};
                    self.send(reply,deadline,cancel)?;
                }
            },
            Ok(Err(e))=>return Err(format!("{e}:{}",self.diagnostics())),
            Err(mpsc::RecvTimeoutError::Disconnected)=>return Err(format!("upstream_reader_ended:{}",self.diagnostics())),
            Err(mpsc::RecvTimeoutError::Timeout)=>{if self.process.exited(){return Err(format!("upstream_exited:{}",self.diagnostics()));}}
        }
    }
 }
 pub fn validate_tool(&self,tool:&str)->Result<()> {
    if !self.tools.iter().any(|t|t["name"]==tool){return Err("upstream_tool_not_discovered_or_not_authorized".into());}
    Ok(())
 }
 pub fn call(&mut self,tool:&str,args:Value,metadata:Value,seconds:u64,cancel:&AtomicBool)->Result<Value>{
    self.validate_tool(tool)?;
    self.request("tools/call",json!({"name":tool,"arguments":args,"_meta":metadata}),seconds,cancel)
 }
 pub fn diagnostics(&self)->String{format!("exit={:?};stderr={}",self.process.exit_code(),redact(&self.stderr.lock().map(|s|s.clone()).unwrap_or_default()))}
 pub fn public(&self,include_instructions:bool)->Value{let mut v=json!({"pid":self.process.pid,"canonical":if include_instructions{self.canonical.public()}else{json!({"generation":self.canonical.public()["generation"],"app_version":self.canonical.public()["app_version"],"registration":self.canonical.public()["registration"]})},"persistent":true,
        "upstream_tool_names":self.tools.iter().filter_map(|t|t["name"].as_str()).collect::<Vec<_>>()});
    if include_instructions{v["upstream_initialize"]=self.initialize.clone();v["upstream_tools"]=json!(self.tools);}v}
}

#[cfg(test)]
mod input_deadline_regressions {
    use super::*;
    #[test]
    fn a_nonresponsive_writer_cannot_block_a_caller_past_its_deadline() {
        let (tx,_rx)=mpsc::sync_channel::<InputFrame>(1);
        let writer=BoundedInput{sender:tx};
        let cancel=AtomicBool::new(false);
        let start=Instant::now();
        let error=writer.write(vec![b'x';4096],start+Duration::from_millis(110),&cancel).unwrap_err();
        assert!(error.contains("upstream_write_deadline"),"{error}");
        assert!(start.elapsed()<Duration::from_secs(2));
    }
    #[test]
    fn preexisting_cancellation_does_not_enqueue_stdin() {
        let (tx,rx)=mpsc::sync_channel::<InputFrame>(1);
        let writer=BoundedInput{sender:tx};
        let cancelled=AtomicBool::new(true);
        assert!(writer.write(b"do-not-send".to_vec(),Instant::now()+Duration::from_secs(1),&cancelled).is_err());
        assert!(rx.try_recv().is_err());
    }
    #[cfg(windows)]
    #[test]
    fn a_real_child_not_reading_stdin_cannot_hang_the_kernel_writer() {
        use std::{collections::BTreeMap,path::PathBuf};
        let python=PathBuf::from(std::env::var("RUNNER_TEST_PYTHON").expect("explicit test Python required"));
        let env:BTreeMap<String,String>=std::env::vars().collect();
        let mut process=OwnedProcess::spawn(&python,&["-B".into(),"-u".into(),"-c".into(),
            "import time;time.sleep(15)".into()],&env,&std::env::temp_dir(),256,4).unwrap();
        let writer=BoundedInput::new(process.stdin.take().unwrap());
        let start=Instant::now();
        let error=writer.write(vec![b'x';2*1024*1024],start+Duration::from_millis(200),
            &AtomicBool::new(false)).unwrap_err();
        assert!(error.contains("upstream_write_deadline"),"{error}");
        process.terminate();
        assert!(start.elapsed()<Duration::from_secs(5));
    }
}
