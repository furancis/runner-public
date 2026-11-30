#![cfg_attr(windows, windows_subsystem = "windows")]
fn main(){
    let args:Vec<String>=std::env::args().skip(1).collect();
    if let Err(error)=runner_mcp::reset_hook::cli(&args){
        eprintln!("{}",serde_json::json!({"error":error}));
        std::process::exit(1);
    }
}
