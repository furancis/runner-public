//! Standalone Rust protocol fixture. Never contacts a browser or desktop.
use std::{
    fs::{self, OpenOptions},
    io::Write,
};
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let root = std::env::current_exe()
        .unwrap()
        .parent()
        .unwrap()
        .to_owned();
    if args.iter().any(|arg| arg == "--json") {
        if std::env::vars_os().any(|(key, _)| {
            key.to_str()
                .is_some_and(|key| key.starts_with("AGENT_BROWSER_"))
        }) {
            println!(
                "{{\"success\":false,\"error\":{{\"code\":\"INHERITED_AGENT_BROWSER_ENV\"}}}}"
            );
            std::process::exit(2);
        }
        let config = args
            .windows(2)
            .find(|pair| pair[0] == "--config")
            .map(|pair| &pair[1]);
        if config.and_then(|path| std::fs::read(path).ok()).as_deref() != Some(b"{}") {
            println!("{{\"success\":false,\"error\":{{\"code\":\"MISSING_HOST_CONFIG\"}}}}");
            std::process::exit(2);
        }
    }
    writeln!(
        OpenOptions::new()
            .create(true)
            .append(true)
            .open(root.join("calls.txt"))
            .unwrap(),
        "{}",
        args.join("\t")
    )
    .unwrap();
    let response = if args.ends_with(&["tab".into(), "list".into()]) {
        if root.join("wrong-target").exists() {
            r#"{"success":true,"data":{"tabs":[{"targetId":"bbbb","active":true}]}}"#
        } else {
            r#"{"success":true,"data":{"tabs":[{"targetId":"aaaa","active":true}]}}"#
        }
    } else if args.ends_with(&["snapshot".into(), "-i".into()]) {
        r#"{"success":true,"data":{"snapshot":"- button Synthetic signed-in fixture [ref=e1]","refs":{"e1":{"role":"button","name":"Synthetic signed-in fixture"}}}}"#
    } else if args.last().map(String::as_str) == Some("list-windows") {
        r#"{"ok":true,"data":[{"id":"w-native-7","app_name":"Fixture GTK","pid":777,"is_focused":false}]}"#
    } else if args.iter().any(|a| a == "snapshot") {
        if !args.windows(2).any(|w| w == ["--window-id", "w-native-7"])
            || !args.windows(2).any(|w| w == ["--app", "Fixture GTK"])
        {
            println!("{{\"ok\":false,\"error\":{{\"code\":\"WRONG_NATIVE_ID\"}}}}");
            std::process::exit(2);
        }
        r#"{"ok":true,"data":{"snapshot_id":"s-fixture","app":"Fixture GTK","window":{"id":"w-native-7"},"tree":{"role":"window","name":"Fixture tree marker 8192"}}}"#
    } else {
        fs::write(root.join("unexpected-command"), b"bad").unwrap();
        println!("{{\"ok\":false}}");
        std::process::exit(2);
    };
    println!("{response}");
}
