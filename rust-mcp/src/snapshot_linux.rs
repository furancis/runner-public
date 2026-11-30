//! Read-only native Linux system metrics, response-compatible with `snapshot.rs`.
//! Reads /proc only: no child process, shell or interpreter, and nothing is written.
use crate::Result;
use serde_json::{json,Value};
use std::{fs,path::Path};

fn proc_text(path:&str)->Result<String> {
    fs::read_to_string(path).map_err(|e|format!("snapshot_read_failed:{path}:{}",e.kind()))
}
/// Value of a `/proc/meminfo` key in bytes (the kernel reports kB).
pub(crate) fn meminfo_bytes(text:&str,key:&str)->Option<u64> {
    text.lines().find_map(|line|{
        let (name,rest)=line.split_once(':')?;
        if name!=key{return None;}
        rest.split_whitespace().next()?.parse::<u64>().ok()?.checked_mul(1024)
    })
}
/// Whole seconds from the first field of `/proc/uptime`.
pub(crate) fn uptime_seconds(text:&str)->Option<u64> {
    let value:f64=text.split_whitespace().next()?.parse().ok()?;
    (value.is_finite()&&value>=0.0).then_some(value as u64)
}
/// Numeric kernel release components, e.g. "6.18.57-2-omarchy" -> (6,18,57).
pub(crate) fn kernel_triplet(release:&str)->(u64,u64,u64) {
    let mut parts=release.split(|c:char|!c.is_ascii_digit()).filter(|s|!s.is_empty()).map(|s|s.parse::<u64>().unwrap_or(0));
    (parts.next().unwrap_or(0),parts.next().unwrap_or(0),parts.next().unwrap_or(0))
}
fn process_count()->Result<u64> {
    let entries=fs::read_dir("/proc").map_err(|e|format!("process_enumeration_failed:{}",e.kind()))?;
    Ok(entries.flatten().filter(|e|e.file_name().to_str().is_some_and(|n|!n.is_empty()&&n.bytes().all(|b|b.is_ascii_digit()))).count() as u64)
}
pub fn observe(runtime_root:&Path)->Result<Value> {
    let hostname=proc_text("/proc/sys/kernel/hostname")?.trim().to_owned();
    let release=proc_text("/proc/sys/kernel/osrelease")?.trim().to_owned();
    let memory=proc_text("/proc/meminfo")?;
    let total=meminfo_bytes(&memory,"MemTotal").ok_or("memory_status_failed")?;
    let free=meminfo_bytes(&memory,"MemAvailable").ok_or("memory_status_failed")?;
    let uptime=uptime_seconds(&proc_text("/proc/uptime")?).ok_or("uptime_read_failed")?;
    let (major,minor,patch)=kernel_triplet(&release);
    Ok(json!({"timestamp":chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Micros,true),
        "hostname":hostname,"platform":format!("Linux-{release}-{}",std::env::consts::ARCH),
        "os_version":{"major":major,"minor":minor,"build":patch,"release":release},
        "python":Value::Null,"repo_dir":runtime_root,"implementation":"native-rust","child_processes_started":0,
        "runtime":{"implementation":"native-rust","version":env!("CARGO_PKG_VERSION")},
        "uptime_seconds":uptime,"physical_memory_bytes":total,
        "free_memory_bytes":free,"process_count":process_count()?,"scan_backend":"linux-procfs"}))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn meminfo_converts_kib_to_bytes_and_requires_exact_key() {
        let t="MemTotal:       16384 kB\nMemAvailable:    4096 kB\nSwapTotal: 1 kB\n";
        assert_eq!(meminfo_bytes(t,"MemTotal"),Some(16384*1024));
        assert_eq!(meminfo_bytes(t,"MemAvailable"),Some(4096*1024));
        assert_eq!(meminfo_bytes(t,"Mem"),None);
        assert_eq!(meminfo_bytes("MemTotal: x kB\n","MemTotal"),None);
    }
    #[test] fn uptime_truncates_and_rejects_garbage() {
        assert_eq!(uptime_seconds("12345.99 600.1\n"),Some(12345));
        assert_eq!(uptime_seconds("nan 1"),None);
        assert_eq!(uptime_seconds("-1 1"),None);
        assert_eq!(uptime_seconds(""),None);
    }
    #[test] fn kernel_release_components() {
        assert_eq!(kernel_triplet("6.18.57-2-omarchy"),(6,18,57));
        assert_eq!(kernel_triplet("7.2.15-2-omarchy"),(7,2,15));
        assert_eq!(kernel_triplet("6.1"),(6,1,0));
    }
    #[test] fn observe_has_windows_compatible_keys() {
        let v=observe(Path::new("/tmp")).unwrap();
        for k in ["timestamp","hostname","platform","os_version","python","repo_dir","implementation","child_processes_started","runtime","uptime_seconds","physical_memory_bytes","free_memory_bytes","process_count","scan_backend"] {assert!(v.get(k).is_some(),"{k}");}
        assert!(v["physical_memory_bytes"].as_u64().unwrap()>=v["free_memory_bytes"].as_u64().unwrap());
        assert!(v["process_count"].as_u64().unwrap()>=1);
    }
}
