//! Native legacy RPCs: no compatibility interpreter or shell is started.
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::c_void,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    mem::{size_of, zeroed},
    os::windows::io::AsRawHandle,
    path::{Path, PathBuf},
    ptr::{null, null_mut},
    sync::{atomic::AtomicBool, OnceLock},
    time::{Duration, Instant, SystemTime},
};
use windows_sys::Win32::{
    Foundation::*,
    Graphics::Gdi::*,
    System::{
        Diagnostics::Debug::ReadProcessMemory,
        Memory::{VirtualQueryEx, MEMORY_BASIC_INFORMATION},
        Threading::*,
    },
    UI::{Shell::CommandLineToArgvW, WindowsAndMessaging::*},
};
type R<T> = Result<T, String>;
const VOICE_ENTRY: &str = "D:/Dev/Control Plane/skills/voice/scripts/voice.py";
const VOICES: &[&str] = &[
    "juniper", "maple", "spruce", "ember", "vale", "breeze", "arbor", "sol", "cove", "miko",
    "aube", "bubbie", "haetsal", "hanul", "himari", "leher", "neer", "porto", "rindo", "rio",
    "rivage", "selva", "sonna", "tinta", "viola",
];
fn now() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Micros, true)
}
fn err(name: &str) -> String {
    format!("{name}:win32:{}", unsafe { GetLastError() })
}
fn txt<'a>(p: &'a Value, key: &str) -> R<&'a str> {
    p[key]
        .as_str()
        .filter(|v| !v.trim().is_empty())
        .ok_or_else(|| format!("{key} must be non-empty text"))
}
fn num(p: &Value, key: &str, default: i64) -> i64 {
    p.get(key)
        .and_then(|v| {
            v.as_i64()
                .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
        })
        .unwrap_or(default)
}
fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}
struct Handle(HANDLE);
impl Drop for Handle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}
fn argv(command: &str) -> Vec<String> {
    unsafe {
        let mut n = 0;
        let w = wide(command);
        let a = CommandLineToArgvW(w.as_ptr(), &mut n);
        if a.is_null() {
            return vec![];
        }
        let out = std::slice::from_raw_parts(a, n as usize)
            .iter()
            .map(|p| {
                let ptr = *p;
                let mut len = 0;
                while *ptr.add(len) != 0 {
                    len += 1;
                }
                String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len))
            })
            .collect();
        LocalFree(a.cast());
        out
    }
}
fn normalized(s: &str) -> String {
    s.replace('\\', "/").to_lowercase()
}
fn state_dir() -> PathBuf {
    PathBuf::from(
        std::env::var_os("LOCALAPPDATA").unwrap_or_else(|| "C:/Users/User/AppData/Local".into()),
    )
    .join("codex-voice-port")
}
fn object_file(path: &Path) -> R<Value> {
    let value: Value = serde_json::from_slice(&fs::read(path).map_err(|e| e.to_string())?)
        .map_err(|e| e.to_string())?;
    if !value.is_object() {
        return Err("expected JSON object".into());
    }
    Ok(value)
}
fn process_rows() -> R<Vec<Value>> {
    Ok(
        crate::process::observe(&json!({"include_command_line":true,"limit":1000}))?["processes"]
            .as_array()
            .cloned()
            .unwrap_or_default(),
    )
}
fn owns(saved: &Value, field: &str, operation: &str, rows: &[Value]) -> bool {
    let pid = saved[field]
        .as_u64()
        .or_else(|| saved[field].as_str().and_then(|s| s.parse().ok()));
    rows.iter().any(|p| {
        p["pid"].as_u64() == pid && pid.is_some() && {
            let a = argv(p["command_line"].as_str().unwrap_or(""));
            a.iter().any(|s| normalized(s) == normalized(VOICE_ENTRY))
                && (a.iter().any(|s| s == operation)
                    || (field == "keeper" && a.iter().any(|s| s == "--foreground")))
        }
    })
}
pub fn voice_status() -> R<Value> {
    if !Path::new(VOICE_ENTRY).is_file() {
        return Err("Canonical /voice entrypoint is missing".into());
    }
    let path = state_dir().join("status.json");
    let mut saved = if path.exists() {
        match object_file(&path) {
            Ok(v) => v,
            Err(_) => {
                return Ok(
                    json!({"state":"unknown","error":"voice status is unreadable","live_confirmed":false}),
                )
            }
        }
    } else {
        json!({})
    };
    let rows = process_rows()?;
    let pid = owns(&saved, "pid", "run", &rows);
    let keeper = owns(&saved, "keeper", "keep", &rows);
    saved["process_ownership"] = json!({"pid":pid,"keeper":keeper});
    saved["live_confirmed"] = json!(saved["state"] == "live" && pid);
    if ["live", "starting", "reconnecting"]
        .iter()
        .any(|s| saved["state"] == *s)
        && !pid
        && !keeper
    {
        saved["reported_state"] = saved["state"].clone();
        saved["reported_pid"] = saved["pid"].clone();
        saved["reported_keeper"] = saved["keeper"].clone();
        saved["pid"] = Value::Null;
        saved["keeper"] = Value::Null;
        saved["state"] = json!("stopped");
        saved["stale_status"] = json!(true)
    }
    Ok(saved)
}
fn voice_state() -> R<Value> {
    let rows = process_rows()?;
    let components:Vec<Value>=rows.iter().filter_map(|r|{let hay=format!("{} {}",r["name"].as_str().unwrap_or(""),r["command_line"].as_str().unwrap_or("")).to_lowercase();let matches:Vec<&str>=["yellowbird","vox","voice","realtime"].into_iter().filter(|s|hay.contains(s)).collect();(!matches.is_empty()).then(||json!({"pid":r["pid"],"parent_pid":r["parent_pid"],"name":r["name"],"executable":r["executable"],"matches":matches}))}).collect();
    Ok(json!({"timestamp":now(),"components":components,"voice":voice_status()?}))
}
fn atomic_json(path: &Path, value: &Value) -> R<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?
    }
    let temp = path.with_extension(format!("{}.tmp", uuid::Uuid::new_v4().simple()));
    fs::write(
        &temp,
        serde_json::to_vec_pretty(value).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    let a = wide(&temp.to_string_lossy());
    let b = wide(&path.to_string_lossy());
    if unsafe {
        windows_sys::Win32::Storage::FileSystem::MoveFileExW(
            a.as_ptr(),
            b.as_ptr(),
            windows_sys::Win32::Storage::FileSystem::MOVEFILE_REPLACE_EXISTING,
        )
    } == 0
    {
        let _ = fs::remove_file(temp);
        return Err(err("atomic_json_replace"));
    }
    Ok(())
}
fn voice_command(p: &Value) -> R<Value> {
    let command = p["command"].as_str().unwrap_or("");
    if ["create-voice", "inspect-voice", "preview"].contains(&command) {
        return voice_asset_command(p);
    }
    if !["stop", "mute", "unmute", "say", "tell", "ack", "switch"].contains(&command) {
        return Err(format!(
            "Use voice.prepare for a retained start; unsupported control: {command}"
        ));
    }
    let current = voice_status()?;
    if !current["process_ownership"]
        .as_object()
        .is_some_and(|v| v.values().any(|v| v == true))
    {
        if command == "stop" {
            return Ok(json!({"accepted":false,"already_stopped":true,"status":current}));
        }
        return Err("No owned /voice process is active; no control was queued".into());
    }
    let mut control = json!({"op":command});
    if ["say", "tell"].contains(&command) {
        control["text"] = json!(p["text"]
            .as_str()
            .filter(|s| !s.trim().is_empty())
            .ok_or("Nonempty text required")?);
        if p.get("delegation_id").is_some_and(|v| !v.is_null()) {
            control["delegation_id"] = p["delegation_id"].clone()
        }
    }
    if command == "switch" {
        if current["route"] == "openai-live-api" {
            return Err(
                "API voice is fixed at session start; no paid replacement was started".into(),
            );
        }
        let voice = p["voice"]
            .as_str()
            .filter(|s| VOICES.contains(s))
            .ok_or("A supported built-in voice is required")?;
        control["voice"] = json!(voice)
    }
    if command == "stop" {
        let path = state_dir().join("status.json");
        let mut saved = if path.exists() {
            object_file(&path)?
        } else {
            json!({})
        };
        saved["stop_requested"] = json!(true);
        saved["updated"] = json!(chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string());
        atomic_json(&path, &saved)?
    }
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(state_dir().join("control.jsonl"))
        .map_err(|e| e.to_string())?;
    writeln!(file, "{}", control).map_err(|e| e.to_string())?;
    Ok(
        json!({"accepted":true,"executed":false,"command":command,"note":"Queued to the existing owner. Verify state or speech events; this is not playback confirmation."}),
    )
}
pub(crate) fn is_voice_asset(method: &str, params: &Value) -> bool {
    method == "voice.command" && matches!(params["command"].as_str(), Some("create-voice" | "inspect-voice" | "preview"))
}
pub(crate) fn call_voice_asset_controlled(
    params: &Value, deadline: Instant, cancel: &std::sync::atomic::AtomicBool,
) -> R<Value> {
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()
        .map_err(|e| e.to_string())?;
    runtime.block_on(crate::voice_custom::command_controlled(params, deadline, cancel))
}
fn voice_asset_command(p: &Value) -> R<Value> {
    let params = p.clone();
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| e.to_string())?;
        runtime.block_on(crate::voice_custom::command(&params))
    })
    .join()
    .map_err(|_| "native voice asset worker panicked".to_string())?
}
static RESIDENTS: OnceLock<crate::resident_processes::ResidentProcesses> = OnceLock::new();
fn process_start(p: &Value) -> R<Value> {
    let a = p["argv"]
        .as_array()
        .filter(|a| !a.is_empty())
        .ok_or("invalid argv")?;
    let a = a
        .iter()
        .map(|v| {
            v.as_str()
                .filter(|s| !s.is_empty() && !s.contains('\0'))
                .map(str::to_owned)
                .ok_or("invalid argv".to_owned())
        })
        .collect::<R<Vec<_>>>()?;
    let cwd = if let Some(cwd) = p["cwd"].as_str() {
        local_path(cwd, false)?
    } else {
        std::env::current_dir().map_err(|e| e.to_string())?
    };
    let executable = resolve_executable(&a[0])?;
    let receipt = RESIDENTS.get_or_init(Default::default).start(
        crate::resident_processes::StartSpec {
            executable,
            arguments: a[1..].to_vec(),
            cwd,
            limits: crate::process_policy::ProcessLimits::from_operation(p)?,
        },
        crate::resident_processes::StartContext {
            job_id: &format!("rpc-{}", uuid::Uuid::new_v4().simple()),
            operation: 0,
            owner_epoch: "native-rpc",
            resources: &json!([]),
        },
        &AtomicBool::new(false),
    )?;
    Ok(json!({"pid":receipt["pid"],"started_at":receipt["started_at"],"hidden":true}))
}
fn local_path(raw: &str, restricted: bool) -> R<PathBuf> {
    if raw.is_empty() || raw.contains('\0') || (raw.starts_with("\\\\") || raw.starts_with("//")) {
        return Err("invalid local path".into());
    }
    let raw = if raw == "~" || raw.starts_with("~/") || raw.starts_with("~\\") {
        PathBuf::from(std::env::var_os("USERPROFILE").ok_or("USERPROFILE is unavailable")?)
            .join(raw.get(2..).unwrap_or(""))
    } else {
        PathBuf::from(raw)
    };
    if restricted && !raw.is_absolute() {
        return Err("An absolute local path is required".into());
    }
    let path = std::path::absolute(raw).map_err(|e| e.to_string())?;
    let s = path.to_string_lossy();
    let bytes = s.as_bytes();
    if bytes.len() < 3 || bytes[1] != b':' || !bytes[0].is_ascii_alphabetic() {
        return Err("Windows drive-letter filesystem path required".into());
    }
    if restricted && !matches!(bytes[0].to_ascii_uppercase(), b'C' | b'D') {
        return Err("Path is outside C:/D:".into());
    }
    Ok(path)
}
fn resolve_executable(raw: &str) -> R<PathBuf> {
    let p = PathBuf::from(raw);
    if p.is_absolute() || p.components().count() > 1 {
        return Ok(p);
    }
    for dir in std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()) {
        for suffix in ["", ".exe", ".com"] {
            let candidate = dir.join(format!("{raw}{suffix}"));
            if candidate.is_file() {
                return Ok(candidate);
            }
        }
    }
    Err(format!("executable not found: {raw}"))
}
fn process_stop(p: &Value) -> R<Value> {
    let pid = num(p, "pid", 0);
    if pid <= 0 || pid > u32::MAX as i64 || pid as u32 == std::process::id() {
        return Err("invalid/self PID".into());
    }
    let force = p["force"].as_bool().unwrap_or(false);
    let h = Handle(unsafe { OpenProcess(PROCESS_TERMINATE | 0x0010_0000, 0, pid as u32) });
    if h.0.is_null() {
        return Err(err("process_stop"));
    }
    if force {
        if unsafe { TerminateProcess(h.0, 1) } == 0 {
            return Err(err("process_stop"));
        }
    } else {
        unsafe extern "system" fn close_window(hwnd: HWND, data: isize) -> BOOL {
            let mut pid = 0;
            unsafe {
                GetWindowThreadProcessId(hwnd, &mut pid);
                if pid == data as u32 {
                    PostMessageW(hwnd, WM_CLOSE, 0, 0);
                }
            }
            1
        }
        unsafe {
            EnumWindows(Some(close_window), pid as isize);
        }
        if unsafe { WaitForSingleObject(h.0, 15000) } != WAIT_OBJECT_0 {
            return Err("process has no responsive top-level window; force is required".into());
        }
    }
    Ok(json!({"pid":pid,"stopped":true,"force":force}))
}
#[derive(Clone, Copy)]
struct Bounds {
    x: i32,
    y: i32,
    w: i32,
    h: i32,
}
fn capture_options(p: &Value) -> R<(String, i64, String, u8)> {
    let target = p["target"].as_str().unwrap_or("desktop").to_lowercase();
    let format = p["image_format"].as_str().unwrap_or("jpeg").to_lowercase();
    if !["desktop", "monitor"].contains(&target.as_str())
        || !["jpeg", "jpg", "png"].contains(&format.as_str())
    {
        return Err("invalid capture target/format".into());
    }
    Ok((
        target,
        num(p, "monitor", 0),
        format,
        num(p, "quality", 82).clamp(25, 100) as u8,
    ))
}
fn capture_image(p: &Value) -> R<image::RgbImage> {
    let (target, monitor, _, _) = capture_options(p)?;
    let bounds = unsafe {
        if target == "desktop" {
            Bounds {
                x: GetSystemMetrics(SM_XVIRTUALSCREEN),
                y: GetSystemMetrics(SM_YVIRTUALSCREEN),
                w: GetSystemMetrics(SM_CXVIRTUALSCREEN),
                h: GetSystemMetrics(SM_CYVIRTUALSCREEN),
            }
        } else {
            unsafe extern "system" fn add(
                _: HMONITOR,
                _: HDC,
                rect: *mut RECT,
                data: isize,
            ) -> BOOL {
                let list = unsafe { &mut *(data as *mut Vec<Bounds>) };
                let r = unsafe { *rect };
                list.push(Bounds {
                    x: r.left,
                    y: r.top,
                    w: r.right - r.left,
                    h: r.bottom - r.top,
                });
                1
            }
            let mut list = Vec::<Bounds>::new();
            if EnumDisplayMonitors(null_mut(), null(), Some(add), &mut list as *mut _ as isize) == 0
            {
                return Err(err("monitor_enumeration"));
            }
            *list
                .get(usize::try_from(monitor).map_err(|_| "monitor index")?)
                .ok_or("monitor index")?
        }
    };
    if bounds.w <= 0 || bounds.h <= 0 || bounds.w as u64 * bounds.h as u64 > 100_000_000 {
        return Err("invalid capture dimensions".into());
    }
    unsafe {
        let dc = GetDC(null_mut());
        if dc.is_null() {
            return Err(err("capture_dc"));
        }
        let mem = CreateCompatibleDC(dc);
        let bitmap = CreateCompatibleBitmap(dc, bounds.w, bounds.h);
        if mem.is_null() || bitmap.is_null() {
            if !bitmap.is_null() {
                DeleteObject(bitmap);
            }
            if !mem.is_null() {
                DeleteDC(mem);
            }
            ReleaseDC(null_mut(), dc);
            return Err(err("capture_bitmap"));
        }
        let old = SelectObject(mem, bitmap);
        let copied = BitBlt(
            mem,
            0,
            0,
            bounds.w,
            bounds.h,
            dc,
            bounds.x,
            bounds.y,
            SRCCOPY | CAPTUREBLT,
        );
        SelectObject(mem, old);
        let mut info: BITMAPINFO = zeroed();
        info.bmiHeader.biSize = size_of::<BITMAPINFOHEADER>() as u32;
        info.bmiHeader.biWidth = bounds.w;
        info.bmiHeader.biHeight = -bounds.h;
        info.bmiHeader.biPlanes = 1;
        info.bmiHeader.biBitCount = 32;
        info.bmiHeader.biCompression = BI_RGB;
        let mut bgra = vec![0u8; bounds.w as usize * bounds.h as usize * 4];
        let got = if copied != 0 {
            GetDIBits(
                mem,
                bitmap,
                0,
                bounds.h as u32,
                bgra.as_mut_ptr().cast(),
                &mut info,
                DIB_RGB_COLORS,
            )
        } else {
            0
        };
        DeleteObject(bitmap);
        DeleteDC(mem);
        ReleaseDC(null_mut(), dc);
        if got != bounds.h {
            return Err(err("capture_pixels"));
        }
        let mut rgb = Vec::with_capacity(bounds.w as usize * bounds.h as usize * 3);
        for b in bgra.chunks_exact(4) {
            rgb.extend_from_slice(&[b[2], b[1], b[0]])
        }
        image::RgbImage::from_raw(bounds.w as u32, bounds.h as u32, rgb)
            .ok_or("invalid capture pixels".into())
    }
}
fn encode_image(image: &image::RgbImage, format: &str, quality: u8) -> R<(Vec<u8>, &'static str)> {
    let mut out = Vec::new();
    if format == "png" {
        image::codecs::png::PngEncoder::new(&mut out)
            .write_image(
                image.as_raw(),
                image.width(),
                image.height(),
                image::ExtendedColorType::Rgb8,
            )
            .map_err(|e| e.to_string())?;
        Ok((out, "image/png"))
    } else {
        image::codecs::jpeg::JpegEncoder::new_with_quality(&mut out, quality)
            .encode(
                image.as_raw(),
                image.width(),
                image.height(),
                image::ExtendedColorType::Rgb8,
            )
            .map_err(|e| e.to_string())?;
        Ok((out, "image/jpeg"))
    }
}
use image::ImageEncoder;
pub fn screenshot_png(p: &Value) -> R<(Vec<u8>, &'static str)> {
    let image = capture_image(p)?;
    encode_image(&image, "png", 100)
}
fn screenshot(p: &Value) -> R<Value> {
    let (target, monitor, format, quality) = capture_options(p)?;
    let image = capture_image(p)?;
    let (bytes, mime) = encode_image(&image, &format, quality)?;
    let folder = std::env::temp_dir().join("runner-v3/captures");
    fs::create_dir_all(&folder).map_err(|e| e.to_string())?;
    if let Ok(entries) = fs::read_dir(&folder) {
        for entry in entries.flatten() {
            if entry.file_name().to_string_lossy().starts_with("capture-")
                && entry
                    .metadata()
                    .and_then(|m| m.modified())
                    .ok()
                    .and_then(|t| SystemTime::now().duration_since(t).ok())
                    .is_some_and(|age| age > Duration::from_secs(600))
            {
                let _ = fs::remove_file(entry.path());
            }
        }
    }
    let path = folder.join(format!(
        "capture-{}.{}",
        uuid::Uuid::new_v4().simple(),
        if format == "png" { "png" } else { "jpg" }
    ));
    fs::write(&path, &bytes).map_err(|e| e.to_string())?;
    Ok(
        json!({"path":path,"bytes":bytes.len(),"width":image.width(),"height":image.height(),"mime_type":mime,"target":target,"monitor":monitor,"captured_at":now(),"ephemeral":true}),
    )
}

#[repr(C)]
struct BasicInfo {
    reserved1: *mut c_void,
    peb: *mut c_void,
    reserved2: [*mut c_void; 2],
    pid: usize,
    reserved3: *mut c_void,
}
#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtQueryInformationProcess(
        process: HANDLE,
        class: u32,
        buffer: *mut c_void,
        length: u32,
        returned: *mut u32,
    ) -> i32;
}
fn remote_read(process: HANDLE, address: usize, size: usize) -> R<Vec<u8>> {
    if address == 0 || size > 8 * 1024 * 1024 {
        return Err("invalid remote process buffer".into());
    }
    let mut b = vec![0u8; size];
    let mut count = 0;
    if unsafe {
        ReadProcessMemory(
            process,
            address as *const c_void,
            b.as_mut_ptr().cast(),
            size,
            &mut count,
        )
    } == 0
        || count != size
    {
        return Err(err("process_environment"));
    }
    Ok(b)
}
fn remote_pointer(process: HANDLE, address: usize) -> R<usize> {
    let b = remote_read(process, address, size_of::<usize>())?;
    Ok(usize::from_ne_bytes(
        b.try_into().map_err(|_| "invalid process pointer")?,
    ))
}
fn advertised_settings(pid: u32) -> R<BTreeMap<String, String>> {
    let handle =
        Handle(unsafe { OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, 0, pid) });
    if handle.0.is_null() {
        return Err(err("open_app_server"));
    }
    let mut basic: BasicInfo = unsafe { zeroed() };
    if unsafe {
        NtQueryInformationProcess(
            handle.0,
            0,
            &mut basic as *mut _ as _,
            size_of::<BasicInfo>() as u32,
            null_mut(),
        )
    } < 0
    {
        return Err("app-server PEB is unavailable".into());
    }
    let parameters = remote_pointer(handle.0, basic.peb as usize + 0x20)?;
    let environment = remote_pointer(handle.0, parameters + 0x80)?;
    let mut region: MEMORY_BASIC_INFORMATION = unsafe { zeroed() };
    if unsafe {
        VirtualQueryEx(
            handle.0,
            environment as _,
            &mut region,
            size_of::<MEMORY_BASIC_INFORMATION>(),
        )
    } == 0
    {
        return Err(err("query_environment_region"));
    }
    let available = (region.BaseAddress as usize)
        .checked_add(region.RegionSize)
        .and_then(|end| end.checked_sub(environment))
        .ok_or("invalid environment region")?
        .min(8 * 1024 * 1024);
    let bytes = remote_read(handle.0, environment, available)?;
    let words: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|b| u16::from_le_bytes([b[0], b[1]]))
        .collect();
    let mut out = BTreeMap::new();
    for item in words.split(|w| *w == 0) {
        if item.is_empty() {
            break;
        }
        let text = String::from_utf16_lossy(item);
        if let Some((key, value)) = text.split_once('=') {
            if [
                "CODEX_APP_TOOLS_PIPE_PATH",
                "CODEX_MCP_NODE_PATH",
                "CODEX_APP_TOOLS_CALLER_HOST_ID",
            ]
            .contains(&key)
            {
                out.insert(key.to_owned(), value.trim().to_owned());
            }
        }
    }
    Ok(out)
}
fn valid_pipe(pipe: &str) -> bool {
    pipe.starts_with(r"\\.\pipe\codex-browser-use-")
        || pipe.starts_with(r"\\.\pipe\codex-app-tools-")
}
fn codex_context(control: crate::codex_pipe::Control<'_>) -> R<Value> {
    control.check()?;
    let rows = process_rows()?;
    control.check()?;
    let mut contexts = BTreeMap::new();
    for row in &rows {
        control.check()?;
        if !row["name"]
            .as_str()
            .unwrap_or("")
            .eq_ignore_ascii_case("codex.exe")
        {
            continue;
        }
        let args = argv(row["command_line"].as_str().unwrap_or(""));
        if !args.iter().any(|s| s == "app-server") {
            continue;
        }
        let Some(pid) = row["pid"].as_u64() else {
            continue;
        };
        let Ok(settings) = advertised_settings(pid as u32) else {
            continue;
        };
        let Some(pipe) = settings
            .get("CODEX_APP_TOOLS_PIPE_PATH")
            .filter(|s| valid_pipe(s))
        else {
            continue;
        };
        let Some(node) = settings
            .get("CODEX_MCP_NODE_PATH")
            .filter(|s| Path::new(s).is_file())
        else {
            continue;
        };
        let Some(parent) = rows.iter().find(|p| p["pid"] == row["parent_pid"]) else {
            continue;
        };
        let Some(exe) = parent["executable"].as_str().map(Path::new) else {
            continue;
        };
        if !exe.file_name().is_some_and(|s| {
            ["chatgpt.exe", "codex.exe"].contains(&s.to_string_lossy().to_lowercase().as_str())
        }) {
            continue;
        }
        let Some(folder) = exe.parent() else { continue };
        let root = folder.join("resources/plugins/openai-bundled/plugins/codex-app-tools");
        if !root.join("server.mjs").is_file() {
            continue;
        }
        contexts.insert(pipe.clone(),json!({"pipe_path":pipe,"plugin_root":root,"node_path":node,"app_server_pid":pid,"desktop_pid":parent["pid"],"discovery":"live-app-server-advertised-settings","caller_host_id":settings.get("CODEX_APP_TOOLS_CALLER_HOST_ID")}));
    }
    control.check()?;
    select_context(contexts.into_values().collect())
}
fn select_context(contexts: Vec<Value>) -> R<Value> {
    let unique: BTreeSet<&str> = contexts
        .iter()
        .filter_map(|v| v["pipe_path"].as_str())
        .collect();
    if unique.len() > 1 {
        return Err(
            "Multiple live Codex Desktop app-tools transports; explicit host selection required"
                .into(),
        );
    }
    contexts
        .into_iter()
        .next()
        .ok_or("No live Codex Desktop app-tools pipe was found".into())
}
fn codex_tool(tool: &str, args: Value, caller: &str, control: crate::codex_pipe::Control<'_>) -> R<Value> {
    control.check()?;
    let context = codex_context(control)?;
    let pipe = context["pipe_path"]
        .as_str()
        .ok_or("No live Codex Desktop app-tools pipe was found")?;
    let mut exchange = crate::codex_pipe::Exchange::open(pipe, control)?;
    let catalog = exchange.request(1, "tools/list", json!({"threadStartKind":"all"}))?;
    let found = catalog["tools"]
        .as_array()
        .and_then(|a| a.iter().find(|v| v["name"] == tool))
        .ok_or_else(|| format!("Unknown Codex app tool: {tool}"))?;
    let mut params = json!({"arguments":args,"callerSource":"codex","callId":format!("runner-{}",uuid::Uuid::new_v4().simple()),"namespace":found["namespace"],"threadId":caller,"tool":found["name"],"turnId":format!("runner-{}",uuid::Uuid::new_v4().simple())});
    if let Some(host) = context["caller_host_id"].as_str() {
        params["hostId"] = json!(host)
    }
    let result = exchange.request(2, "tools/call", params)?;
    dynamic_result(&result)
}
fn dynamic_result(result: &Value) -> R<Value> {
    let success = result["success"]
        .as_bool()
        .ok_or("Codex app-tools returned an invalid result")?;
    let items = result["contentItems"]
        .as_array()
        .ok_or("Codex app-tools returned an invalid result")?;
    let content:Vec<Value>=items.iter().map(|item|{if item["type"]=="inputText"{return json!({"type":"text","text":item["text"]})}let data=if item["type"]=="inputImage"{item["imageUrl"].as_str()}else{item["audioUrl"].as_str()}.unwrap_or("");if let Some((mime,encoded))=data.strip_prefix("data:").and_then(|s|s.split_once(";base64,")){json!({"type":if item["type"]=="inputImage"{"image"}else{"audio"},"mimeType":mime,"data":encoded})}else{json!({"type":"text","text":data})}}).collect();
    if !success {
        return Err(content
            .iter()
            .filter_map(|v| v["text"].as_str())
            .collect::<Vec<_>>()
            .join(" ")
            .trim()
            .to_owned());
    }
    Ok(json!({"content":content,"isError":false}))
}
fn selection(p: &Value, thread: &str) -> R<Value> {
    if p.get("caller_thread_id").is_some_and(|v| !v.is_null())
        && p["caller_thread_id"]
            .as_str()
            .is_none_or(|s| s.trim().is_empty())
    {
        return Err("caller_thread_id must be a non-empty string".into());
    }
    let model = p.get("model").filter(|v| !v.is_null());
    if let Some(model) = model {
        if model
            .as_str()
            .is_none_or(|s| s.is_empty() || s.trim() != s || s.chars().any(|c| (c as u32) < 32))
        {
            return Err("model must be an exact non-empty model ID".into());
        }
    }
    if p["caller_thread_id"].as_str().is_some_and(|s| s != thread) && model.is_none() {
        return Err(
            "Cross-thread delegation requires an explicit model; prompt prose does not select one"
                .into(),
        );
    }
    let thinking = p.get("thinking").filter(|v| !v.is_null());
    if thinking.is_some_and(|v| {
        v.as_str().is_none_or(|s| {
            ![
                "none", "minimal", "low", "medium", "high", "xhigh", "max", "ultra",
            ]
            .contains(&s)
        })
    }) {
        return Err("thinking must be a supported Codex effort identifier".into());
    }
    let mut out = json!({});
    if let Some(model) = model {
        out["model"] = model.clone()
    }
    if let Some(thinking) = thinking {
        out["thinking"] = thinking.clone()
    }
    Ok(out)
}
fn read_args(p: &Value) -> R<Value> {
    let mut args = json!({"threadId":txt(p,"thread_id")?,"turnLimit":num(p,"turn_limit",10).clamp(1,10),"includeOutputs":p["include_outputs"].as_bool().unwrap_or(false),"maxOutputCharsPerItem":num(p,"max_output_chars_per_item",2000).clamp(200,8000)});
    if p.get("host_id").is_some_and(|v| !v.is_null() && v != "") {
        args["hostId"] = json!(txt(p, "host_id")?)
    }
    Ok(args)
}
fn codex_read(p: &Value, control: crate::codex_pipe::Control<'_>) -> R<Value> {
    let thread = txt(p, "thread_id")?;
    let result = codex_tool(
        "read_thread",
        read_args(p)?,
        p["caller_thread_id"]
            .as_str()
            .filter(|s| !s.is_empty())
            .unwrap_or(thread),
        control,
    )?;
    Ok(
        json!({"thread_id":thread,"host_id":p["host_id"],"transport":"codex-app-tools-pipe","tool":"read_thread","read_at":now(),"content":result["content"],"structuredContent":result["structuredContent"]}),
    )
}
fn destination(result: &Value) -> Option<String> {
    let mut candidates = vec![result["structuredContent"].clone()];
    if let Some(items) = result["content"].as_array() {
        for item in items {
            if item["type"] == "text" {
                if let Some(s) = item["text"].as_str() {
                    if let Ok(v) = serde_json::from_str::<Value>(s) {
                        candidates.push(v)
                    }
                }
            }
        }
    }
    candidates.iter().find_map(|v| {
        v["threadId"]
            .as_str()
            .filter(|s| !s.is_empty())
            .or_else(|| v["thread_id"].as_str().filter(|s| !s.is_empty()))
            .map(str::to_owned)
    })
}
pub fn prepare_task_context(thread_id: &str, text: &str, _node_path: &str) -> R<Value> {
    Ok(crate::context_delivery::prepare_task_context(
        thread_id, text,
    ))
}
fn codex_send(p: &Value, control: crate::codex_pipe::Control<'_>) -> R<Value> {
    let thread = txt(p, "thread_id")?;
    let text = txt(p, "text")?;
    let fields = selection(p, thread)?;
    control.check()?;
    let prepared = crate::context_delivery::prepare_task_context_with_control(thread, text, control.deadline, control.cancel_signal());
    control.check()?;
    let prepared = prepared?;
    let mut args = fields;
    args["threadId"] = json!(thread);
    args["prompt"] = prepared["text"].clone();
    if p.get("host_id").is_some_and(|v| !v.is_null() && v != "") {
        args["hostId"] = json!(txt(p, "host_id")?)
    }
    let result = codex_tool(
        "send_message_to_thread",
        args,
        p["caller_thread_id"]
            .as_str()
            .filter(|s| !s.is_empty())
            .unwrap_or(thread),
        control,
    )?;
    let target = destination(&result);
    let accepted = target.as_deref() == Some(thread);
    let mut delivery = prepared["delivery"].clone();
    delivery["native_acceptance"] = json!(if accepted { "accepted" } else { "unknown" });
    Ok(
        json!({"thread_id":thread,"host_id":p["host_id"],"destination_thread_id":target,"delivered":accepted,"state":if accepted{"message_accepted"}else{"acceptance_unknown"},"requested_model":p["model"],"requested_thinking":p["thinking"],"model_selection":if p.get("model").is_some_and(|v|!v.is_null()){"explicit"}else{"inherited"},"served_model_verified":false,"context_delivery":delivery,"transport":"codex-app-tools-pipe","tool":"send_message_to_thread","content":result["content"],"sent_at":now()}),
    )
}
pub(crate) fn is_codex(method: &str) -> bool {
    matches!(method, "codex.task.read" | "codex.task.send")
}
pub(crate) fn codex_timeout(p: &Value) -> Duration {
    Duration::from_secs(num(p, "timeout_seconds", 60).clamp(5, 300) as u64)
}
pub(crate) fn call_codex(method: &str, p: &Value, control: crate::codex_pipe::Control<'_>) -> R<Value> {
    if !p.is_object() { return Err("params must be an object".into()); }
    let control = control.within(codex_timeout(p));
    control.check()?;
    match method {
        "codex.task.read" => codex_read(p, control),
        "codex.task.send" => codex_send(p, control),
        _ => Err("Unknown registered Runner method".into()),
    }
}
pub fn access(method: &str) -> Option<&'static str> {
    match method {
        "machine.screenshot.capture" | "voice.state" | "voice.status" | "codex.task.read" => {
            Some("read")
        }
        "voice.command"
        | "machine.process.start_hidden"
        | "machine.process.stop"
        | "codex.task.send" => Some("write"),
        _ => None,
    }
}
pub fn call(method: &str, p: &Value) -> Option<R<Value>> {
    access(method)?;
    if !p.is_object() {
        return Some(Err("params must be an object".into()));
    }
    Some(match method {
        "machine.screenshot.capture" => screenshot(p),
        "voice.state" => voice_state(),
        "voice.status" => voice_status(),
        "voice.command" => voice_command(p),
        "machine.process.start_hidden" => process_start(p),
        "machine.process.stop" => process_stop(p),
        "codex.task.read" | "codex.task.send" => {
            let cancel = AtomicBool::new(false);
            call_codex(method, p, crate::codex_pipe::Control::new(Instant::now() + codex_timeout(p), &cancel))
        },
        _ => unreachable!(),
    })
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rpc_native_access_and_parameter_contract() {
        assert_eq!(access("codex.task.send"), Some("write"));
        assert_eq!(access("voice.state"), Some("read"));
        assert!(call("unknown", &json!({})).is_none());
        assert!(call("voice.command", &json!([]))
            .unwrap()
            .unwrap_err()
            .contains("object"));
    }
    #[test]
    fn rpc_native_explicit_model_selection() {
        assert!(selection(&json!({"caller_thread_id":"other"}), "target").is_err());
        assert_eq!(
            selection(
                &json!({"caller_thread_id":"other","model":"sol","thinking":"high"}),
                "target"
            )
            .unwrap(),
            json!({"model":"sol","thinking":"high"})
        );
        for model in [json!(" sol"), json!(""), json!(false), json!("sol\n")] {
            assert!(selection(&json!({"model":model}), "target").is_err())
        }
        assert!(selection(&json!({"thinking":"highest"}), "target").is_err());
        assert_eq!(selection(&json!({}), "target").unwrap(), json!({}));
    }
    #[test]
    fn rpc_native_read_bounds() {
        let args =
            read_args(&json!({"thread_id":"t","turn_limit":999,"max_output_chars_per_item":-1}))
                .unwrap();
        assert_eq!(args["turnLimit"], 10);
        assert_eq!(args["maxOutputCharsPerItem"], 200);
        assert!(read_args(&json!({"thread_id":" "})).is_err());
    }
    #[test]
    fn rpc_native_voice_identity_uses_exact_argv() {
        let saved = json!({"pid":13});
        let rows = vec![
            json!({"pid":13,"command_line":"python.exe \"D:/Dev/Control Plane/skills/voice/scripts/voice.py\" run"}),
        ];
        assert!(owns(&saved, "pid", "run", &rows));
        assert!(!owns(&saved, "pid", "keep", &rows));
        assert!(!owns(&json!({"pid":14}), "pid", "run", &rows));
        assert!(!owns(
            &saved,
            "pid",
            "run",
            &[json!({"pid":13,"command_line":"python.exe evil-voice.py run"})]
        ));
    }
    #[test]
    fn rpc_native_capture_format_and_quality() {
        assert!(capture_options(&json!({"target":"window"})).is_err());
        let (target, _, fmt, q) =
            capture_options(&json!({"target":"MONITOR","image_format":"PNG","quality":0})).unwrap();
        assert_eq!((target.as_str(), fmt.as_str(), q), ("monitor", "png", 25));
        let image = image::RgbImage::from_pixel(3, 2, image::Rgb([1, 2, 3]));
        let (bytes, mime) = encode_image(&image, "png", 90).unwrap();
        assert_eq!(mime, "image/png");
        let decoded = image::load_from_memory(&bytes).unwrap();
        assert_eq!((decoded.width(), decoded.height()), (3, 2));
        assert_eq!(encode_image(&image, "jpeg", 82).unwrap().1, "image/jpeg");
    }
    #[test]
    fn rpc_native_pipe_ambiguity_and_conversion() {
        assert!(select_context(vec![json!({"pipe_path":"a"}), json!({"pipe_path":"b"})]).is_err());
        assert!(valid_pipe(r"\\.\pipe\codex-app-tools-abc"));
        assert!(!valid_pipe(r"\\remote\pipe\codex-app-tools-abc"));
        let result=dynamic_result(&json!({"success":true,"contentItems":[{"type":"inputText","text":"{\"threadId\":\"t\"}"}]})).unwrap();
        assert_eq!(destination(&result).as_deref(), Some("t"));
        assert_eq!(
            dynamic_result(
                &json!({"success":false,"contentItems":[{"type":"inputText","text":"failure"}]})
            )
            .unwrap_err(),
            "failure"
        );
    }
    #[test]
    fn rpc_native_process_rejects_invalid_inputs() {
        for args in [
            json!({}),
            json!({"argv":[]}),
            json!({"argv":[""]}),
            json!({"argv":[1]}),
        ] {
            assert_eq!(process_start(&args).unwrap_err(), "invalid argv")
        }
        assert_eq!(
            process_stop(&json!({"pid":0})).unwrap_err(),
            "invalid/self PID"
        );
        assert_eq!(
            process_stop(&json!({"pid":std::process::id()})).unwrap_err(),
            "invalid/self PID"
        );
    }
    fn write_frame(file: &mut File, value: &Value) -> R<()> {
        let body = serde_json::to_vec(value).map_err(|e| e.to_string())?;
        file.write_all(&(body.len() as u32).to_le_bytes())
            .and_then(|_| file.write_all(&body)).map_err(|e| e.to_string())
    }
    #[test]
    fn rpc_native_named_pipe_frame_roundtrip() {
        use std::os::windows::io::FromRawHandle;
        use windows_sys::Win32::System::Pipes::{
            ConnectNamedPipe, CreateNamedPipeW, PIPE_TYPE_BYTE, PIPE_WAIT,
        };
        let name = format!(
            r"\\.\pipe\runner-rpc-test-{}",
            uuid::Uuid::new_v4().simple()
        );
        let path = wide(&name);
        let raw = unsafe {
            CreateNamedPipeW(
                path.as_ptr(),
                3,
                PIPE_TYPE_BYTE | PIPE_WAIT,
                1,
                4096,
                4096,
                0,
                null(),
            )
        };
        assert_ne!(raw, INVALID_HANDLE_VALUE);
        let owner = Handle(raw);
        let client = std::thread::spawn(move || {
            let cancel = AtomicBool::new(false);
            let control = crate::codex_pipe::Control::new(Instant::now() + Duration::from_secs(3), &cancel);
            let mut exchange = crate::codex_pipe::Exchange::open(&name, control).unwrap();
            exchange.request(7, "tools/list", json!({"threadStartKind":"all"})).unwrap()
        });
        if unsafe { ConnectNamedPipe(owner.0, null_mut()) } == 0 {
            assert_eq!(unsafe { GetLastError() }, ERROR_PIPE_CONNECTED);
        }
        let mut server = unsafe { File::from_raw_handle(owner.0 as _) };
        std::mem::forget(owner);
        let mut head = [0u8; 4];
        server.read_exact(&mut head).unwrap();
        let mut body = vec![0; u32::from_le_bytes(head) as usize];
        server.read_exact(&mut body).unwrap();
        let request: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(request["method"], "tools/list");
        assert_eq!(request["params"]["threadStartKind"], "all");
        write_frame(&mut server, &json!({"jsonrpc":"2.0","id":1,"result":{}})).unwrap();
        write_frame(
            &mut server,
            &json!({"jsonrpc":"2.0","id":7,"result":{"tools":[]}}),
        )
        .unwrap();
        assert_eq!(client.join().unwrap(), json!({"tools":[]}));
    }
}
