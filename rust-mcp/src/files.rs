use crate::Result;
use serde_json::{json, Value};
use sha2::{Digest,Sha256};
use std::{io::{Read,Seek,SeekFrom,Write},path::{Path,PathBuf}};
pub const MAX_READ:usize=262144;
pub const MAX_BATCH_READ:usize=1048576;
pub fn hash_bytes(bytes:&[u8])->String {hex::encode(Sha256::digest(bytes))}
#[cfg(windows)]
pub fn host_path(value:&str)->Result<PathBuf>{
    let s=value.replace('\\',"/");
    if s.contains('\0') || s.starts_with("//") || s.len()<3 || !s.as_bytes()[0].is_ascii_alphabetic() || &s.as_bytes()[1..3]!=b":/"
        || s[2..].contains(':') || s.split('/').any(|p|p=="..") {return Err("absolute_Windows_drive_path_required".into());}
    Ok(PathBuf::from(value))
}
#[cfg(not(windows))]
pub fn host_path(value:&str)->Result<PathBuf>{
    if value.contains(['\0','\\']) || value.starts_with("//") || !Path::new(value).is_absolute()
        || Path::new(value).components().any(|c|matches!(c,std::path::Component::ParentDir)) {
        return Err("absolute_local_posix_path_required".into());
    }
    Ok(PathBuf::from(value))
}
// Scheduled file operations bind relative paths to the envelope's cwd. Direct
// filesystem RPCs still require absolute paths through host_path; never use the
// resident process's working directory or rewrite the immutable job envelope.
pub fn job_path(value:&str,cwd:&Path)->Result<PathBuf>{
    if value.is_empty(){return Err("file_path_required".into());}
    let base=host_path(cwd.to_str().ok_or("cwd_is_not_unicode")?)?;
    let path=Path::new(value);
    if path.is_absolute(){return host_path(value);}
    if path.has_root() || path.components().any(|p|matches!(p,std::path::Component::Prefix(_))){
        return Err("file_path_must_be_absolute_or_cwd_relative".into());
    }
    let bound=base.join(path);
    host_path(bound.to_str().ok_or("file_path_is_not_unicode")?)
}
pub(crate) fn ascii_case_prefix(text: &str, word: &str) -> Option<usize> {
    let mut end = 0;
    let mut chars = text.chars();
    for byte in word.bytes() {
        let c = chars.next()?;
        if !crate::char_classes::ascii_case_eq(c, byte) { return None; }
        end += c.len_utf8();
    }
    Some(end)
}
pub(crate) fn secret_key_prefix(text: &str) -> Option<usize> {
    for (first, last) in [("api", "key"), ("access", "token"), ("refresh", "token")] {
        if let Some(n) = ascii_case_prefix(text, first) {
            let extra = usize::from(text[n..].starts_with(['_', '-']));
            if let Some(m) = ascii_case_prefix(&text[n+extra..], last) { return Some(n+extra+m); }
        }
    }
    ["password", "secret"].iter().find_map(|word| ascii_case_prefix(text, word))
}
pub(crate) fn process_token_len(text: &str) -> Option<usize> {
    let (prefix, min, dash) = if let Some(n) = ascii_case_prefix(text, "gh") {
        let c = text[n..].chars().next()?;
        if !b"pousr".iter().any(|v| crate::char_classes::ascii_case_eq(c,*v)) { return None; }
        let end=n+c.len_utf8();
        if !text[end..].starts_with('_') { return None; }
        (end+1,16,false)
    } else if let Some(n)=ascii_case_prefix(text,"sk-") { (n,20,true) } else { return None; };
    let mut count=0;
    let mut end=prefix;
    for c in text[prefix..].chars() {
        if !(c.is_ascii_digit() || c=='_' || (dash && c=='-') || (b'a'..=b'z').any(|b| crate::char_classes::ascii_case_eq(c,b))) { break; }
        count+=1; end+=c.len_utf8();
    }
    (count>=min).then_some(end)
}
pub(crate) fn redact_process_tokens(text: &str) -> String {
    let mut out=String::new();let mut rest=text;
    while !rest.is_empty() {
        if let Some(n)=process_token_len(rest) {out.push_str("[REDACTED]");rest=&rest[n..];}
        else {let c=rest.chars().next().unwrap();out.push(c);rest=&rest[c.len_utf8()..];}
    }
    out
}
fn value_end(text: &str) -> usize {
    text.char_indices().take_while(|(_,c)| !crate::char_classes::is_space(*c) && !matches!(c, '\"' | '\'' | ',' | ';' | '}' | '{'))
        .map(|(i,c)| i+c.len_utf8()).last().unwrap_or(0)
}
pub fn redact(text:&str)->String{
    let mut result = String::new();
    let mut cursor = 0;
    while cursor < text.len() {
        let rest = &text[cursor..];
        let bearer = ascii_case_prefix(rest, "bearer").and_then(|n| {
            let after = &rest[n..];
            let ws = after.len()-after.trim_start_matches(crate::char_classes::is_space).len();
            (ws>0).then_some(n+ws)
        });
        let key = || secret_key_prefix(rest).and_then(|mut n| {
            if rest[n..].starts_with(['\"','\'']) { n+=1; }
            n+=rest[n..].len()-rest[n..].trim_start_matches(crate::char_classes::is_space).len();
            if !rest[n..].starts_with(['=',':']) { return None; }
            n+=1;
            n+=rest[n..].len()-rest[n..].trim_start_matches(crate::char_classes::is_space).len();
            if rest[n..].starts_with(['\"','\'']) { n+=1; }
            Some(n)
        });
        if let Some((prefix, len)) = bearer.or_else(key).and_then(|n| {
            let len=value_end(&rest[n..]); (len>0).then_some((n,len))
        }) {
            result.push_str(&rest[..prefix]); result.push_str("[REDACTED]"); cursor+=prefix+len;
        } else {
            let c=rest.chars().next().unwrap();result.push(c);cursor+=c.len_utf8();
        }
    }
    result
}
#[cfg(test)]
mod redact_pattern_tests {
    use super::redact;
    #[test]
    fn preserves_prefixes_and_delimiters() {
        for (input, expected) in [
            ("Bearer synthetic", "Bearer [REDACTED]"),
            ("xBEARER\u{2003}synthetic;next", "xBEARER\u{2003}[REDACTED];next"),
            ("'API-key' : 'synthetic value'", "'API-key' : '[REDACTED] value'"),
            ("accessToken=synthetic,secret:synthetic}", "accessToken=[REDACTED],secret:[REDACTED]}"),
            ("password=; secret= synthetic/✓", "password=; secret= [REDACTED]"),
            ("secret=  ", "secret=  "),
            ("secret=syn{tail", "secret=[REDACTED]{tail"),
            ("passwOrd:synthetic\napi_key=synthetic", "passwOrd:[REDACTED]\napi_key=[REDACTED]"),
        ] { assert_eq!(redact(input), expected, "{input:?}"); }
    }
}
pub fn public(value:Value)->Value{match value{
    Value::String(s)=>Value::String(redact(&s)),Value::Array(a)=>Value::Array(a.into_iter().map(public).collect()),
    Value::Object(o)=>Value::Object(o.into_iter().map(|(k,v)|{
        let normalized=k.replace('-',"_").to_ascii_lowercase();
        let secret=matches!(normalized.as_str(),"api_key"|"apikey"|"access_token"|"refresh_token"|"password"|"passwd"|"secret"|"authorization"|"cookie"|"cookies");
        let value=if secret && v.is_string(){Value::String("[REDACTED]".into())}else{public(v)};
        (k,value)
    }).collect()),other=>other}}
pub fn utf8_prefix(text:&str,limit:usize)->&str {let mut end=limit.min(text.len());while !text.is_char_boundary(end){end-=1;} &text[..end]}
pub fn read_range(args:&Value)->Result<Value>{
    let p=host_path(args["path"].as_str().ok_or("path_required")?)?;
    let mut file=std::fs::File::open(&p).map_err(|e|format!("read_failed:{e}"))?;
    let before=file.metadata().map_err(|e|e.to_string())?;
    if !before.is_file(){return Err("regular_file_required".into());}
    let size=before.len();let mtime=before.modified().ok();
    let stamp=mtime.and_then(|t|t.duration_since(std::time::UNIX_EPOCH).ok()).map(|d|d.as_nanos());
    let fingerprint=format!("metadata-v1:{}",hash_bytes(format!("{}:{size}:{stamp:?}",p.to_string_lossy()).as_bytes()));
    if args["expected_fingerprint"].as_str().is_some_and(|s|s!=fingerprint){return Err("source_fingerprint_changed".into());}
    let max=(args["max_bytes"].as_u64().unwrap_or(64000) as usize).clamp(1,MAX_READ);
    let offset=if args["tail"].as_bool()==Some(true){size.saturating_sub(max as u64)}else{args["offset"].as_u64().unwrap_or(0)};
    file.seek(SeekFrom::Start(offset)).map_err(|e|e.to_string())?;
    let mut bytes=vec![];Read::by_ref(&mut file).take(max as u64).read_to_end(&mut bytes).map_err(|e|e.to_string())?;
    let after=file.metadata().map_err(|e|e.to_string())?;
    if after.len()!=size||after.modified().ok()!=mtime{return Err("source_changed_during_read".into());}
    let next=offset+bytes.len() as u64;
    Ok(json!({"path":p,"text":redact(&String::from_utf8_lossy(&bytes)),"fingerprint":fingerprint,"size_bytes":size,"offset":offset,
        "fingerprint_kind":"metadata-v1","window_sha256":hash_bytes(&bytes),"content_sha256":if offset==0&&next==size{Some(hash_bytes(&bytes))}else{None},"bytes_read":bytes.len(),"next_offset":if next<size{Some(next)}else{None},"eof":next>=size,"truncated":offset>0||next<size,
        "cursor_semantics":"original file bytes; preserve fingerprint for stable continuation"}))
}
fn read_requests(args:&Value)->Result<&Vec<Value>>{
    let requests=args["requests"].as_array().ok_or("requests_required")?;
    if requests.is_empty()||requests.len()>32{return Err("read_batch_requires_1_to_32_items".into());}
    Ok(requests)
}
/// Admission checks every requested path, including windows a shared budget may skip.
pub fn read_many_paths(args:&Value)->Result<Vec<&str>>{
    read_requests(args)?.iter().map(|request|request["path"].as_str()
        .ok_or_else(||"path_required".into())).collect()
}
pub fn read_many(args:&Value)->Result<Value>{
    let requests=read_requests(args)?;
    let total=(args["max_total_bytes"].as_u64().unwrap_or(256000) as usize).clamp(1,MAX_BATCH_READ);
    let mut remaining=total;let mut results=vec![];
    for (index,a) in requests.iter().enumerate(){
        if remaining==0 {results.push(json!({"index":index,"ok":false,"attempted":false,"truncated":true,"error":"shared_byte_budget_exhausted"}));continue;}
        let mut a=a.clone();let n=(a["max_bytes"].as_u64().unwrap_or(64000) as usize).min(remaining);a["max_bytes"]=json!(n);
        match read_range(&a){Ok(mut v)=>{remaining=remaining.saturating_sub(v["bytes_read"].as_u64().unwrap_or(0) as usize);v["index"]=json!(index);v["ok"]=json!(true);results.push(v)},Err(e)=>results.push(json!({"index":index,"ok":false,"error":e}))}
    }Ok(json!({"truncated":results.iter().any(|v|v["truncated"]==true),"results":results,"source_bytes_read":total-remaining,"max_total_bytes":total}))
}

/// Validate the shared bounded metadata request before observing paths or admitting a job.
pub fn stat_paths(args:&Value)->Result<Vec<&str>>{
    let paths=args["paths"].as_array().filter(|p|!p.is_empty()&&p.len()<=32)
        .ok_or("paths_must_contain_1_to_32_exact_paths")?;
    paths.iter().map(|p|p.as_str().filter(|s|!s.is_empty())
        .ok_or_else(||"each_path_must_be_a_nonempty_string".into())).collect()
}
/// Observe metadata only; each path retains its own success or error record.
pub fn stat_many(args:&Value)->Result<Value>{
    let paths=stat_paths(args)?;
    let records:Vec<Value>=paths.iter().map(|value|{
        let supplied=*value;
        let observed=(||{
            let path=host_path(supplied)?;
            let metadata=match std::fs::metadata(&path){
                Ok(metadata)=>metadata,
                Err(error) if error.kind()==std::io::ErrorKind::NotFound=>return Ok(json!({"path":path,"exists":false,"content_read":false})),
                Err(error)=>return Err(error.to_string()),
            };
            let modified=metadata.modified().map_err(|e|e.to_string())?;
            let nanos=match modified.duration_since(std::time::UNIX_EPOCH){
                Ok(duration)=>duration.as_nanos() as i128,
                Err(error)=>-(error.duration().as_nanos() as i128),
            };
            Ok::<_,String>(json!({"path":path,"exists":true,"kind":if metadata.is_dir(){"directory"}else{"file"},
                "bytes":if metadata.is_file(){Some(metadata.len())}else{None},"mtime_ns":nanos,"content_read":false}))
        })();
        observed.unwrap_or_else(|error|json!({"path":supplied,"exists":null,"error":redact(&error),"content_read":false}))
    }).collect();
    Ok(json!({"paths":records,"version":"1.0.0","semantics":"Observed now; not a permission grant or content read"}))
}

pub fn atomic_json(path:&Path,value:&Value)->Result<()> {
    let parent=path.parent().ok_or("parent_missing")?;std::fs::create_dir_all(parent).map_err(|e|e.to_string())?;
    let temp=parent.join(format!(".{}.tmp",uuid::Uuid::new_v4()));
    let result=(||{let mut f=std::fs::OpenOptions::new().create_new(true).write(true).open(&temp).map_err(|e|e.to_string())?;
        f.write_all(&serde_json::to_vec(value).map_err(|e|e.to_string())?).map_err(|e|e.to_string())?;f.sync_all().map_err(|e|e.to_string())?;drop(f);
        // rename() does not replace an existing destination on Windows. Journals are
        // immutable per phase; callers use different paths for each phase.
        std::fs::hard_link(&temp,path).map_err(|e|format!("immutable_record_exists_or_publish_failed:{e}"))?;Ok(())})();
    let _=std::fs::remove_file(temp);result
}
#[cfg(test)]mod tests{use super::*;
 #[cfg(windows)]
 #[test]fn paths_reject_network_traversal_and_ads(){for p in ["/tmp/a","C:relative","C:/a/../secret","//server/share","C:/a:stream","E:relative","E:/a:stream","🎵:/x","あ/x"]{assert!(host_path(p).is_err(),"{p}");}assert!(host_path("D:/Dev/Harbour/a.json").is_ok());}
 #[cfg(windows)]
 #[test]fn paths_accept_every_windows_drive(){for letter in b'A'..=b'Z'{for root in [format!("{}:/",letter as char),format!("{}:\\",letter.to_ascii_lowercase() as char)]{assert!(host_path(&(root+"folder/file.txt")).is_ok());}}}
 #[test]fn redaction_is_explicit(){assert_eq!(redact("Bearer abc123"),"Bearer [REDACTED]");}
 #[test]fn unicode_prefix_is_valid(){assert_eq!(utf8_prefix("a🎵b",3),"a");}
}
