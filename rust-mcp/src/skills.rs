//! SEP-2640 catalog over existing, in-place skill packages.
use rmcp::{model::*, service::RequestContext, RoleServer};
use std::{collections::BTreeMap, fs::{self, File}, io::{self, Read}, path::{Component, Path, PathBuf}};
use std::os::{fd::{AsRawFd, FromRawFd}, unix::{ffi::OsStrExt,fs::MetadataExt}};
use sha2::{Digest, Sha256};
use base64::Engine;

// Skill Unifier's COPY_IGNORE, the canonical owner's publication boundary.
const OMIT: &[&str] = &[".git", ".venv", "node_modules", "__pycache__", ".pytest_cache", ".mypy_cache", "target"];
fn advertised(c: &ClientCapabilities) -> bool {
    c.extensions.as_ref().is_some_and(|e| e.contains_key(SKILLS_EXTENSION_ID))
}
pub(crate) fn negotiated(ctx: &RequestContext<RoleServer>) -> bool {
    ctx.client_capabilities().as_ref().is_some_and(advertised)
}
pub(crate) fn enabled(c: &ClientCapabilities) -> bool { advertised(c) }
pub(crate) fn require(ctx: &RequestContext<RoleServer>) -> Result<(), rmcp::ErrorData> {
    if negotiated(ctx) { Ok(()) } else { Err(rmcp::ErrorData::invalid_request("skills_extension_not_negotiated", None)) }
}
fn roots() -> Vec<PathBuf> {
    let Some(home)=std::env::var_os("HOME").map(PathBuf::from) else { return vec![] };
    vec![home.join("Documents/Dev/control-plane/skills"),home.join(".claude/skills"),home.join(".codex/skills"),home.join(".codex/skills/.system"),home.join(".agents/skills"),PathBuf::from("/usr/share/omarchy/default/agents/skills")]
}
fn encode(s: &str) -> String {
    let mut out=String::new();
    for b in s.bytes() { if b.is_ascii_alphanumeric() || b"-._~".contains(&b) { out.push(b as char) } else { out.push_str(&format!("%{b:02X}")) } }
    out
}
fn name_ok(name: &str) -> bool {
    !name.is_empty() && name.len() <= 64 && !name.starts_with('-') && !name.ends_with('-') && !name.contains("--") && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b==b'-')
}
// Each component is opened relative to a pinned directory descriptor; neither
// a final symlink nor a replaced intermediate directory can escape the package.
fn open_file(root: &Path, rel: &Path) -> io::Result<File> {
    if !root.is_absolute() {return Err(io::ErrorKind::InvalidInput.into())}
    let mut dir=File::open("/")?;
    let mut components:Vec<_>=root.components().filter(|c|!matches!(c,Component::RootDir)).collect();
    let before=components.len();components.extend(rel.components());
    if components.len()==before{return Err(io::ErrorKind::InvalidInput.into())}
    for (index,component) in components.iter().enumerate() {
        let Component::Normal(name)=component else {return Err(io::ErrorKind::InvalidInput.into())};
        let c=std::ffi::CString::new(name.as_bytes()).map_err(|_|io::ErrorKind::InvalidInput)?;
        let flags=libc::O_RDONLY|libc::O_CLOEXEC|libc::O_NOFOLLOW|if index+1<components.len(){libc::O_DIRECTORY}else{0};
        let fd=unsafe{libc::openat(dir.as_raw_fd(),c.as_ptr(),flags)};
        if fd<0{return Err(io::Error::last_os_error())}
        dir=unsafe{File::from_raw_fd(fd)};
    }
    if !dir.metadata()?.is_file(){return Err(io::ErrorKind::InvalidInput.into())} Ok(dir)
}
fn frontmatter(bytes:&[u8]) -> Option<SkillFrontmatter> {
    let text=std::str::from_utf8(bytes).ok()?;
    let mut lines=text.split_inclusive('\n');
    if lines.next()?.trim_end_matches(['\r','\n'])!="---" {return None}
    let mut yaml=String::new(); let mut closed=false;
    for line in lines {if line.trim_end_matches(['\r','\n'])=="---" {closed=true;break} yaml.push_str(line);}
    if !closed {return None}
    let mut options=serde_saphyr::Options::default();options.budget=None;
    let value:serde_json::Value=serde_saphyr::from_str_with_options(&yaml,options).ok()?;
    serde_json::from_value(value).ok()
}
fn files(root:&Path, dir:&Path, out:&mut Vec<PathBuf>) -> io::Result<()> {
    let mut entries=fs::read_dir(root.join(dir))?.collect::<Result<Vec<_>,_>>()?;
    entries.sort_by_key(|e|e.file_name());
    for entry in entries {
        let name=entry.file_name(); if OMIT.iter().any(|x|name==*x){continue}
        let child=dir.join(&name); let kind=entry.file_type()?;
        if kind.is_symlink(){continue} else if kind.is_dir(){files(root,&child,out)?} else if kind.is_file(){out.push(child)}
    } Ok(())
}
#[derive(Clone)]
struct Entry { skill: Skill, root: PathBuf, files: BTreeMap<String,PathBuf> }
type Fingerprint=Vec<(PathBuf,u64,u64,u64,i64,i64,i64,i64)>;
type Cache=std::collections::HashMap<PathBuf,(Fingerprint,Entry)>;
static CACHE:std::sync::OnceLock<std::sync::Mutex<Cache>>=std::sync::OnceLock::new();
fn fingerprint(root:&Path,paths:&[PathBuf])->io::Result<Fingerprint> {
    paths.iter().map(|p|{let m=open_file(root,p)?.metadata()?;
        Ok((p.clone(),m.dev(),m.ino(),m.len(),m.mtime(),m.mtime_nsec(),m.ctime(),m.ctime_nsec()))}).collect()
}
fn entry(root:PathBuf, name:&str) -> io::Result<Option<Entry>> {
    let mut paths=Vec::new(); files(&root,Path::new(""),&mut paths)?;
    let identity=fingerprint(&root,&paths)?;
    let cache=CACHE.get_or_init(Default::default);
    if let Ok(cache)=cache.lock(){if let Some((old,entry))=cache.get(&root){if *old==identity && entry.skill.name()==name{return Ok(Some(entry.clone()))}}}
    let mut md=Vec::new();open_file(&root,Path::new("SKILL.md"))?.read_to_end(&mut md)?;
    let Some(frontmatter)=frontmatter(&md) else{return Ok(None)};
    if frontmatter.name!=name || !name_ok(name) || frontmatter.description.is_empty(){return Ok(None)}
    let mut resources=Vec::new();let mut mapping=BTreeMap::new();
    for path in &paths {
        let segments:Option<Vec<_>>=path.components().map(|c|match c {Component::Normal(s)=>s.to_str().map(encode),_=>None}).collect();
        let Some(segments)=segments else{return Ok(None)};
        let uri=format!("skill://{name}/{}",segments.join("/"));
        let mut file=open_file(&root,&path)?;let mut hash=Sha256::new();let mut size=0u64;let mut buffer=[0u8;65536];
        loop {let n=file.read(&mut buffer)?;if n==0{break}hash.update(&buffer[..n]);size+=n as u64;}
        resources.push(SkillResource::new(&uri,format!("sha256:{}",hex::encode(hash.finalize())),size));mapping.insert(uri,path.clone());
    }
    let skill=Skill::new(format!("skill://{name}/SKILL.md"),frontmatter,SkillResources::Files(resources));
    if skill.validate().is_err(){return Ok(None)}
    if fingerprint(&root,&paths)?!=identity {return Err(io::ErrorKind::Interrupted.into())}
    let value=Entry{skill,root:root.clone(),files:mapping};
    if let Ok(mut cache)=cache.lock(){cache.insert(root,(identity,value.clone()));}
    Ok(Some(value))
}
fn catalog_from(roots:&[PathBuf], filter:Option<&str>) -> Vec<Entry> {
    let canonical_roots:Vec<_>=roots.iter().filter_map(|p|p.canonicalize().ok()).collect();
    let declared = roots.first().and_then(|root|fs::read(root.join("registry.json")).ok())
        .and_then(|bytes|serde_json::from_slice::<serde_json::Value>(&bytes).ok())
        .and_then(|value|value.get("skills").and_then(|s|s.as_array()).cloned())
        .map(|skills|skills.into_iter().filter_map(|s|Some((s.get("name")?.as_str()?.to_owned(),s.get("activation")?.as_str()?.to_owned()))).collect::<BTreeMap<_,_>>());
    let canonical=roots.first().and_then(|p|p.canonicalize().ok());
    let requires_registry=roots.first().is_some_and(|p|p.ends_with("Documents/Dev/control-plane/skills"));
    let mut found=BTreeMap::new();
    for base in &canonical_roots {
        let Ok(read)=fs::read_dir(base) else {continue}; let mut dirs:Vec<_>=read.filter_map(Result::ok).collect();dirs.sort_by_key(|e|e.file_name());
        for dir in dirs {
            let Some(name)=dir.file_name().to_str().map(str::to_owned) else {continue};
            if !name_ok(&name) || found.contains_key(&name) || filter.is_some_and(|wanted|wanted!=name){continue}
            let Ok(target)=dir.path().canonicalize() else {continue};
            if !canonical_roots.iter().any(|r|target.starts_with(r)) || !target.is_dir(){continue}
            if canonical.as_ref().is_some_and(|root|target.starts_with(root)) {
                match declared.as_ref().and_then(|set|set.get(&name)) {
                    Some(state) if state!="staged-only"=>{},
                    None if !requires_registry && declared.is_none()=>{},
                    _=>continue,
                }
            }
            if let Ok(Some(skill))=entry(target,&name){found.insert(name,skill);}
        }
    } found.into_values().collect()
}
fn uri_name(uri:&str)->Option<&str> {
    let (name,_)=uri.strip_prefix("skill://")?.split_once('/')?;
    name_ok(name).then_some(name)
}
pub(crate) fn list() -> Vec<Skill> { catalog_from(&roots(),None).into_iter().map(|x|x.skill).collect() }
fn get_from(roots:&[PathBuf],uri:&str) -> Option<Skill> { catalog_from(roots,Some(uri_name(uri)?)).into_iter().find(|e|e.skill.uri==uri).map(|e|e.skill) }
pub(crate) fn get(uri:&str) -> Option<Skill> {get_from(&roots(),uri)}
fn read_from(roots:&[PathBuf],uri:&str) -> io::Result<Option<ResourceContents>> {
    let Some(name)=uri_name(uri) else{return Ok(None)};
    let Some(e)=catalog_from(roots,Some(name)).into_iter().find(|e|e.files.contains_key(uri)) else{return Ok(None)};
    let mut bytes=Vec::new();open_file(&e.root,&e.files[uri])?.read_to_end(&mut bytes)?;
    let SkillResources::Files(resources)=&e.skill.resources else{return Err(io::ErrorKind::InvalidData.into())};
    let manifest=resources.iter().find(|resource|resource.uri==uri).ok_or(io::ErrorKind::InvalidData)?;
    manifest.verify(&bytes).map_err(|_|io::ErrorKind::InvalidData)?;
    let content=match String::from_utf8(bytes) {Ok(s)=>ResourceContents::text(s,uri),Err(e)=>ResourceContents::blob(base64::engine::general_purpose::STANDARD.encode(e.into_bytes()),uri)};
    Ok(Some(content))
}
pub(crate) fn read(uri:&str) -> io::Result<Option<ResourceContents>> {read_from(&roots(),uri)}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn target_build_cache_is_excluded_from_skill_manifest() {
        let root=tempfile::tempdir().unwrap();let package=root.path().join("review-skill");
        fs::create_dir_all(package.join("target/debug")).unwrap();
        fs::create_dir_all(package.join("nested/target")).unwrap();
        fs::create_dir_all(package.join("target-not-cache")).unwrap();
        fs::write(package.join("SKILL.md"),"---\nname: review-skill\ndescription: Test package\n---\n# Test\n").unwrap();
        fs::write(package.join("target/debug/artifact"),b"cache").unwrap();
        fs::write(package.join("nested/target/artifact"),b"nested cache").unwrap();
        fs::write(package.join("target-not-cache/keep.txt"),b"sibling payload").unwrap();
        let entries=catalog_from(&[root.path().to_path_buf()],None);assert_eq!(entries.len(),1);
        let SkillResources::Files(files)=&entries[0].skill.resources else {panic!("expected manifest")};
        let uris:Vec<_>=files.iter().map(|f|f.uri.as_str()).collect();
        assert_eq!(uris,vec!["skill://review-skill/SKILL.md","skill://review-skill/target-not-cache/keep.txt"]);
        let file=files.iter().find(|f|f.uri.ends_with("keep.txt")).unwrap();
        file.verify(b"sibling payload").unwrap();assert!(file.verify(b"different").is_err());
        assert!(read_from(&[root.path().to_path_buf()],"skill://review-skill/target/debug/artifact").unwrap().is_none());
        match read_from(&[root.path().to_path_buf()],&file.uri).unwrap().unwrap(){
            ResourceContents::TextResourceContents{text,..}=>assert_eq!(text,"sibling payload"),_=>panic!("expected text")
        }
    }
    #[test]
    fn published_manifest_contains_exact_owned_files_and_digests() {
        let root=tempfile::tempdir().unwrap();let package=root.path().join("review-skill");
        fs::create_dir_all(package.join("references")).unwrap();
        fs::write(package.join("SKILL.md"),"---\nname: review-skill\ndescription: >-\n  Review changes\nmetadata:\n  owner: test\n---\n# Review\n").unwrap();
        fs::write(package.join("references/read me.md"),b"source bytes").unwrap();
        let entries=catalog_from(&[root.path().to_path_buf()],None);assert_eq!(entries.len(),1);
        let skill=&entries[0].skill;assert_eq!(skill.frontmatter.description,"Review changes");assert_eq!(skill.frontmatter.extra["metadata"]["owner"],"test");
        assert_eq!(get_from(&[root.path().to_path_buf()],&skill.uri).unwrap(),*skill);
        let SkillResources::Files(files)=&skill.resources else{panic!("expected manifest")};
        let file=files.iter().find(|f|f.uri.ends_with("references/read%20me.md")).unwrap();
        file.verify(b"source bytes").unwrap();assert!(file.verify(b"modified bytes").is_err());
        let read=read_from(&[root.path().to_path_buf()],&file.uri).unwrap().unwrap();
        match read {ResourceContents::TextResourceContents{text,..}=>assert_eq!(text,"source bytes"),_=>panic!("expected text")}
        assert!(read_from(&[root.path().to_path_buf()],"skill://review-skill/../outside").unwrap().is_none());
        assert_eq!(fs::read(&entries[0].root.join(&entries[0].files[&file.uri])).unwrap(),b"source bytes");
        fs::write(package.join("references/read me.md"),b"new content!").unwrap();
        let changed=catalog_from(&[root.path().to_path_buf()],None);
        let SkillResources::Files(changed_files)=&changed[0].skill.resources else{panic!("expected manifest")};
        let fresh=changed_files.iter().find(|f|f.uri==file.uri).unwrap();
        assert_ne!(file.digest,fresh.digest);fresh.verify(b"new content!").unwrap();
    }
    #[test]
    fn roots_and_manifest_do_not_follow_escape_symlinks() {
        use std::os::unix::fs::symlink;
        let root=tempfile::tempdir().unwrap();let outside=tempfile::tempdir().unwrap();
        let package=root.path().join("safe");fs::create_dir(&package).unwrap();
        fs::write(package.join("SKILL.md"),"---\nname: safe\ndescription: fixture\n---\nbody\n").unwrap();
        fs::write(outside.path().join("outside.txt"),"outside").unwrap();symlink(outside.path().join("outside.txt"),package.join("escape")).unwrap();
        symlink(outside.path(),package.join("elsewhere")).unwrap();
        let entries=catalog_from(&[root.path().to_path_buf()],None);assert_eq!(entries.len(),1);
        assert_eq!(entries[0].files.len(),1);assert!(open_file(&package,Path::new("escape")).is_err());
        assert!(open_file(&package,Path::new("elsewhere/outside.txt")).is_err());
        assert!(open_file(&package,Path::new("../outside.txt")).is_err());
    }
    #[test]
    fn canonical_root_wins_duplicate_names() {
        let first=tempfile::tempdir().unwrap();let second=tempfile::tempdir().unwrap();
        for (root,description) in [(first.path(),"canonical"),(second.path(),"projection")] {
            let dir=root.join("same");fs::create_dir(&dir).unwrap();fs::write(dir.join("SKILL.md"),format!("---\nname: same\ndescription: {description}\n---\n")).unwrap();
        }
        let entries=catalog_from(&[first.path().to_path_buf(),second.path().to_path_buf()],None);
        assert_eq!(entries.len(),1);assert_eq!(entries[0].skill.frontmatter.description,"canonical");
    }
    #[test]
    fn staged_registry_entry_stays_unpublished_through_projection() {
        use std::os::unix::fs::symlink;
        let canonical=tempfile::tempdir().unwrap();let projected=tempfile::tempdir().unwrap();
        fs::write(canonical.path().join("registry.json"),r#"{"skills":[{"name":"available","activation":"available-from-control-plane"},{"name":"staged","activation":"staged-only"}]}"#).unwrap();
        for name in ["available","staged"] {let dir=canonical.path().join(name);fs::create_dir(&dir).unwrap();
            fs::write(dir.join("SKILL.md"),format!("---\nname: {name}\ndescription: fixture\n---\n")).unwrap();
            symlink(&dir,projected.path().join(name)).unwrap();}
        let roots=[canonical.path().to_path_buf(),projected.path().to_path_buf()];let entries=catalog_from(&roots,None);
        assert_eq!(entries.len(),1);assert_eq!(entries[0].skill.name(),"available");
        fs::remove_file(projected.path().join("staged")).unwrap();fs::create_dir(projected.path().join("staged")).unwrap();
        fs::write(projected.path().join("staged/SKILL.md"),"---\nname: staged\ndescription: standalone\n---\n").unwrap();
        assert_eq!(catalog_from(&roots,None).len(),2);
    }
    #[tokio::test]
    async fn stdio_exposes_skills_only_after_peer_negotiation() {
        use rmcp::ServiceExt;
        use serde_json::{json,Value};
        use tokio::io::{AsyncBufReadExt,AsyncWriteExt,BufReader};
        for enabled in [false,true] {
            let dir=tempfile::tempdir().unwrap();
            for folder in ["inbox","outbox","archive"] {fs::create_dir(dir.path().join(folder)).unwrap();}
            let config=serde_json::from_value(json!({"execution_mode":"external_resident","schema_version":1,
                "runtime_root":dir.path(),"state_dir":dir.path().join("state"),"default_cwd":dir.path(),
                "codex_config":dir.path().join("unused"),"alias_identity":dir.path().join("unused-alias"),
                "max_kernels":0,"idle_seconds":0,"kernel_memory_mib":0,"kernel_process_limit":0,
                "decision":{"base_url":"http://127.0.0.1:1","token_file":dir.path().join("unused-token"),"expected_implementation":"native-rust","timeout_ms":1000}})).unwrap();
            let app=crate::server::App::new(config,dir.path().join("config")).unwrap();
            let (client,server)=tokio::io::duplex(65536);let (server_read,server_write)=tokio::io::split(server);
            let task=tokio::spawn(async move {
                let service=(crate::server::Handler{app}).serve((server_read,server_write)).await.unwrap();
                service.waiting().await.unwrap();
            });
            let (client_read,mut client_write)=tokio::io::split(client);let mut lines=BufReader::new(client_read).lines();
            let caps=if enabled {json!({"extensions":{"io.modelcontextprotocol/skills":{}}})}else{json!({})};
            let init=json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":caps,"clientInfo":{"name":"fixture","version":"1"}}});
            client_write.write_all(format!("{init}\n").as_bytes()).await.unwrap();
            let response:Value=serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
            assert_eq!(response["result"]["capabilities"]["extensions"]["io.modelcontextprotocol/skills"].is_object(),enabled,"{response}");
            client_write.write_all(b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n").await.unwrap();
            let call=json!({"jsonrpc":"2.0","id":2,"method":"skills/get","params":{"uri":"skill://fixture-impossible-skill-8765/SKILL.md"}});
            client_write.write_all(format!("{call}\n").as_bytes()).await.unwrap();
            let response:Value=serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
            assert_eq!(response["error"]["message"],if enabled {"skill_not_found"}else{"skills_extension_not_negotiated"},"{response}");
            drop(client_write);drop(lines);task.await.unwrap();
        }
    }
    #[test]
    #[ignore="requires the installed canonical Control Plane skills tree"]
    fn installed_canonical_skill_reads_in_place_and_matches_manifest() {
        let uri="skill://decisions/SKILL.md";
        let skill=get(uri).expect("installed canonical decisions skill");
        let content=read(uri).unwrap().expect("installed canonical skill resource");
        let ResourceContents::TextResourceContents{text,..}=content else{panic!("expected markdown")};
        let home=PathBuf::from(std::env::var_os("HOME").unwrap());
        assert_eq!(text.as_bytes(),fs::read(home.join("Documents/Dev/control-plane/skills/decisions/SKILL.md")).unwrap());
        let SkillResources::Files(files)=skill.resources else{panic!("expected manifest")};
        files.iter().find(|f|f.uri==uri).unwrap().verify(text.as_bytes()).unwrap();
    }
    #[test]
    #[ignore="measures the installed skill catalog"]
    fn installed_catalog_cold_and_warm() {
        let started=std::time::Instant::now();let first=list();let cold=started.elapsed();
        let started=std::time::Instant::now();let second=list();let warm=started.elapsed();
        assert!(!first.is_empty());assert_eq!(first.len(),second.len());
        assert!(first.iter().all(|s|s.validate().is_ok()));
        eprintln!("catalog_entries={} cold_ms={} warm_ms={}",first.len(),cold.as_millis(),warm.as_millis());
    }
}
