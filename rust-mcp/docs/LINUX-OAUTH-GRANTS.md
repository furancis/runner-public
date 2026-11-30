# Linux host-owned opaque OAuth request grants

`src/linux_oauth_grants.rs` supplies the concrete server-owned
`LinuxJobGrantSource`. It consumes the existing Rust issuer's database schema,
recovered read-only from
`gemini-rust/src/main.rs`.
No real OAuth state or credentials were read during implementation.

The recovered source stores:

```text
Database { owner_key, clients: map<ClientId, Client>,
           tokens: map<SHA256(raw token), Token>, passkeys: [] }
Client { redirects: [string], secret_hash: string|null, auth_method: string }
Token  { client: ClientId, kind: "access"|"refresh", family: string,
         expires: UnixSeconds }
Passkey { id, rp_id, public_key, count }
```

Refresh rotates a family by removing its existing entries and issuing new access
and refresh fingerprints. Revocation removes the entire family. An access token
must remain present, unexpired and attached to its exact current registration.
The selected registration must use the recovered supported authentication method
and redirect policy. Tokens do not contain a caller-supplied task authorization.
The grant producer binds a native request only after the transport authenticates
its bearer, while existing Dispatch and effect checks retain their authority.

## Host and transport integration

The installed host constructs one owner with:

```rust,ignore
let owner = Arc::new(LinuxOAuthGrantOwner::from_host(
    protected_descriptor.oauth_state_path,
    protected_descriptor.oauth_issuer,
    effective_uid,
)?);
```

The path and issuer must come from the trusted installation binding. Neither
HTTP `Host`, MCP arguments, environment discovery, caller grant files nor a local
process uid establishes the issuer's authority. `from_host` validates the
host-selected source's protections; installing the actual canonical issuer is
the host's responsibility.

The HTTP boundary extracts the bearer from trusted request `Parts` or the
transport's own authenticated extensions and wraps actual request handling:

```rust,ignore
owner.with_bearer(actual_authorization_bearer, async {
    // Dispatch compose() calls source.authorize(task, exact_job, None).
    // Continue the authenticated request on this same Tokio task.
    handle_request().await
}).await
```

`with_bearer` verifies the raw token against the current persisted database and
retains only its SHA256 fingerprint and derived binding. The first
`authorize(..., None)` rereads current state and must run inside this owner's
Tokio task-local scope. This scope cannot be constructed from MCP JSON and does
not propagate into spawned tasks or processes. Middleware that scopes only a
service-future construction step, then polls request work outside that scope,
will correctly fail admission. Transport integration must cover actual future
polling and preserve each request's identity; a session-wide authenticated flag
is insufficient. A batch within one authenticated request may derive multiple
exact jobs.

For queued effect checks, `authorize(..., Some(previous))` finds only records
previously created by authenticated admission and rereads the original token and
registration. An active foreign request scope cannot reuse another bearer or
owner's record. A subsequent admission always requires fresh authenticated scope,
even when an identical job was registered earlier.

## Binding and failure behavior

A private in-memory map namespaces records by `(task_id,
SHA256(canonical native job))`. Records contain the independently verified token
fingerprint and the four-field public projection:

```json
{"principal":"derived SHA256", "revision":"derived SHA256",
 "task_id":"exact Dispatch task", "request_hash":"exact native job digest"}
```

`principal` hashes issuer, owner identity and client identity. `revision` additionally
hashes this owner's fresh generation, chosen path and parent identity, original
token fingerprint and complete selected token/registration metadata. Neither raw
token, owner key, family, client secret hash nor token fingerprint enters the
queue or public projection. Types retaining private state intentionally omit
`Debug` and serialization.

Each validation reopens and rereads the bounded database. The source must be an
absolute path without symlink components; opening each directory component and
the file uses `O_NOFOLLOW`. The immediate state directory must belong to the
effective uid with mode `0700`; the regular state file must belong to that uid,
have mode `0600` or `0400`, and have one hard link. Reads reject oversized files,
partial/in-place writes detected through metadata, and replacements during the
read. Atomic source replacement between calls remains supported, matching the
recovered issuer's persistence method. The parent directory's device/inode and
hashed `owner_key` are pinned. A parent protection/identity change or observed
owner-key change permanently invalidates that owner instance.

Unrelated token updates preserve an existing grant. Removal, expiry, family or
client change, registration alteration/removal, or changed owner/source denies
it. A failed stored-token revalidation discards that request record. Unknown
records, different job bytes, wrong task, modified previous projections and
post-restart queue records fail closed. A restart cannot silently restore grants
from public queue metadata. The host must explicitly reconcile/re-admit pending
work through the authenticated path.

The registry prunes expired tokens without an arbitrary request-count cap.
Errors expose only a fixed denial code. Protected state reads retain a 4 MiB
transport safety bound; unrelated issuer registrations and tokens do not impose
additional grant admission counts.

A state read proves current authority at that check's observation boundary. The
producer does not lock an independent external issuer's writer through a native
effect. The existing scheduler must retain its admission/effect checks; this
module does not claim atomic revocation across an external writer and an effect.

## Evidence and activation boundary

Module tests use private temporary files with the recovered real schema and
synthetic tokens only. They exercise unauthenticated admission denial, refresh
rejection, exact task/digest binding, original-grant effect rereads, bearer scope
isolation, revocation, expiry, rotation, registration change, owner change,
restart, private-file protections, atomic unrelated updates and admission beyond
the former arbitrary request-count cap.

A passing synthetic module test establishes this source component's behavior.
It does not establish that an installed canonical database, protected host
binding, authenticated HTTP route, or production native write journey exists.
Those require separate integration evidence from the owning host. This document
makes no production activation claim.

## Recovered Linux issuer

`src/linux_oauth_gateway.rs` adapts the installed Windows `gemini-rust` issuer
without its native proxy subprocess. `serve(app, grants, issuer_base,
passkey_origins, port, shutdown)` binds only IPv4 loopback and merges
`oauth_origin::router(app, grants, port, issuer_base)` at `/mcp`. The host service owns the
public HTTPS transport and issuer placement; the gateway does not discover or
change either one.

The recovered OAuth discovery, dynamic registration, PKCE code exchange,
consent/CSRF, passkey verification, access/refresh lifetimes, family rotation and
revocation retain their Windows behavior. Existing Windows consent and
registration security controls remain intact. Existing credentials stay inside
the issuer process and its protected state file; no new key, identity or
registration is silently substituted when that file is missing.

Linux reads reject symlink components, hard links, nonprivate state, and source
replacement during the read. The loaded issuer pins its parent directory and
owner identity. Persistent updates create a private exclusive candidate and
rename it relative to the verified directory descriptor. A failed write leaves
live and persisted state unchanged, so code exchange, refresh, revoke and
passkey operations remain retryable. Atomic unrelated token updates are loaded
before each request; an observed owner or parent replacement refuses the
request instead of adopting another identity.

The intentional installer-only `migrate_state(source, destination)` transition
reads actual existing issuer bytes in process, validates the real schema and a
stable regular-file read, and creates an absent Linux destination with mode
`0600` under an owned `0700` directory. It accepts the mounted Windows source's
different file modes and hard links without changing it. It never overwrites an
existing Linux state file, logs credential bytes, invents credentials, or runs
as a fallback from ordinary load. Its regression preserves original client and
token-family records, refuses malformed source and refuses destination
replacement. Migration is a snapshot transition; the installer owns ensuring
the selected source is the actual canonical issuer at cutover.

The intentional `create_local_client(state_path, credentials_path)` installer
operation registers the requested local Claude/Codex transport client and issues
an ordinary token family through the same issuer transaction. It reserves an
absent private credentials file before updating issuer state, stores the exact
four-field local client schema (`client_id`, `access_token`, `refresh_token`,
`expires_at`), and refuses to overwrite existing credentials. Token family
rotation, expiry and revocation use the ordinary endpoints; no public bypass or
claimed external consent is introduced. The registration uses the existing
supported native callback metadata at `http://127.0.0.1:51743/runner/callback`;
installation starts no callback listener or browser. Its component test verifies
the actual issued bearer against the grant source and refreshes through the
real issuer handler, then verifies the old bearer is revoked.
