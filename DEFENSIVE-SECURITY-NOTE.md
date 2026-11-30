# Runner - Defensive Security Engineering
Prepared 23 November 2026 (Updated 30 November 2026) | Issa Sabah | Individual Defense Access

## Work and purpose
I build and maintain Runner and the AI-agent tooling I use on my own Linux and Windows machines. My security work focuses on request authorisation, credential handling, and cancellation. The selected evidence below concerns Runner's Linux implementation, developed with AI assistance.

I seek Defense Access to investigate, reproduce, and fix suspected vulnerabilities in Runner and third-party components deployed on those machines. No employer, client, or other third-party systems are involved.

## Request authorisation at the identified revision
At revision aacaccc39a2c286447a1c62edc1d040c2bee82d5, Runner's OAuth-grant module binds verified request identity to a task and the digest of the exact job. It checks the authenticated request scope and revalidates credential state at defined admission points. Spawned asynchronous tasks do not inherit that authentication context.

The reviewed design rejects expired, revoked, rotated, removed, or mismatched credentials. Its credential-source checks reject unsafe permissions, symlink components, extra hardlinks, malformed or oversized files, and observed source substitution. These are statements about the identified source and tests, not certification of every later deployment.

## Boundaries
Runner runs with its operating-system account's authority. It is not a per-command operating-system sandbox. Revocation checks do not guarantee atomicity against an independent credential change after a check or cancel an effect already in progress.

## Evidence record
### Source and component tests
The OAuth-grant module was introduced on 7 November 2026 in commit 1329f83b1123c29a2d4622cb403217b2cf9b5651. Component checks run during application preparation on 16 and 17 November each passed 11 tests at revision aacaccc39a2c286447a1c62edc1d040c2bee82d5, using synthetic credentials and temporary state.

Module: linux_oauth_grants.rs.
Source SHA-256: 2614cdfd96f3438662b315c49a32a4b925e37fcd3e32deaae4b967758dd7b2d0.

Representative named tests:
- Credential changes: revoke_expire_rotate_or_remove_registration_denies_original_grant.
- Request identity: scope_is_checked_again_at_admission_and_cannot_cross_owner_or_token.
- Task isolation: spawned_tasks_do_not_inherit_http_authentication.
- Source validation: oversized_malformed_or_nonprivate_sources_fail_closed.
- Source substitution: source_directory_replacement_and_restored_owner_key_remain_denied.

Command used from the Rust module directory for the 16 November component run:
```
cargo test --offline --locked --no-default-features \
  --lib linux_oauth_grants::tests:: -- --test-threads=1
```

### Separate historical integration record
A retained 8 November integration report records 24 execution-authority tests and two HTTP OAuth tests passing. Recorded cases include stopping an owned process tree before a second file effect, stop recovery after restart, and owner replay after revocation and restart. The HTTP cases used authenticated requests and the production constructor. No source revision was captured, so this report cannot certify the current service or be equated with the pinned component evidence above.

### Related privilege control
A separate local sudo-presence service manages cached privilege according to user presence; its 17 November component suite passed 19 tests with a fake clock and mock sudo, without establishing every live privilege path.

### Corroborating defensive-access verification (30 November 2026)
On 30 November 2026, OpenAI approved my personal account (`personal OpenAI account`) for OpenAI Daybreak Blue defensive cybersecurity access (the vetted defensive tier for individuals with defensive cybersecurity requirements; explicitly separate from Daybreak Red) and confirmed Advanced Account Security enrollment for Trusted Access for Cyber. This is included solely as a factual, dated corroborating signal of defensive-practitioner vetting and does not claim Daybreak Red access, program equivalence, or entitlement to Anthropic CVP approval.

## Verification and disclosure
This repository is a clean single-commit public snapshot of the Runner Linux Rust runtime (`rust-mcp`) exported from the hardened source tree (`878cc0e76a8932625f980a9602c2a8ee304d3113`) so the OAuth-grant module and its tests can be inspected and reproduced directly.

Source excerpts and original records (including dated program-approval notices) can be supplied through an agreed review channel. These results apply to their stated dates and revisions and are not a full-system or dependency audit. Any third-party findings will follow the maintainer's disclosure process.
