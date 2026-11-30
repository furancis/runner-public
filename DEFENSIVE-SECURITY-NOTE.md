# Runner - Defensive Security Engineering
Prepared 23 November 2026 (Updated 1 December 2026) | Issa Sabah | Individual Defense Access

## Work and purpose
I build and maintain Runner and the AI-agent tooling I use on my own Linux and Windows machines. My security work focuses on request authorisation, credential handling, and cancellation. The selected evidence below concerns Runner's Linux implementation.

I seek Defense Access to investigate, reproduce, and fix suspected vulnerabilities in Runner and third-party components deployed on those machines. No employer, client, or other third-party systems are involved.

## Request authorisation at the identified revision
In this snapshot, Runner's OAuth-grant module binds verified request identity to a task and the digest of the exact job. It checks the authenticated request scope and revalidates credential state at defined admission points. Spawned asynchronous tasks do not inherit that authentication context.

The reviewed design rejects expired, revoked, rotated, removed, or mismatched credentials. Its credential-source checks reject unsafe permissions, symlink components, extra hardlinks, malformed or oversized files, and observed source substitution. These are statements about this source and its tests, not certification of every later deployment.

## Boundaries
Runner runs with its operating-system account's authority. It is not a per-command operating-system sandbox. Revocation checks do not guarantee atomicity against an independent credential change after a check or cancel an effect already in progress.

## Evidence record
### Source and component tests
The OAuth-grant component tests use synthetic credentials and temporary state. From the repository root, verify the module bytes with `sha256sum -c` using this entry:

```text
d759ffbc87f0bad804210d6d1897c2b64fe4a2a0fc0fbd25baf936ccaeb06f27  rust-mcp/src/linux_oauth_grants.rs
```

Representative named tests:
- Credential changes: revoke_expire_rotate_or_remove_registration_denies_original_grant.
- Request identity: scope_is_checked_again_at_admission_and_cannot_cross_owner_or_token.
- Task isolation: spawned_tasks_do_not_inherit_http_authentication.
- Source validation: oversized_malformed_or_nonprivate_sources_fail_closed.
- Source substitution: source_directory_replacement_and_restored_owner_key_remain_denied.

The [README](README.md) gives the test command for this snapshot.

### Corroborating defensive-access verification (30 November 2026)
OpenAI approved me for Daybreak Blue defensive cybersecurity access; that is not a substitute for Anthropic's independent review.

## Verification and disclosure
This public snapshot lets reviewers inspect the OAuth-grant module and run its component tests. The tests are not a full-system or dependency audit. Report suspected Runner vulnerabilities privately as described in [SECURITY.md](SECURITY.md).
