# Runner (Public Defensive Security Snapshot)

Public source snapshot of Runner's Linux MCP runtime (`rust-mcp`) and defensive security controls, published for independent review and verification.

Maintained by Issa Sabah ([@furancis](https://github.com/furancis)). To report a suspected vulnerability, see [SECURITY.md](SECURITY.md).

## Security Focus

- **Request-bound OAuth grants** (`rust-mcp/src/linux_oauth_grants.rs`): binds verified request identity to a specific task and job digest, re-validates scope and credential state at admission, and prevents spawned async tasks from inheriting HTTP authentication context.
- **Fail-closed credential source checks**: rejects expired, revoked, rotated, removed, or mismatched credentials, as well as unsafe permissions, symlink components, extra hardlinks, malformed/oversized files, and observed source directory substitution.
- **Process-tree ownership & cancellation** (`rust-mcp/src/process.rs`, `rust-mcp/src/process_linux.rs`): scoped execution ownership, command/secret redaction, and bounded cancellation.

## Boundaries

Runner executes with its operating-system account's authority and is not a per-command OS sandbox. Revocation checks do not guarantee atomicity against an independent credential change occurring after admission or cancel an OS side effect already in progress.

## Reproducing the OAuth Grant Component Tests

The snapshot does not include the embedded Decision Layer. Run from the repository root:

```bash
cargo test --manifest-path rust-mcp/Cargo.toml --locked --no-default-features --lib linux_oauth_grants::tests:: -- --test-threads=1
```

Expected result: `test result: ok. 11 passed; 0 failed`.

See [DEFENSIVE-SECURITY-NOTE.md](DEFENSIVE-SECURITY-NOTE.md) and [rust-mcp/docs/LINUX-OAUTH-GRANTS.md](rust-mcp/docs/LINUX-OAUTH-GRANTS.md) for the dated technical evidence record.

## Event Revocation Fix and Supporting Records

* [8 November authorisation race, original patch, and five regression tests](docs/security/events-revocation-2026-11-08.md)
* [7 October Claude refusal record, with the limits of the retained excerpt](docs/security/claude-refusal-2026-10-07.md)

## Public Defensive Validation

The [GitHub-hosted workflow](.github/workflows/defensive-validation.yml) runs the eleven OAuth grant tests and five original event tests. It also checks that an unchanged regression detects the original event race in a temporary reconstructed baseline. See [the threat model, reproduction method, and planned defensive work](docs/security/defensive-validation-scope.md).
