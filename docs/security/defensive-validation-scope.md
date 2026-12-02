# Runner Defensive Validation Scope

Maintainer: Issa Sabah (@furancis). Published 2 December 2026.

## Systems and Authority

Runner lets software agents execute work under my operating-system account on Linux and Windows machines I own. The defensive scope is Runner's authorisation, credential-source handling, and process boundary on those machines. Third-party software may provide the local execution environment; this scope does not include probing other people's services or accounts.

Runner is not a per-command operating-system sandbox. An agent that already has the same operating-system account's file access may be able to read that account's files. Request-bound grants cannot by themselves provide isolation from that account. Separation between operating-system accounts is a distinct boundary to validate.

## Threats and Existing Checks

| Boundary | Failure to investigate | Public component evidence |
| --- | --- | --- |
| Request and task | Reuse of a grant for another task, changed job, different token, or owner | Eleven existing [OAuth grant tests](../../rust-mcp/src/linux_oauth_grants.rs) |
| Credential source | Revoked or expired grants, rotation, source replacement, unsafe permissions, symlinks, or extra hardlinks | The same OAuth tests use temporary files and synthetic tokens |
| Durable event writes | Permission withdrawn while a write waits for SQLite, or during a publication filter | Five original [event transaction tests](../../universal/linux/verification/test_event_transactions.py) and the [original fix](events-revocation-2026-11-08.md) |
| Runner admission | Caller-supplied authority, unavailable host authority, or recovered unguarded work reaching an effect | Three existing tests call Runner's actual `App` and `NativeRuntime` entry points with isolated authority fixtures |
| Local HTTP proxy | Ambiguous context or invalid requests being forwarded | One existing test sends real HTTP over a Unix socket to the proxy and checks the fixture upstream's observed requests |
| Host process and account | A Runner-launched process reading synthetic credentials outside its assigned work, or surviving cancellation | An [existing Windows restricted-token lab](windows-isolation-finding-2026-10-07.md) found a deletion route missed by an admission check. A real separate-account deployment remains unvalidated |

## Public Reproduction

[Defensive Validation workflow](../../.github/workflows/defensive-validation.yml) runs the eleven existing Rust OAuth tests, five existing Python event tests, and four existing admission/HTTP tests on a standard GitHub-hosted Linux runner. It uses read-only repository permissions, no persisted checkout credentials, and no workstation access.

The workflow also runs one of the unchanged event tests against an isolated copy of the component with the published 8 November patch reversed. It requires the specific authorisation assertion to fail. A syntax error, import error, unrelated failure, or unexpected pass does not qualify as evidence. The maintained source and its guards remain intact.

This reconstructs the previously fixed race and demonstrates that the regression detects it. It is not a newly discovered vulnerability, a newly written security test, or a claim that the entire historical private repository has been reproduced. The workflow logs expose the test execution publicly instead of relying solely on a maintainer-reported run.

To run the maintained tests from the repository root:

~~~sh
cargo test --manifest-path rust-mcp/Cargo.toml --locked --no-default-features --lib linux_oauth_grants::tests:: -- --test-threads=1
python3 universal/linux/verification/test_event_transactions.py
~~~

## Admission and HTTP Coverage

The workflow additionally selects these four unchanged tests, and fails if any filter runs zero tests or skips its test:

* `ordinary_builders_and_raw_submit_require_host_authority_before_enqueue`
* `caller_guards_controls_and_retained_lifetimes_cannot_supply_authority`
* `recovered_unguarded_queue_and_controls_fail_without_effects_or_reauthorization`
* `unix_http_protocol_is_per_request_and_ambiguous_context_never_forwards`

The first three exercise real Runner entry points and assert rejection without queued or filesystem effects. Their host-authority fixtures deliberately refuse authorisation. The fourth starts the real local proxy, sends requests over a Unix socket to a loopback fixture upstream, and asserts that ambiguous context and invalid methods never reach that upstream.

These are bounded negative checks. They do not establish a complete authenticated journey through the installed canonical Control Plane, a positive permission grant followed by revocation during execution, or separate-account OS isolation. The repository's ignored canonical integration tests retain their private-source and delegated-cgroup prerequisites; this workflow does not mark them as passed.

Public run [46809134348](https://github.com/furancis/runner-public/actions/runs/46809134348), on source commit `e7f99e5199b15b0edbb7865ad73365dfb8ba2b3d`, passed all 20 selected existing tests on 2 December 2026. The reconstructed pre-fix event component produced the expected authorisation assertion failure. No source guard or existing test was changed.

## Next Defensive Work

* Exercise request-bound grants across real Runner admission paths while changing task identity, revoking or rotating synthetic credentials, and replacing credential-source files.
* Check whether queued work still respects revoked permission at the point of effect, beyond the five event-service cases already covered.
* Compare synthetic credential access and process cancellation for Runner-launched processes under the same account and a separate test account on my own Linux and Windows machines.

These checks use isolated local fixtures, synthetic credentials, and human review. Any incidental upstream issue will be reported privately to its maintainer. Public component results are not a full-system security certification.
