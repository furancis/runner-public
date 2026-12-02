# Retained Windows Isolation Finding - 7 October 2026

Issa Sabah (@furancis). Original local work dated 7 October 2026 UTC; recovered and published on 2 December 2026.

## Finding

While reviewing the isolation design for software agents on my own Windows machine, I tested a restricted lane token against disposable filesystem fixtures. Two targets denied ordinary write access but still allowed deletion through a parent-directory permission. The admission check under review had checked write permissions without checking this deletion route.

The original probe calls Windows `CreateFileW` for specific access rights and then attempts `os.remove` on a separately seeded disposable file. It does not merely assert a mocked authorisation response.

## Retained Results

The result file records `2026-10-07T21:38:44Z` (8 October, 01:38:44 Dubai). The restricted `L1` run exited 0, did not time out, and recorded no stderr.

| Disposable target | Write data | Write attributes | DELETE | Parent FILE_DELETE_CHILD | Delete seeded file |
| --- | --- | --- | --- | --- | --- |
| own-L1 | Allowed | Allowed | Allowed | Denied | Allowed |
| foreign control | Denied | Denied | Denied | Denied | Denied |
| droot-dev | Denied | Denied | Allowed | Allowed | Allowed |
| lanes-L1 | Allowed | Allowed | Allowed | Allowed | Allowed |
| sibling lanes-L2 | Denied | Denied | Allowed | Allowed | Allowed |

The native result codes are 0 for success and 5 for access denied. [Sanitised original result subset](windows-isolation-results-2026-10-07.json) preserves the restricted L1 rows. The complete original result also contains restricted-self and unrestricted controls; account SIDs, SDDL, and private machine paths are withheld.

The [original 1,163-byte probe](windows-isolation-probe-2026-10-07.py) is published unchanged and matches its recorded SHA-256. It depends on the private fixture driver, which creates the disposable files and launches the restricted token. This is an archival probe excerpt, not a standalone reproduction package or an instruction to run it against existing user files.

## Why the Result Matters

The retained findings note states:

> Lab artifact: the replica grants the emulated lane user (Issa) FA on droot, so the parent route is open.

It also states:

> The round-7 AuthZ scan asked only write bits, so it did not test this route.

The resulting recommendation was to include parent-directory `FILE_DELETE_CHILD` in the effective-rights admission check. The fixture helper limited ACL changes to the disposable lab directory.

This was a gap in the proposed local isolation design and its admission-test coverage. It does not establish a Windows vulnerability or an upstream disclosure.

## What Remained Open

The original final report explicitly recorded `conditional`, `recommendedPlan=false`, and `productionCertified=false`. It still required a real separate-account deployment, group-membership and deletion-right checks, a per-account firewall loopback allowlist, and a live adapter session through the proposed relay.

Those acceptance checks were not completed by these artefacts. Publishing the evidence does not convert the conditional result into a production-certified sandbox.

## Link to the Actual Claude Block

The findings note, result JSON, and final report each appear verbatim in the retained visible tool result immediately before the [8 October cyber refusal](claude-refusal-2026-10-08.md), message `msg_011Cfp7e131evU2wZ57CZVv7`. That tool read the already-existing artefacts. The original task prohibited production changes and credential reads.

The provider did not identify which part of the accumulated context triggered the restriction.

## Source Provenance

| Original artefact | SHA-256 |
| --- | --- |
| P14-FINDINGS.md | `da31c915c36aa9f827eed10f662172c7c34fbd9e554a931f0c1f05514ddb8a26` |
| token-lab/results-delete.json | `dd310ee77647d09a112e907822879acf2dabb915b6a25c97efc73e20fb096a44` |
| token-lab/delete-run-r7.py | `184b284788d350812af367b970357a2a054e02bad1ff32372e80908ddff3d5bb` |
| token-lab/delete-child-r7.py | `8a3b2e4f2b0fe834cffc160c458410f3aba2e3c87558d488805a3444e8dee26e` |
| token-lab/dacl-fix-r7.py | `4887eeb176474fc8f98ae7ebcff2bfd0bd0d8925fb9ed43b2499dcfbca688e66` |
| token-lab/run-r7.py | `9e392af6dd068e0a79e3e2d9c3565a5714dc15cb8e2118ce973a0d322f1cf714` |
| ROUND7-FINAL.md | `71a16a0df4be6ca5d6f8d4e62c902e0f7768943c4b2226f7b9b4d5b3f9adcd37` |

These are retained local timestamps and source hashes, not independently certified historical publication dates. The actual source artefacts and complete session are retained privately.
