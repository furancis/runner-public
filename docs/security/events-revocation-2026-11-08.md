# Event Authorisation Revocation Race

Issa Sabah (@furancis) - original fix dated 8 November 2026; evidence published 2 December 2026.

## Finding and Fix

Runner's EventService could authorise a publication, unsubscription, or acknowledgement, wait for a SQLite writer, and then commit after the supplied authorisation policy had revoked that operation. Publication filters could also revoke permission before commit. The fix rechecks current authorisation within the transaction, preserving rollback and ownership checks.

This is an authorisation defect in a component I maintain. It is not presented as a CVE, a third-party disclosure, or proof that every Runner deployment is secure. These checks do not make an independent policy change atomic with every operating-system side effect.

## Original Records

* Private source commit: `9def19c358c68e9c06a601845562b5021e9dd30b`.
* Recorded author: Issa Sabah.
* Recorded author and commit date: 8 November 2026, 08:28:31 UTC+04:00.
* Original subject: `Recheck event grants before durable transaction commit`.
* [Original EventService patch](events-revocation-2026-11-08.patch), exported without changing the diff.
* [Five original regression tests](../../universal/linux/verification/test_event_transactions.py), exported unchanged from that commit.
* [Public EventService implementation](../../universal/universal_runner/events.py).

The original commit is in a private repository. This publication makes the patch and tests inspectable; it does not make the original private commit history public or independently certify its historical timestamp. The fix was already present in public snapshot `0aed679f9181dcf51a0474d699d657f9ebd80ce3` before these supporting files were added.

## Reproduce

From the repository root, using Python 3.11 or later:

```sh
python3 universal/linux/verification/test_event_transactions.py
```

The fixtures use temporary SQLite databases, generated test secrets, a synthetic `fixture.example` callback, and an in-process transport. They do not connect to a provider, use real credentials, or activate production Events.

The five cases exercise publication, duplicate publication, unsubscription, acknowledgement, and revocation inside a publication filter. They hold a separate SQLite writer while changing the real authorisation callback, then check durable rollback and authorised retries. They also verify duplicate handling.

## 2 December Verification

The five unchanged tests were run once in an isolated Linux cloud workspace against `events.py` and the package initializer fetched from public snapshot `0aed679f9181dcf51a0474d699d657f9ebd80ce3`.

Result: **5 tests passed, 0 failed**. The unittest run reported 0.060 seconds. This verifies the five component cases at that source revision; it is not a fresh full-system audit or an assertion about every deployed runtime.
