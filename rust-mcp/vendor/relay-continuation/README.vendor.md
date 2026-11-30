# Canonical relay-continuation projection

This directory is generated from the owner repository, `https://github.com/furancis/fable5-restore-watch.git`. `UPSTREAM.json` pins the exact commit and crate tree and records every source file hash. Runtime source and tests are copied without edits. Behaviour changes belong in that owner crate.

`Cargo.toml` resolves the owner's workspace package and dependency inheritance so Runner builds from this relative path without access to a private checkout. `Cargo.toml.orig` and `Cargo.workspace.toml` retain the committed inputs. Runner's Cargo.lock pins the resolved dependencies.

To reproduce the projection from a checkout containing the pinned commit:

```sh
python3 rust-mcp/vendor/relay-continuation/vendor.py /path/to/fable5-restore-watch
python3 rust-mcp/vendor/relay-continuation/vendor.py /path/to/fable5-restore-watch --check
```

The check reads Git objects at the pinned commit and compares the exported bytes. Updating this projection requires an owner commit and an explicit update to `REVISION` in `vendor.py`; do not edit the copied `src/` or `tests/` files.
