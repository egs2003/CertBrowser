# CertBrowser – notes for AI agents

Rust + Slint desktop tool (Windows only at runtime) to browse the AD CS database via `ICertView2` COM (`windows` crate). Owner has no local dev environment: **all builds run in GitHub Actions**; compile errors come back as pasted logs. Fix them with minimal edits.

## Layout
- `src/ca.rs` – COM access (`#[cfg(windows)] mod imp`), row type, date/SAN/base64 helpers. Non-Windows stubs exist.
- `src/main.rs` – state, filtering/sorting, lazy `RowsModel` (only visible rows are materialised), worker threads → `mpsc` → UI timer.
- `ui/main.slint` – UI; colours/widths live in `global Theme` (step 3: replace with system colours).
- `build.rs` – compiles Slint with `fluent-light` style.

## Rules
- Keep it token-cheap: small files, no extra abstraction, no long comments, prefer targeted edits.
- COM only on worker threads (each calls `CoInitializeEx`); never hold a `RefCell` borrow across a native dialog or `model.n.reset()`.
- 300k+ rows: never build a full Slint model of rows; keep filtering O(n) with no per-row allocation on the hot path.
- UI language: English for now (later system language).
- Roadmap: 1 browse/search/filter/export → 2 revoke (needs "Manage certificates", `ICertAdmin2::RevokeCertificate`) → 3 system colours.
