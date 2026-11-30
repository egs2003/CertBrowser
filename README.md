# CertBrowser

Fast, searchable alternative to the Microsoft Certification Authority MMC snap-in, written in Rust (Slint GUI).

## Features (step 1)

- **Issued Certificates** and **Failed Requests** tabs (loaded on demand, streamed in the background, 300k+ rows are fine)
- Sort by clicking any column header
- Filters: free-text search over all columns, Requester, Template, Effective/Submitted and Expiration date ranges (`YYYY-MM-DD`), SAN
- Columns: Request ID, Requester, Template, Effective, Expiration, Common Name, Hash, SANs
- **SANs** are not stored in a column by the CA, so they are loaded by a separate, slow scan of the extension table (button *Load SANs (slow)*). SAN search works only afterwards.
- CSV export of the current (filtered, sorted) view

## Roadmap

1. Browse / search / filter / export (this version)
2. Revoke certificates
3. Follow system colours and language

## Usage

Download `certbrowser.exe` from the latest successful run under *Actions* (artifact) or from *Releases*. Run it on a domain-joined Windows machine as a user with at least read permission on the CA, enter `server\CA name` (e.g. `ca01.corp.local\Corp-Issuing-CA`) and press *Load*.

It talks to the CA through the same COM interface as the MMC (`ICertView2`, DCOM, RPC), no database file access is needed.

If the window stays blank on a remote session or VM without OpenGL, start with `SLINT_BACKEND=winit-software` set.

## Build

Done by GitHub Actions (`.github/workflows/build.yml`, `windows-latest`). Tag `vX.Y.Z` to publish a release. Local: `cargo build --release` on Windows.
