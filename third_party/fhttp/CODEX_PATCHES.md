# Local transport patch

Base: github.com/bogdanfinn/fhttp v0.6.9. Source files retain their upstream
copyright notices; LICENSE contains the Go BSD license referenced by those files.

The opt-in HTTP/2 `RustH2HeaderEncoding` policy matches the encoder in h2 0.4.19
(MIT, https://github.com/hyperium/h2). It changes only client header compression
and cookie field emission. All other callers and server encoders keep the
original policy. Codex2API enables it only for the codex_rustls profile.
The h2 license is retained in LICENSE-H2. Independent Rust oracle sources and
fixtures live in `internal/codextransport/testdata` in the parent project.

The CIRCL dependency minimum is raised to 1.6.3, matching the root module, to
include the P-384 CombinedMult correction for GO-2026-4550. This avoids
reintroducing the affected version when this local module is tested separately.

Keep the dependency local so protocol changes are reviewable and tested without
rewriting HTTP/2 frames or adding a second decode/encode pass per request.
