# Independent HPACK oracle

`../rust-h2-0.4.19-hpack.json` contains inputs and expected encoded blocks produced
by the Rust h2 **0.4.19** encoder. Each case starts a new connection; blocks within
a case share the dynamic table. No production credentials or request bodies are
included. The Go encoder did not generate the expected bytes.

To reproduce in a scratch directory:

1. Copy this directory and unpack the h2 0.4.19 crate beside it as `h2-reference`.
2. In that reference crate's `src/lib.rs`, replace `mod hpack;` with
   `#[allow(missing_docs)] pub mod hpack;`. Do not change its encoder or table.
3. Build this small binary with `cargo build --release`.
4. Pass the fixture JSON on stdin to `codex-hpack-oracle`. It accepts the existing
   `hex` fields but replaces them with freshly encoded values. Compare the output
   to the original fixture. Cargo.lock from the verification run used bytes
   1.11.1, http 1.4.0 and serde_json 1.0.149.

The separate `official-codex-0.153.4-hpack.json` is an actual official CLI request
capture with a temporary home, local TLS peer and the fake token
`local-protocol-probe`. Tests compare serialized transport bytes against it,
including authorization indexing, instead of relying only on an encoder unit test.
