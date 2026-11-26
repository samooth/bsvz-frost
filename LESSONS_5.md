# Lessons learned — Session 5

Frost Parity P4 wire exports (op2/op3/op4) in the WASM module, plus the DKG
wrapper error-code fix. Builds on Session 4 (WASM ABI, identifiable abort).

## Wire ABI additions must stay outside the WasmError namespace

1. **Wire statuses are not `WasmError`s.** `frost_wire_*` returns `0..4`
   (`ok` / `verify_fail` / `malformed` / `unsupported_op` /
   `unsupported_label`) and mirrors it in `frost_out_err`. The exception is
   deliberate and documented; `WasmError` codes 1..28 / 127 are untouched and
   existing operations keep their semantics. Bumping `frost_version()` to
   `0.1.0-wasm2` advertises the additive ABI without renumbering anything.
2. **Write the full response on failure too.** For byte-for-byte parity the
   out-slot holds a complete 40/64-byte wire response even when the verdict is
   negative. An empty out-slot plus a status code is not comparable with the
   Zig/Rust engines' `call_zig()` fingerprints.
3. **Validate the header before dispatching on the opcode** (magic, versions,
   header length, schema hash, flags, CRC and `total_len == req_len`), then
   refs (offset % 8, offset >= fixed area, `off + len <= req_len` without
   overflow), then encodings, then crypto. The `raw_opcode` fallback is 0 when
   the request is shorter than 13 bytes.
4. **`FrostError.OutOfMemory` and `error.OutOfMemory` are the same value.**
   Adding a second switch arm is a compile error ("duplicate switch value");
   the existing arm already maps std allocator failures to code 28.
5. **`enum(u32)` → `i32` needs an explicit `@intCast`** at the WASM boundary.
   `@intFromEnum` alone yields `u32` and fails to compile against `out_err: i32`.
6. **Zig modules cannot import files above their root.** A test rooted in
   `tests/` cannot `@import("../src/wire_wasm.zig")`; expose the source as its
   own module (`wire_wasm`) and add it with `addImport` to the test module.

## JS wrapper

7. **`rc > 0` is ambiguous for DKG.** `frost_dkg_part2/part3` use positive
   values both for cheater counts and for real errors such as
   `INCORRECT_NUMBER_OF_PACKAGES` (23). The wrapper must check
   `frost_out_err()` first: `err > 0` → real `FrostError(err)`, `err == 0 &&
   rc > 0` → identifiable abort. The raw export stays available for hosts that
   want the integer return (`clients/dkg_oracle.mjs` still works unchanged).

## Verification

8. Native `zig build test` runs the six official vectors against the pure wire
   logic; `npm test` rebuilds ReleaseSmall and repeats the same vectors through
   the real WASM exports, checking status, `frost_out_err`, out-slot bytes and
   `sha256(response)[:12]` (`5eafe095ebee`, `125363a5802e`, `475261a1b798`,
   `c475186306e1`, `eee289577b7e`, `c9ee6da7c08b`).
9. Keep the request hex in `tests/wire_wasm_test.zig` and `js/run-wire.mjs` in
   sync — they are intentionally duplicated so the native test needs no JS.
