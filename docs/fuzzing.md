# Fuzzing

Twelve libFuzzer targets live in `fuzz/` (a separate crate, not a workspace member, so
`scripts/check.sh` never builds it).

| Target | What it checks |
|---|---|
| `path_normalize` | On `Ok`, `NormalizedPath::decoded()` has no `/../`, `/./`, trailing `/..` or `/.`, backslash or NUL, and `raw()` equals the input. |
| `host_parse` | On `Ok`, `Host::as_str()` contains only `[a-z0-9._\-\[\]:]` and re-parsing it yields the same `Host`. |
| `config_parse` | Arbitrary UTF-8 into `anvil_config::parse_str` never panics. |
| `h1_head` | `anvil_h1::parse_head` on arbitrary bytes with default limits; on `Ok` the consumed length is at most the input length. |
| `h1_chunked` | Arbitrary bytes fed to `ChunkedDecoder` in pieces of a fuzz-chosen size; total `Data` length never exceeds `max_body`. |
| `x402_decode` | Arbitrary header bytes passed to `anvil_x402::decode_signature` never panic; parsing is capped at 8 KiB. |
| `payment_credential` | Arbitrary header bytes passed to `anvil_x402::auth_scheme::decode` never panic, and `strip_credentials` leaves no `Payment` credential behind. |
| `range_header` | Arbitrary bytes as `Range` and `If-Range` for a file of any length (`static_files`): never panics, and a partial answer always lies inside the file (`start <= end < len`). |
| `http_cache_headers` | Arbitrary bytes as `If-Match`, `If-Unmodified-Since`, `If-None-Match`, `If-Modified-Since` and `Accept-Encoding` (`static_files`): never panics; a 304 or 412 only with a header that can cause it; at most 16 codings, each weight from 0 to 1; a sidecar coding is picked only when configured and accepted with a weight above 0. |
| `peers_wire_decode` | Arbitrary bytes into `anvil_peers::decode`, frame after frame as a peer link reads them, never panic; a decoded frame is within every wire bound (`check`), uses at most `MAX_WIRE` bytes, and encodes and decodes back to itself. |
| `rpc_answer` | Arbitrary bytes as the answer of a provider of `anvil-pay`, read as every kind of answer the client asks for, never panic. |
| `pay_journal` | Arbitrary bytes as a journal file of `anvil-pay`, as they are and with a right checksum put on each line, never panic; a file that is accepted writes out as a first line that reads back the same. |

## Running

cargo-fuzz needs a nightly toolchain: `rustup toolchain install nightly --profile minimal`.

If `cargo` on your PATH is not the rustup proxy (for example Homebrew's), `+nightly` and
`--toolchain` do not work. Put the nightly bin directory first instead:

```
export PATH="$(dirname "$(rustup which --toolchain nightly cargo)"):$PATH"
~/.cargo/bin/cargo-fuzz run path_normalize -- -max_total_time=120
~/.cargo/bin/cargo-fuzz run host_parse -- -max_total_time=120
~/.cargo/bin/cargo-fuzz run config_parse -- -max_total_time=120
~/.cargo/bin/cargo-fuzz run h1_head -- -max_total_time=120
~/.cargo/bin/cargo-fuzz run h1_chunked -- -max_total_time=120
~/.cargo/bin/cargo-fuzz run x402_decode -- -max_total_time=120
~/.cargo/bin/cargo-fuzz run payment_credential -- -max_total_time=120
~/.cargo/bin/cargo-fuzz run range_header -- -max_total_time=120
~/.cargo/bin/cargo-fuzz run http_cache_headers -- -max_total_time=120
~/.cargo/bin/cargo-fuzz run peers_wire_decode -- -max_total_time=120
~/.cargo/bin/cargo-fuzz run rpc_answer -- -max_total_time=120
~/.cargo/bin/cargo-fuzz run pay_journal -- -max_total_time=120
```

With a rustup-proxy `cargo`, `cargo +nightly fuzz run <target> -- -max_total_time=120` works.

## Time budget

Each target is run for 120 seconds at plan time (`-max_total_time=120`). Corpus, artifacts
and build output (`fuzz/corpus`, `fuzz/artifacts`, `fuzz/target`) are git-ignored. A crash
is a real bug: fix the library, add a regression test in that crate's tests, rerun.
