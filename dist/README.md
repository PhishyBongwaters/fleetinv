# Prebuilt fleetinv agents

These binaries are built from commit `58dfb80` on `main`, on
2026-12-14.

| File | Platform |
| --- | --- |
| `fleetinv-agent-linux-x86_64` | Linux x86-64, static (musl). No libc, no shared libraries. |
| `fleetinv-agent-windows-x86_64.exe` | Windows x86-64, PE32+ console program. |

`SHA256SUMS` holds the checksums. Check them before you copy a
binary to a host:

```bash
sha256sum -c SHA256SUMS
```

```powershell
Get-FileHash -Algorithm SHA256 .\fleetinv-agent-windows-x86_64.exe
```

## No CA inside

These are generic builds: `FLEETINV_CA_PEM` was not set, so no fleet
CA is inside the binary. Give the agent the fleet CA in one of these
ways:

- `--ca-file <path to ca.pem>`
- `ca_file=<path>` in `agent.conf` in the data dir
- the `FLEETINV_CA_FILE` environment variable
- copy `ca.pem` into the data dir

The agent trusts only the fleet CA. It has no trust-on-first-use.

For a binary with the CA baked in, build per fleet:
`./deploy/build-embedded-agent.sh <ca.pem>`, or use
`Dockerfile.agent` (see `docs/install.md`).

## How they were built

Run this from the repo root. It builds both binaries, checks them,
and writes `SHA256SUMS`:

```bash
./deploy/build-dist-agents.sh
```

The script needs `cargo`, both Rust targets (`rustup target add
x86_64-unknown-linux-musl x86_64-pc-windows-gnu`), a musl C compiler
(`x86_64-linux-musl-gcc` or `musl-gcc`) and `x86_64-w64-mingw32-gcc`.
If one is missing it stops and says which one. It also checks the
result: the Linux file must be statically linked and must run
(`--version`), and the Windows file must be a PE32+ executable. If a
build fails, the old files in `dist/` stay as they are.

The manual commands are below, for reference.

Toolchain: rustc 1.100.1. Windows target: `x86_64-pc-windows-gnu`
with GCC 13 (MinGW-w64, posix threads). Linux target:
`x86_64-unknown-linux-musl` with musl 1.2.4, so the result is
statically linked. Release profile from the workspace:
`lto = true`.

```bash
cargo build --release --target x86_64-unknown-linux-musl -p fleetinv-agent

CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER=x86_64-w64-mingw32-gcc \
  cargo build --release --target x86_64-pc-windows-gnu -p fleetinv-agent
```

## What was checked

Linux binary:

- `--version` prints `fleetinv-agent 1.0.0`.
- `--dry-run` prints the JSON report.
- Full run against a test server: `--enroll` with a one-time token
  saved the client certificate (exit 0), the next run sent a report
  ("257 software, 257 patches"), and the server then listed the host
  with 257 software and 257 patches. The CA came from `ca.pem` in the
  data dir, which tests the "no CA inside" path.

Windows binary:

- It compiles for `x86_64-pc-windows-gnu`, and the import table names
  only Windows system DLLs (kernel32, msvcrt, ws2_32, bcrypt, ntdll,
  advapi32). It needs no MinGW runtime DLL next to it.
- **It has not been run on Windows yet.** The first live run is the
  Windows test in `deploy/windows.md` and
  `deploy/windows-live-test.ps1`. `docs/LIVE-VERIFY.md` records the
  same. Do not claim that Windows works before that test passes.
