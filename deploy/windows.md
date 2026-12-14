# fleetinv on Windows (agent)

The Windows agent is a single Rust binary, `fleetinv-agent.exe`,
cross-compiled for `x86_64-pc-windows-gnu` on Linux — no Windows
build machine is needed. Build it in a container with
`Dockerfile.agent` (see `docs/install.md`), or with
`cargo build --release -p fleetinv-agent --target x86_64-pc-windows-gnu`
and a MinGW linker.

Prebuilt binaries are in `dist/` (see `dist/README.md`). A generic
build like that has no CA embedded, so run it with
`--ca-file C:\Program Files\fleetinv\ca.pem`, or copy `ca.pem` into
the data dir. A per-fleet build with `FLEETINV_CA_PEM` needs no
`ca.pem` at all.

**Status: not run live yet.** The agent compiles for Windows and its
Windows-shaped data is covered by tests that run on Linux, but no
Windows report has reached a server. `docs/LIVE-VERIFY.md` records
the same. It stays that way until `deploy/windows-live-test.ps1` has
run on a real host. Do not claim Windows works before then.

## Install

1. Copy `fleetinv-agent.exe` to `C:\Program Files\fleetinv\`
   (needs admin; if the installer runs non-admin, use a
   user-writable folder such as `C:\Users\<user>\fleetinv\` instead).
   A generic build (for example from `dist/`) has no CA embedded:
   also copy the fleet `ca.pem` and pass `--ca-file`, or put
   `ca.pem` in the data dir. A per-fleet build embeds the CA, so it
   is the binary alone.
2. Create a low-privilege service account `fleetinv-agent` (not admin).
   Give it read access to `C:\ProgramData\fleetinv-agent\` only.
   HKLM uninstall keys are world-readable; `Get-HotFix` may fail
   low-priv — on failure the agent reports patch status `unknown`.
3. Enroll once (run as the service account, or as admin then give
   the data dir to the service account):

```powershell
fleetinv-agent.exe --server-url https://<server>:8443 `
  --data-dir C:\ProgramData\fleetinv-agent --enroll <TOKEN>
```

4. Scheduled Task (daily + on boot), running as the service account:

```powershell
$action = New-ScheduledTaskAction -Execute "C:\Program Files\fleetinv\fleetinv-agent.exe" `
  -Argument "--server-url https://<server>:8443 --data-dir C:\ProgramData\fleetinv-agent"
$triggerDaily = New-ScheduledTaskTrigger -Daily -At 03:00
$triggerBoot  = New-ScheduledTaskTrigger -AtStartup
$principal = New-ScheduledTaskPrincipal -UserId "fleetinv-agent" -LogonType ServiceAccount
Register-ScheduledTask -TaskName "fleetinv-agent" -Action $action `
  -Trigger $triggerDaily,$triggerBoot -Principal $principal
```

Registering a Scheduled Task needs admin — a non-admin installer
cannot create it; run the command above as admin.

The task needs no output redirection: the agent writes its own log
(`agent.log`, below).

The agent never blocks boot/shutdown: a failed send is queued
encrypted at rest under `C:\ProgramData\fleetinv-agent\queue\` and
retried next run. HKCU uninstall keys are NOT read.

## Logs

The agent appends every line it prints to a log file in its data dir:

```
C:\ProgramData\fleetinv-agent\agent.log
```

Each line has a UTC timestamp. stdout and stderr are both copied, so a
Scheduled Task keeps the reasons even though it keeps no console output.

```
2026-12-14T09:32:54Z fleetinv-agent: report sent for god (812 software, 9 patches; 0 queued flushed)
2026-12-14T09:32:54Z fleetinv-agent: send failed (…); queueing report
2026-12-14T09:32:54Z fleetinv-agent: queued (1 reports pending)
```

- A fatal error is written there too (`server_url is required`, a
  certificate that cannot be read), and the run exits with code 1.
- The file rotates at 1 MiB: a full file becomes `agent.log.1` and
  the next run starts a new `agent.log`. One old file is kept. A daily
  run writes a few lines, so a year stays inside one file.
- `--dry-run` writes no log, because it does not touch the data dir.
- The log holds no secrets: no enrollment token, no client key, no
  package data. It is created inside the data dir, so it has the
  permissions set in step 2.

To read it:

```powershell
Get-Content C:\ProgramData\fleetinv-agent\agent.log -Tail 20
```

## Server on Windows

The server is not packaged for Windows in v1 — run it on Linux,
preferably with Docker Compose (`docker-compose.yml`). The web UI is
served by the server binary, so no separate web server is needed.
