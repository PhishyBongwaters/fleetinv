# fleetinv on Windows (agent)

The Windows agent is a single Rust binary, `fleetinv-agent.exe`,
cross-compiled for `x86_64-pc-windows-gnu` on Linux — no Windows
build machine is needed. Build it in a container with
`Dockerfile.agent` (see `docs/install.md`), or with
`cargo build --release -p fleetinv-agent --target x86_64-pc-windows-gnu`
and a MinGW linker. It has been run live on Windows and reported
successfully.

## Install

1. Copy `fleetinv-agent.exe` to `C:\Program Files\fleetinv\`
   (needs admin; if the installer runs non-admin, use a
   user-writable folder such as `C:\Users\<user>\fleetinv\` instead).
   The fleet CA is embedded in the binary — there is no `ca.pem` to copy.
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

The agent never blocks boot/shutdown: a failed send is queued
encrypted at rest under `C:\ProgramData\fleetinv-agent\queue\` and
retried next run. HKCU uninstall keys are NOT read.

## Server on Windows

The server is not packaged for Windows in v1 — run it on Linux,
preferably with Docker Compose (`docker-compose.yml`). The web UI is
served by the server binary, so no separate web server is needed.
