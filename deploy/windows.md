# fleetinv on Windows (agent)

The Windows agent is a single Rust binary, `fleetinv-agent.exe`,
cross-compiled for `x86_64-pc-windows-gnu`. There is no Windows host
in the build VM, so this path was **compile-checked only, not run live**.

## Install

1. Copy `fleetinv-agent.exe` to `C:\Program Files\fleetinv\`.
2. Copy the server CA (`ca.pem`) to `C:\ProgramData\fleetinv-agent\ca.pem`.
3. Create a low-privilege service account `fleetinv-agent` (not admin).
   Give it read access to `C:\ProgramData\fleetinv-agent\` only.
   HKLM uninstall keys are world-readable; `Get-HotFix` may fail
   low-priv — on failure the agent reports patch status `unknown`.
4. Enroll once (run as the service account, or as admin then chown
   the data dir to the service account):

```powershell
fleetinv-agent.exe --server-url https://fleetinv.example:8443 `
  --data-dir C:\ProgramData\fleetinv-agent --enroll <TOKEN>
```

5. Scheduled Task (daily + on boot), running as the service account:

```powershell
$action = New-ScheduledTaskAction -Execute "C:\Program Files\fleetinv\fleetinv-agent.exe" `
  -Argument "--server-url https://fleetinv.example:8443 --data-dir C:\ProgramData\fleetinv-agent"
$triggerDaily = New-ScheduledTaskTrigger -Daily -At 03:00
$triggerBoot  = New-ScheduledTaskTrigger -AtStartup
$principal = New-ScheduledTaskPrincipal -UserId "fleetinv-agent" -LogonType ServiceAccount
Register-ScheduledTask -TaskName "fleetinv-agent" -Action $action `
  -Trigger $triggerDaily,$triggerBoot -Principal $principal
```

The agent never blocks boot/shutdown: a failed send is queued
encrypted at rest under `C:\ProgramData\fleetinv-agent\queue\` and
retried next run. HKCU uninstall keys are NOT read (spec open item,
resolved: no).

## Server on Windows

The server is not packaged for Windows in v1 — run it on Linux
(systemd unit in this folder). The web UI is served by the server
binary, so no separate web server is needed.
