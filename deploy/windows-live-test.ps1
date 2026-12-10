# fleetinv Windows live test — first live run on a new Windows host.
#
# What it does (read-only inventory, nothing installed, nothing changed):
#   1. Enrolls this host once with a one-time token (creates a client cert
#      in the data dir, valid 90 days).
#   2. Sends one inventory report to the fleetinv server.
#   3. Prints the software / patch counts it sent.
#
# Before running:
#   - In the web UI (https://<server>:8443/), Tokens tab,
#     create a one-time token and copy it.
#   - Copy fleetinv-agent.exe (with the fleet CA embedded) to a folder
#     of your choice.
#
# Run (PowerShell, as your normal user — NOT as admin):
#   .\windows-live-test.ps1 -Token <TOKEN> -AgentPath <path>\fleetinv-agent.exe -ServerUrl https://<server>:8443
#
# What to check after:
#   - The script prints "report sent for <hostname> (<N> software, <M> patches".
#   - In the web UI, Hosts list shows this host with the same counts.
#   - If it prints an error instead, paste the exact error back — do not
#     retry with a new token until the error is understood (tokens are
#     single-use; a failed enroll does NOT spend the token, a successful
#     one does).
param(
    [Parameter(Mandatory = $true)][string]$Token,
    [string]$AgentPath = "$PSScriptRoot\fleetinv-agent.exe",
    [Parameter(Mandatory = $true)][string]$ServerUrl,
    [string]$DataDir = "C:\ProgramData\fleetinv-agent-test"
)

if (-not (Test-Path $AgentPath)) { throw "agent not found: $AgentPath" }
New-Item -ItemType Directory -Force -Path $DataDir | Out-Null

Write-Host "== enroll =="
& $AgentPath --server-url $ServerUrl --data-dir $DataDir --enroll $Token
if ($LASTEXITCODE -ne 0) { throw "enroll failed (exit $LASTEXITCODE) — token NOT spent if enroll did not succeed" }

Write-Host "== report =="
& $AgentPath --server-url $ServerUrl --data-dir $DataDir
if ($LASTEXITCODE -ne 0) { throw "report run failed (exit $LASTEXITCODE)" }

Write-Host "== done: check the Hosts list in the web UI for this hostname =="
