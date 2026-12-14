# fleetinv Windows live test — first live run on a new Windows host.
#
# What it does (read-only inventory, nothing installed, nothing changed):
#   1. Enrolls this host once with a one-time token (creates a client cert
#      in the data dir, valid 90 days).
#   2. Sends one inventory report to the fleetinv server.
#   3. Prints the software / patch counts it sent.
#   4. Records the cumulative-update checks: os.build, the cbs-rollup patch
#      row, the collector lines, the raw CBS CurrentState values and the
#      Get-HotFix KB list. The block is also saved to a .txt file next to
#      this script, so it can be pasted into docs/LIVE-VERIFY.md.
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
#   - In the cumulative-update block, the cbs-rollup patch row id equals the
#     "CBS installed" build revision, and no staged or pending package is
#     reported as installed.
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

# The cumulative-update checks. The agent reads HKLM with the account it runs
# as, so run this part as that account to see what it sees.
Write-Host "== cumulative-update checks (os-build, cbs-rollup) =="
$outPath = Join-Path $PSScriptRoot ("live-test-{0}-{1}.txt" -f $env:COMPUTERNAME, (Get-Date -Format "yyyy-MM-dd-HHmm"))
$lines = [System.Collections.Generic.List[string]]::new()
function Record([string]$text) { Write-Host $text; $lines.Add($text) }

try {
    Record ("host: {0}  user: {1}\{2}  at: {3} UTC" -f $env:COMPUTERNAME, $env:USERDOMAIN, $env:USERNAME, (Get-Date -Format "yyyy-MM-dd HH:mm:ss"))
    Record ""

    Record "-- what the agent reports (--dry-run payload; writes no data dir, no log) --"
    $jsonPath = Join-Path $env:TEMP "fleetinv-live-test-dry-run.json"
    & $AgentPath --dry-run --server-url $ServerUrl > $jsonPath
    if ($LASTEXITCODE -ne 0) { throw "dry-run failed (exit $LASTEXITCODE)" }
    try { $report = Get-Content $jsonPath -Raw | ConvertFrom-Json }
    catch { throw "the dry-run output is not JSON — read $jsonPath" }
    Record ("payload: {0}" -f $jsonPath)
    Record ("os.build: {0}" -f $(if ($report.os.build) { $report.os.build } else { "<absent>" }))
    Record ("collectors os-build: {0}" -f $report.collectors.'os-build')
    Record ("collectors cbs-rollup: {0}" -f $report.collectors.'cbs-rollup')
    $cbsRows = @($report.patches | Where-Object { $_.source -eq 'cbs-rollup' })
    if ($cbsRows.Count -eq 0) {
        Record "cbs-rollup patch row: none"
    } else {
        foreach ($row in $cbsRows) {
            Record ("cbs-rollup patch row: id={0} installed_on={1} installed={2} status={3}" -f `
                $row.id, $(if ($row.installed_on) { $row.installed_on } else { "<none>" }), $row.installed, $row.status)
        }
    }
    Record ""

    Record "-- what CBS says (raw CurrentState values, newest build revision first) --"
    $packagesKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\Packages'
    $rollups = @(Get-ChildItem -Path $packagesKey -ErrorAction SilentlyContinue |
        Where-Object { $_.PSChildName -like 'Package_for_RollupFix~*' })
    if ($rollups.Count -eq 0) {
        Record "CBS rollup packages: none found, or this user cannot read the key"
    } else {
        $rows = foreach ($p in $rollups) {
            $v = Get-ItemProperty -Path $p.PSPath -ErrorAction SilentlyContinue
            $state = if ($null -eq $v.CurrentState) { 0 } else { [uint32]$v.CurrentState }
            $ft = ([uint64]$v.InstallTimeHigh -shl 32) -bor [uint64]$v.InstallTimeLow
            $when = if ($ft -eq 0) { "<none>" } else { [datetime]::FromFileTime([int64]$ft).ToString('yyyy-MM-dd HH:mm:ss') }
            [pscustomobject]@{
                Name  = $p.PSChildName
                Tail  = ($p.PSChildName -split '~~')[-1]
                State = $state
                When  = $when
            }
        }
        $rows = @($rows | Sort-Object -Property @{ Expression = {
            $parts = $_.Tail -split '\.'
            if ($parts.Count -ge 2) { [uint64]$parts[0] * 1000000 + [uint64]$parts[1] } else { 0 }
        } } -Descending)
        Record ("CBS rollup packages: {0}" -f $rows.Count)
        foreach ($r in $rows) {
            Record ("  {0}  CurrentState 0x{1:x}  install {2}" -f $r.Name, $r.State, $r.When)
        }
        $installed = @($rows | Where-Object { $_.State -eq 0x70 })
        $skipped = @($rows | Where-Object { $_.State -ne 0x70 })
        Record ("CBS installed (newest CurrentState 0x70): {0}" -f $(if ($installed.Count -gt 0) { $installed[0].Tail } else { "<none>" }))
        Record ("CBS not installed (other CurrentState): {0}" -f $skipped.Count)
    }
    Record ""

    Record "-- Get-HotFix, to see whether it lists the same update --"
    $hotfix = @(Get-HotFix -ErrorAction SilentlyContinue | Select-Object -ExpandProperty HotFixID)
    Record ("hotfix count: {0}" -f $hotfix.Count)
    Record ("hotfix KBs: {0}" -f $(if ($hotfix.Count -gt 0) { $hotfix -join ', ' } else { "<none, or not permitted>" }))
    Record ""

    Record "What the row should be: the cbs-rollup patch id and the collectors cbs-rollup build"
    Record "must equal the CBS installed build revision above, and a package with another"
    Record "CurrentState (0x20 staged, 0x60 install-pending, 0x50 uninstall-pending, 0x0 not"
    Record "applied) must not be reported as installed."
    Record ""
    Record "== paste this block into docs/LIVE-VERIFY.md (Windows section) =="
}
finally {
    $lines | Set-Content -Path $outPath -Encoding UTF8
    Write-Host ("saved: {0}" -f $outPath)
}
