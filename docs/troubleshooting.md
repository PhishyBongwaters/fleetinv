# Troubleshooting

| Error | Cause | Action |
|---|---|---|
| `token already used` | The enrollment token was already spent | Create a new token |
| `invalid enrollment token` | The token is incorrect | Create a new token |
| `token expired` | The token passed its expiry (default 24 h, max 7 days) | Create a new token |
| `client certificate revoked` | The host certificate was revoked | Re-enroll with a new token |
| `client certificate expired — re-enroll` | The 90-day certificate expired | Re-enroll with a new token |
| `certificate is not valid for <name>` (agent prints `invalid peer certificate: certificate not valid for name "<name>"`) | The server certificate does not cover the name the agent uses; its SANs do not include that name | Set `FLEETINV_SERVER_SANS` to include that name, stop the server, delete `server-cert.pem` and `server-key.pem`, start again. Agents pin the CA, so they do not re-enroll. The server also prints a `WARNING: the stored server certificate SANs differ from --server-sans` line at startup |
| `413 Payload Too Large` | The report is bigger than the server's body limit (8 MiB) | Cut the package list, or raise `REPORT_BODY_LIMIT` in `server/src/main.rs`. The agent drops the report, it does not queue it |
| `report rejected, not queueing — HTTP <4xx>` | The server will never accept this body, so queueing it would fail again. A 408 or a 429 does not print this line: the server was busy, not decisive, so the report is queued instead (see `send failed`) | Read the advice line the agent prints after it: 401/403 = re-enroll, 413 = the report is too large, 400/422 = the report contents. Fix the cause and run the agent again |
| `queued report rejected, dropping it — HTTP <4xx>` | A report queued on an earlier run is now permanently refused, for example after a certificate was revoked or expired (401) or when the server's limit is smaller than it was (413) | The agent deletes that file and does not retry it. Fix the cause from the advice line, then run the agent again: the next run sends a fresh report with new data |
| `queued report still unsendable: <cause>` | The oldest queued report could not be sent for a reason a retry can fix (server or network down, or the server answered 408 or 429) | No action. The agent keeps the queue and stops flushing, so the order is kept. See `send failed` |
| `dropping undecryptable queued report <path>` | A queue file cannot be decrypted: `queue.key` was replaced or the file is corrupt | Nothing to recover. The queue holds inventory only, so the loss is safe. The agent deletes the file and the next run queues a fresh report. Do not copy `queue/` between hosts without `queue.key` |
| Host shows 0 snaps (or 0 flatpak apps) while the tool is installed | The collector ran but the query failed | Read the `collectors` map of the host (see below). `snap: not installed` = the binary is absent; `snap: unknown: snap list failed (exit n)` = the query failed. Run the same command as the agent user on the host to see the error |
| `dnf: unknown: dnf check-update failed (exit 1)` and patch status `unknown` | `dnf check-update` failed. The usual cause is another process holding the dnf lock (`Another app is currently holding the dnf lock`), or a repository that cannot be reached | The agent keeps the exit code, not dnf's message: run `dnf check-update --quiet; echo $?` as the agent user to see why. That run reports patch status as `unknown` (one visible `patch-status` row), never as patched. The next run tries again — stagger the run time if a nightly update job always holds the lock |
| `hotfix: unknown: Get-HotFix failed or unavailable` on Windows, and no installed KBs | `Get-HotFix` needs more rights than the service account has, or PowerShell is blocked by policy | Run the agent by hand as the service account (`--dry-run`) to see the error. The agent never escalates and never guesses, so patch status stays `unknown`. HKLM uninstall keys are still read, so the software list is complete |
| `cbs-rollup: unknown: no installed rollup package found` or `cbs-rollup: unknown: cannot open CBS Packages key` on Windows | The Component Based Servicing `Packages` key holds no `Package_for_RollupFix` entry **whose `CurrentState` is exactly `0x70` (installed)**, or the service account cannot read the key. A host that has never taken a cumulative update shows the plain sentence. When rollups exist but none is installed, the line names the skipped states after a semicolon, for example `; skipped 2 rollup packages: CurrentState 0x20, 0x60`; `0x20` is staged, `0x60` install-pending, `0x50` uninstall-pending and `0x0` not applied, so a host that waits for a reboot shows `0x60` or `0x20`. The list names each distinct state once, up to four, then `+N more` | No action for a new host. Otherwise run the agent by hand as the service account (`--dry-run`) to see the error, and check read rights on the CBS key. The agent reports `unknown`, never "patched": compare the `os-build` value with the build a current cumulative update gives |
| `os-build: unknown: …` on Windows | `CurrentBuild`/`CurrentBuildNumber` or `UBR` could not be read from `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion` | Run the agent by hand as the service account (`--dry-run`) to see the error. The rest of the report is still sent; `os.build` is left out of the payload |
| `registry-hklm-32: unknown: cannot open uninstall key` | The service account cannot read the 32-bit registry view | Check the read rights of the account. A host with no 32-bit software can also show this when the key is absent — accept `unknown` there |
| No report at all from a Windows host | The Scheduled Task never ran, or it ran and stopped before it could send | Read `<data dir>\agent.log`: the agent writes every line there itself, with a UTC timestamp, so the task needs no redirection. `Get-ScheduledTaskInfo -TaskName fleetinv-agent` shows `LastRunTime` and `LastTaskResult`. If the log is empty, the task never started the agent — check its principal and triggers. If the log names an error, follow that row |
| `no CA in this agent binary` | Agent built without an embedded CA and no `ca.pem` in the data dir | Rebuild the agent with the CA embedded (see `docs/install.md`, container build), or pass `--ca-file <ca.pem>` at runtime |
| `send failed: <cause>` | The send did not work for a reason a later run can fix: the server or network is down, a 5xx, or the server answered 408 (it timed out reading the request) or 429 (too many requests) | No action. The report is queued and sent on the next run. If many hosts report at the same time, stagger their timers so a 429 is less likely |

## Server

Check the server is running — for the Docker Compose deployment:

```bash
docker compose ps
curl --cacert <path to ca.pem> https://<server>:8443/api/v1/health
```

The health endpoint should return `{"status":"ok",...}`.

## Collector status

Every report carries a `collectors` map. It says what each collector did on
that run, so a missing package list can be explained without a second run on
the host. Host detail returns it:

```
GET /api/v1/hosts/<hostname>   →   {"agent_version": "...", "collectors": {...}, ...}
```

The web UI shows the same table on the host page. The values are:

| Value | Meaning |
|---|---|
| `ok` / `ok (n …)` | The query ran and found `n` items. `ok (0 snaps)` is a real result |
| `not installed` | The tool is not on the host |
| `unknown: <reason>` | The query failed, and the reason names the failure |

A key that is missing is a bug, not "nothing to report". The full list of keys
and their values is in `docs/configuration.md`.

## Host not in the UI

Run the agent again on the host. It says whether the report was sent, queued or
rejected. On Windows the agent keeps the same lines in `<data dir>\agent.log`,
so a task that ran leaves its reason there (see the Scheduled Task row above).

If the report was sent but data looks wrong, read the `collectors` map for that
host (see above). It names the collector that failed.
