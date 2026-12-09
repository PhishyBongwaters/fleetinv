# Troubleshooting

| Error | Cause | Action |
|---|---|---|
| `401 token already used` | The enrollment token was already spent | Create a new token |
| `401 invalid enrollment token` | The token is incorrect or expired | Create a new token |
| `401 client certificate revoked` | The host certificate was revoked | Re-enroll with a new token |
| `401 client certificate expired` | The 90-day certificate expired | Re-enroll with a new token |
| `no CA in this agent binary` | Agent built without an embedded CA and no `ca.pem` in the data dir | Rebuild the agent with `FLEETINV_CA_PEM=<ca.pem>` (see `deploy/build-embedded-agent.sh`), or for a dev build copy `ca.pem` to the data directory, then enroll |
| `server unreachable` | The server or network is down | The report is queued and sent on the next run |

## Server

Check the server is running on 1070-d:

```bash
systemctl --user status fleetinv-server
curl --cacert ~/fleetinv-data/ca.pem https://1070-d.tail8977ff.ts.net:8444/api/v1/health
```

The health endpoint should return `{"status":"ok",...}`.

## Host not in the UI

Run the agent again on the host and read its output. It reports whether the report was sent, queued, or rejected.
