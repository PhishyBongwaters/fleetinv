# Troubleshooting

| Error | Cause | Action |
|---|---|---|
| `token already used` | The enrollment token was already spent | Create a new token |
| `invalid enrollment token` | The token is incorrect | Create a new token |
| `token expired` | The token passed its expiry (default 24 h, max 7 days) | Create a new token |
| `client certificate revoked` | The host certificate was revoked | Re-enroll with a new token |
| `client certificate expired — re-enroll` | The 90-day certificate expired | Re-enroll with a new token |
| `no CA in this agent binary` | Agent built without an embedded CA and no `ca.pem` in the data dir | Rebuild the agent with the CA embedded (see `docs/install.md`, container build), or pass `--ca-file <ca.pem>` at runtime |
| `server unreachable` | The server or network is down | The report is queued and sent on the next run |

## Server

Check the server is running — for the Docker Compose deployment:

```bash
docker compose ps
curl --cacert <path to ca.pem> https://<server>:8443/api/v1/health
```

The health endpoint should return `{"status":"ok",...}`.

## Host not in the UI

Run the agent again on the host and read its output. It reports whether the report was sent, queued, or rejected.
