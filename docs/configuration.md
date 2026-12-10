# Configuration

## Server

| Variable | Default | Description |
|---|---|---|
| `FLEETINV_DATA_DIR` | `./data` | Directory for the database, CA, and certificates |
| `FLEETINV_ADDR` | `127.0.0.1:8443` | Address and port to listen on |
| `FLEETINV_WEB_DIR` | `../web/dist` | Directory containing the built web UI |
| `FLEETINV_ADMIN_PASSWORD` | — | Break-glass admin password, required on first run only, minimum 16 characters |
| `FLEETINV_SERVER_SANS` | `localhost,fleetinv,127.0.0.1` | Comma-separated DNS names and IP addresses for the server certificate |
| `FLEETINV_TRUST_PROXY` | `false` | Trust `X-Forwarded-For` for the audit-log source IP. Only enable when a reverse proxy you control sets the header; otherwise the header is client-controlled and ignored. |

Set `FLEETINV_SERVER_SANS` to the real hostname/IP clients use (for example `fleetinv.example.com,10.0.0.5`) — the server certificate must cover it, so clients need no hosts-file edits.

To regenerate the server certificate, delete `server-cert.pem` and `server-key.pem` from the data directory and restart the server.

## Agent

| Option | Default | Description |
|---|---|---|
| `--server-url` | — | Server URL, for example `https://<server>:8443` |
| `--data-dir` | `/var/lib/fleetinv-agent` | Directory for the client certificate and queue (the CA is embedded in the binary, not a file here) |
| `--enroll <TOKEN>` | — | Enroll the host with a one-time token, then exit |
| `--ca-file <PATH>` | — | Path to an external fleet CA certificate (PEM). Overrides the CA embedded in the binary. Also `FLEETINV_CA_FILE` env or `ca_file=` in `agent.conf`. Use it to renew the CA without rebuilding the agent: drop the new `ca.pem` on the host and pass `--ca-file`. Without it, the agent trusts its embedded CA. |
| `--dry-run` | — | Collect the report, print it as pretty JSON to stdout, and exit without contacting the server, enrolling, sending, or queueing anything. No `--server-url` needed. The same no-secrets check as a real send runs first. |

The agent also reads `server_url` from `<data-dir>/agent.conf`. See `deploy/agent.conf.example`.

## Collected data

- Host: hostname, OS name, version, architecture, agent version, first and last seen
- Software: name, version, publisher, install date, source
  - Windows: HKLM uninstall keys, 64-bit and 32-bit views
  - Linux: dpkg/rpm, plus flatpak/snap where present
- Patches: installed patches, pending updates, reboot-pending flag. Where patch status cannot be determined, it is reported as `unknown`.

The agent does not collect passwords, keys, tokens, environment variables, connection strings, or file contents.
