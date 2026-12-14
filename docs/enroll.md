# Register a host

Do this once per host.

## 1. Get the agent

Build both agents in a container (no Rust on any host) — see
[docs/install.md](install.md):

```bash
docker build -f Dockerfile.agent -t fleetinv-agents .
docker create --name fleetinv-agents-out fleetinv-agents
docker cp fleetinv-agents-out:/fleetinv-agent.exe ./dist-agents/
docker cp fleetinv-agents-out:/fleetinv-agent ./dist-agents/
docker rm fleetinv-agents-out
```

Prebuilt Linux and Windows binaries are also in `dist/` in the repo
(see `dist/README.md`). Those are generic builds with no CA inside:
copy the fleet `ca.pem` to the host and pass `--ca-file <path>`, or
put `ca.pem` in the data dir.

For a build made with `Dockerfile.agent` above, copy the agent binary
to the host. That is the whole distribution: the fleet CA is embedded
in the binary, so there is no `ca.pem` to copy and no second file to
lose.

## 2. Create an enrollment token

1. Open `https://<server>:8443/` and sign in as `admin`.
2. Open **Tokens**.
3. Select **Create one-time token** and copy the token.

Tokens are single-use and expire after 24 hours by default (max 7 days). Use one token per host.

## 3. Enroll the host

Run once on the host, replacing `<TOKEN>` with the token from step 2.

Linux:

```bash
./fleetinv-agent --server-url https://<server>:8443 \
  --data-dir /var/lib/fleetinv-agent --enroll <TOKEN>
```

Windows (PowerShell):

```powershell
fleetinv-agent.exe --server-url https://<server>:8443 `
  --data-dir C:\ProgramData\fleetinv-agent --enroll <TOKEN>
```

On success the agent reports that a client certificate was saved. The certificate is valid for 90 days.

## 4. Send a report

Run the agent on the host without `--enroll`:

Linux:

```bash
./fleetinv-agent --server-url https://<server>:8443 \
  --data-dir /var/lib/fleetinv-agent
```

Windows (PowerShell):

```powershell
fleetinv-agent.exe --server-url https://<server>:8443 `
  --data-dir C:\ProgramData\fleetinv-agent
```

## 5. Verify

Open `https://<server>:8443/` and open **Hosts**. The host should be listed with its software and pending patch counts.

## CA renewal (no rebuild)

The agent trusts the CA embedded in its binary. If the fleet CA is renewed, you do not need to rebuild or re-enroll: copy the new `ca.pem` to the host and run the agent with `--ca-file <path to the new ca.pem>`. That external CA overrides the embedded one for that run. Put `ca_file=<path>` in `agent.conf` or set `FLEETINV_CA_FILE` to make it permanent for that host.

## Run on a schedule

Run the agent daily and on boot:

- Linux: the systemd service and timer in `deploy/`
- Windows: a Scheduled Task, daily at 03:00 and on startup, as described in `deploy/windows.md`

If the server is unreachable, the agent queues the report encrypted on the host and sends it on the next run.
