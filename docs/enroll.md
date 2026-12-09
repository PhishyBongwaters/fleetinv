# Register a host

Do this once per host.

## 1. Get the agent and the CA certificate

On 1070-d:

- Linux agent: `~/fleetinv/target/release/fleetinv-agent`
- Windows agent: `~/fleetinv/target/x86_64-pc-windows-gnu/release/fleetinv-agent.exe`
- CA certificate: `~/fleetinv-data/ca.pem`

Copy the agent binary to the host. Copy `ca.pem` into the agent data directory:

- Linux: `/var/lib/fleetinv-agent/ca.pem`
- Windows: `C:\ProgramData\fleetinv-agent\ca.pem`

The agent will not trust the server without that `ca.pem`.

## 2. Create an enrollment token

1. Open https://1070-d.tail8977ff.ts.net:8444/ and sign in as `admin`.
2. Open **Tokens**.
3. Select **Create one-time token** and copy the token.

Tokens are single-use and expire after 24 hours. Use one token per host.

## 3. Enroll the host

Run once on the host, replacing `<TOKEN>` with the token from step 2.

Linux:

```bash
./fleetinv-agent --server-url https://1070-d.tail8977ff.ts.net:8444 \
  --data-dir /var/lib/fleetinv-agent --enroll <TOKEN>
```

Windows (PowerShell):

```powershell
fleetinv-agent.exe --server-url https://1070-d.tail8977ff.ts.net:8444 `
  --data-dir C:\ProgramData\fleetinv-agent --enroll <TOKEN>
```

On success the agent reports that a client certificate was saved. The certificate is valid for 90 days.

## 4. Send a report

Run the agent on the host without `--enroll`:

Linux:

```bash
./fleetinv-agent --server-url https://1070-d.tail8977ff.ts.net:8444 \
  --data-dir /var/lib/fleetinv-agent
```

Windows (PowerShell):

```powershell
fleetinv-agent.exe --server-url https://1070-d.tail8977ff.ts.net:8444 `
  --data-dir C:\ProgramData\fleetinv-agent
```

## 5. Verify

Open https://1070-d.tail8977ff.ts.net:8444/ and open **Hosts**. The host should be listed with its software and pending patch counts.

## Run on a schedule

Run the agent daily and on boot:

- Linux: the systemd service and timer in `deploy/`
- Windows: a Scheduled Task, daily at 03:00 and on startup, as described in `deploy/windows.md`

If the server is unreachable, the agent queues the report encrypted on the host and sends it on the next run.
