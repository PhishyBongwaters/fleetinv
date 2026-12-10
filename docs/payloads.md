# Report payloads

Every report the agent sends is one versioned JSON document
(`version: 1`, `POST /api/v1/report`, mTLS client certificate
required). The server rejects a payload that fails the secret scan
or has an unsupported version. The shape is the
`fleetinv-common::Report` type in `common/src/lib.rs`. Arrays below
are shortened to representative entries — a real report contains
one entry per installed package / patch.

Validate a host's payload locally before a real run, with no server
contact and no `--server-url` needed:

```bash
fleetinv-agent --dry-run
```

It prints the same pretty JSON to stdout, after running the same
no-secrets check a real send would run.

## Linux example

```json
{
  "version": 1,
  "host": {
    "hostname": "debian",
    "os_name": "Debian GNU/Linux",
    "os_version": "13",
    "arch": "x86_64",
    "agent_version": "1.0.0",
    "hardware_uuid": "4c4c4544-004d-4210-8056-b8c04f4d4d32"
  },
  "os": {
    "name": "Debian GNU/Linux",
    "version": "13",
    "arch": "x86_64",
    "kernel": "6.12.116+deb13-amd64"
  },
  "software": [
    {
      "name_raw": "curl",
      "name_normalized": "curl",
      "package_id": "curl",
      "version": "8.14.1-2",
      "source": "dpkg"
    },
    {
      "name_raw": "firefox",
      "name_normalized": "firefox",
      "package_id": "org.mozilla.firefox",
      "version": "140.0",
      "source": "flatpak"
    }
  ],
  "patches": [
    {
      "id": "curl",
      "title": "curl 8.14.1-2 available",
      "installed": false,
      "reboot_pending": false,
      "source": "apt",
      "status": "pending"
    },
    {
      "id": "openssl",
      "title": "openssl 3.0.16-1",
      "installed": true,
      "installed_on": "2026-12-09T19:45:22Z",
      "reboot_pending": false,
      "source": "dpkg-log",
      "status": "installed"
    }
  ],
  "collectors": {
    "apt": "ok",
    "dpkg": "ok",
    "dpkg-log": "ok (3 installed)",
    "flatpak": "ok (1 apps)"
  },
  "collected_at": "2026-12-10T09:15:10Z"
}
```

How the Linux binary acquires each part, one line each:

| Part | How it is acquired |
|---|---|
| Hostname | Reads `/proc/sys/kernel/hostname`, falling back to `$HOSTNAME` |
| OS name/version | Parses `/etc/os-release` |
| Architecture / kernel | Runs `uname -m` and `uname -r` |
| Hardware UUID | Reads `/sys/class/dmi/id/product_uuid` (fails soft to unknown when low-privilege) |
| Installed software | Runs `dpkg-query -W` (Debian/Ubuntu), falling back to `rpm -qa` (RHEL-family); optionally `flatpak list --app` and `snap list` |
| Pending patches | Runs `apt list --upgradable` (Debian/Ubuntu), falling back to `dnf check-update` (RHEL-family) — check-only, nothing is installed |
| Installed patches | Reads `/var/log/dpkg.log` for `status installed` events, falling back to `/var/log/apt/history.log`; bounded by log rotation |
| Reboot pending | Checks whether `/var/run/reboot-required` exists |

## Windows example

```json
{
  "version": 1,
  "host": {
    "hostname": "GOD",
    "os_name": "Windows",
    "os_version": "Microsoft Windows [Version 10.0.26300.9974]",
    "arch": "AMD64",
    "agent_version": "1.0.0"
  },
  "os": {
    "name": "Windows",
    "version": "Microsoft Windows [Version 10.0.26300.9974]",
    "arch": "AMD64"
  },
  "software": [
    {
      "name_raw": "Google Chrome",
      "name_normalized": "google chrome",
      "package_id": "google chrome",
      "version": "131.0.6778.87",
      "publisher": "Google LLC",
      "install_date": "20241115",
      "source": "registry-hklm-64"
    },
    {
      "name_raw": "7-Zip 24.09 (x64 edition)",
      "name_normalized": "7-zip 24.09 (x64 edition)",
      "package_id": "7-zip 24.09 (x64 edition)",
      "version": "24.09",
      "publisher": "Igor Pavlov",
      "source": "registry-hklm-32"
    }
  ],
  "patches": [
    {
      "id": "KB5048685",
      "installed": true,
      "reboot_pending": false,
      "source": "hotfix",
      "status": "installed"
    }
  ],
  "collectors": {
    "hotfix": "ok (9 KBs)",
    "registry-hklm-64": "ok",
    "registry-hklm-32": "ok"
  },
  "collected_at": "2026-12-10T09:15:10Z"
}
```

How the Windows binary acquires each part, one line each:

| Part | How it is acquired |
|---|---|
| Hostname / architecture | Reads the `COMPUTERNAME` and `PROCESSOR_ARCHITECTURE` environment variables |
| OS version | Runs `cmd /C ver` |
| Installed software | Reads `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall` in both the 64-bit and 32-bit registry views (`DisplayName`, `DisplayVersion`, `Publisher`, `InstallDate`) |
| Installed patches | Runs `powershell -NoProfile -NonInteractive -Command "Get-HotFix | Select-Object -ExpandProperty HotFixID"` — read-only, fixed command string, no inventory data is ever executed |
| Reboot pending | Checks whether `C:\Windows\WinSxS\pending.xml` or `C:\Windows\WinSxS\reboot.xml` exists |
| Pending patches | Not reported on Windows in v1 — `Get-HotFix` lists installed updates only, so the patches array holds installed updates; if it fails, the agent reports `source: "unknown"`, never "patched" by default |

## What is never in a payload

No passwords, keys, tokens, environment variables, connection
strings, or file contents — the agent only sends the fields above,
and the server secret-scans every report before storing it.
