# Report payloads

Every report the agent sends is one versioned JSON document
(`version: 1`, `POST /api/v1/report`, mTLS client certificate
required). The server rejects a payload that fails the secret scan
or has an unsupported version. The shape is the
`fleetinv-common::Report` type in `common/src/lib.rs`. Arrays below
are shortened to representative entries — a real report contains
one entry per installed package / patch.

**Where these examples come from.** The Linux example is a shortened
report from a real run on this VM. The Windows example is **not
captured data**: no Windows report has ever reached a server (see
`docs/LIVE-VERIFY.md`), so it is written by hand from
`agent/src/collect_windows.rs` to show the shape only. It is not
evidence that Windows collection works.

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
      "name_raw": "org.mozilla.firefox",
      "name_normalized": "org.mozilla.firefox",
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
      "title": "openssl 3.0.16-1 installed",
      "installed": true,
      "installed_on": "2026-12-09 19:45:22",
      "reboot_pending": false,
      "source": "dpkg-log",
      "status": "installed"
    }
  ],
  "collectors": {
    "apt": "ok",
    "dpkg": "ok (2 packages)",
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
| Installed software | Runs `dpkg-query -W` (Debian/Ubuntu), falling back to `rpm -qa` (RHEL-family); optionally `flatpak list --app` and `snap list`. `dpkg`/`rpm`/`flatpak` ids are lower-cased; a `flatpak` item keeps the application id (`org.mozilla.firefox`) as its raw and normalised name, so it has no separate display name. A `snap` item takes its `publisher` from the `Publisher` column of `snap list`, printed as it is (so `canonical**` keeps the verified mark), and `null` when that column shows `-` |
| Pending patches | Runs `apt list --upgradable` (Debian/Ubuntu), falling back to `dnf check-update` (RHEL-family) — check-only, nothing is installed |
| Installed patches | Reads `/var/log/dpkg.log` for `status installed` events, falling back to `/var/log/apt/history.log`; the latest entry per package wins, and the list is bounded by log rotation. `installed_on` keeps the log's own format (`YYYY-MM-DD HH:MM:SS`) |
| Reboot pending | Checks whether `/var/run/reboot-required` exists |

## Windows example (hand-written, not captured)

No Windows report has reached a server, so nothing below was observed.
The shape comes from `agent/src/collect_windows.rs`, and the values,
counts and host name are illustrative. The Windows live test is still
not run (`docs/LIVE-VERIFY.md`, `deploy/windows.md`).

```json
{
  "version": 1,
  "host": {
    "hostname": "GOD",
    "os_name": "Windows",
    "os_version": "Microsoft Windows [Version 10.0.26300.6099]",
    "arch": "AMD64",
    "agent_version": "1.0.0"
  },
  "os": {
    "name": "Windows",
    "version": "Microsoft Windows [Version 10.0.26300.6099]",
    "build": "26300.6099",
    "arch": "AMD64"
  },
  "software": [
    {
      "name_raw": "Google Chrome",
      "name_normalized": "Google Chrome",
      "package_id": "{4F7B9C1A-2E6D-4A55-9F3B-8C1D5E2A7B90}",
      "version": "131.0.6778.87",
      "publisher": "Google",
      "install_date": "20241115",
      "source": "registry-hklm-64"
    },
    {
      "name_raw": "7-Zip 24.09 (x64 edition)",
      "name_normalized": "7-Zip 24.09 (x64 edition)",
      "package_id": "{23170F69-40C1-2702-2409-000001000000}",
      "version": "24.09",
      "publisher": "Igor Pavlov",
      "install_date": "20241120",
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
    },
    {
      "id": "26300.6099",
      "title": "cumulative update (rollup build 26300.6099)",
      "installed": true,
      "installed_on": "2026-11-12 08:14:52",
      "reboot_pending": false,
      "source": "cbs-rollup",
      "status": "installed"
    }
  ],
  "collectors": {
    "cbs-rollup": "ok (rollup build 26300.6099, installed 2026-11-12 08:14:52)",
    "hotfix": "ok (9 KBs)",
    "os-build": "ok (26300.6099)",
    "registry-hklm-32": "ok (41 entries)",
    "registry-hklm-64": "ok (96 entries)"
  },
  "collected_at": "2026-12-10T09:15:10Z"
}
```

How the Windows binary acquires each part, one line each:

| Part | How it is acquired |
|---|---|
| Hostname / architecture | Reads the `COMPUTERNAME` and `PROCESSOR_ARCHITECTURE` environment variables |
| OS version | Runs `cmd /C ver`. `os.build` comes from `CurrentBuild` + `UBR` in `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion`, for example `26300.6099`; `UBR` is the revision a cumulative update adds, so that number is the cumulative-update level of the host |
| Hardware UUID | Not collected on Windows in v1 — `hardware_uuid` is left out of the payload |
| Installed software | Reads `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall` in both the 64-bit and 32-bit registry views. `name_raw` is `DisplayName`; `name_normalized` is that name with whitespace collapsed (case kept); `package_id` is the registry key name (case kept, so MSI entries look like `{GUID}`); `publisher` runs through the same suffix strip as everywhere else (`Google LLC` → `Google`, `Microsoft Corporation` → `Microsoft`, anything else untouched); `version`, `install_date` are `DisplayVersion`, `InstallDate` |
| Installed patches | Runs `powershell -NoProfile -NonInteractive -Command "Get-HotFix | Select-Object -ExpandProperty HotFixID"` — read-only, fixed command string, no inventory data is ever executed |
| Last cumulative update | Reads `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\Packages` and takes the newest `Package_for_RollupFix~…` package **whose `CurrentState` is exactly `0x70` (installed)**. A staged (`0x20`), resolved (`0x10`), install-pending (`0x60`) or not-applied (`0x0`) entry is skipped, and so is any other value, so an update that has not completed is never reported as installed. The name carries the build revision (`…~~19045.4780.1.11`, so the item `id` is `19045.4780`), and `InstallTimeHigh`/`InstallTimeLow` form a FILETIME, reported as `installed_on` in `YYYY-MM-DD HH:MM:SS` UTC. That key holds no KB number: the KBs come from `Get-HotFix` |
| Reboot pending | Checks whether `C:\Windows\WinSxS\pending.xml` or `C:\Windows\WinSxS\reboot.xml` exists |
| Pending patches | Not reported on Windows in v1 — `Get-HotFix` lists installed updates only, so the patches array holds installed updates; if it fails, the agent reports `source: "unknown"`, never "patched" by default. Decision recorded in SPEC §7.4: accepted for v1, so read a Windows patches array as installed updates only, not as "nothing pending" |

## What is never in a payload

No passwords, keys, tokens, environment variables, connection
strings, or file contents — the agent only sends the fields above,
and the server secret-scans every report before storing it.
