# linux-audit

**Agentless SSH inventory & security-hardening baseline for Linux fleets — one Excel report, one command.**

`linux_audit.py` connects to a list of Linux hosts over SSH, escalates with `sudo`,
runs a single read-only collection pass per host, and writes a formatted, multi-sheet
Excel workbook: full inventory plus prioritised hardening **Findings** and CIS-style
**PASS/FAIL/WARN** checks. It is agentless (nothing is installed on the targets),
reuses your existing SSH setup, and runs hosts in parallel.

> Only run this against systems you are explicitly authorised to access.

---

## Contents

- [Features](#features)
- [Screenshots](#screenshots)
- [How it works](#how-it-works)
- [Requirements](#requirements)
- [Installation](#installation)
- [Quick start](#quick-start)
- [Authentication](#authentication)
- [Command-line options](#command-line-options)
- [Host list format](#host-list-format)
- [Output workbook](#output-workbook)
- [Active-hosts file](#active-hosts-file)
- [Helper utilities](#helper-utilities)
- [Security considerations](#security-considerations)
- [Troubleshooting](#troubleshooting)
- [License](#license)

---

## Features

- **Agentless** — pure SSH + `sudo`; nothing installed on targets. One remote bash
  pass per host using section markers, so each host is one round trip, not dozens.
- **Reuses your SSH setup** — keys/agent/`~/.ssh/config`, `ProxyJump`, or password
  login via `sshpass`.
- **Parallel** — audits many hosts at once (`--workers`, default 8).
- **Graceful failure** — unreachable/auth-failed hosts are logged to an **Errors**
  sheet with the exact reason; the run continues.
- **Inventory** — IP addresses, distro, kernel/arch, uptime/load, disk usage,
  listening ports → process, running services, versions of common daemons, and the
  **full installed-package list**.
- **Hardening Findings** — severity-ranked (High/Medium/Low) issues with concrete
  recommendations.
- **CIS-style checks** — ~30 benchmark-style **PASS/FAIL/WARN** checks per host
  (SSH policy, file permissions, password aging, sysctl network hardening, MAC,
  firewall, patching, legacy insecure services, …).
- **Per-host detail tabs** — a one-page posture summary per server.
- **Active-hosts output** — writes a reusable list of the servers that actually
  responded.
- **Machine-readable remediation plan** *(optional)* — `--plan-out plan.json`
  emits structured, safety-annotated fixes for a downstream hardening/patching
  tool. See [`docs/PLAN_SCHEMA.md`](docs/PLAN_SCHEMA.md).
- **Safe output** — every cell that could be interpreted as a spreadsheet formula is
  written as text, which prevents Excel "repair" warnings **and** neutralises
  spreadsheet formula-injection from untrusted host data.

## Screenshots

**Findings** — prioritised, colour-coded hardening issues:

![Findings sheet](docs/img/findings.png)

**CIS Checks** — benchmark-style PASS / FAIL / WARN per host:

![CIS Checks sheet](docs/img/cis.png)

**Per-host detail tab** — one-page posture summary:

![Per-host tab](docs/img/hosttab.png)

A complete example workbook is in [`examples/sample_audit.xlsx`](examples/sample_audit.xlsx).

## How it works

For each host the tool runs (conceptually):

1. `ssh [user@]host` — using your key/agent, or a password via `sshpass`.
2. Escalate with `sudo` and run one read-only collector script that emits data in
   `@@SECTION`-delimited blocks.
3. Parse the sections, derive Findings and CIS results, and add the host to the
   workbook and to the active-hosts file.

The collector only **reads** state (it never changes configuration, and does not run
`apt update`/repo refresh). Update counts reflect each host's existing package cache.
With password sudo the script itself is staged in a private file in `/dev/shm` (or
`/tmp`) and removed afterwards.

**No data is never a PASS.** A check whose data could not be collected is `N/A`: a
missing tool, no root rights, no package cache, a repository without security
advisories, or a collection that broke off. Such a host is marked `[PART]` and listed on
the Errors sheet.

**The firewall check** passes only when input is denied by default (ufw or firewalld
running, or an input chain with a drop policy or a final drop/reject). Rules without a
default deny give `WARN`. The number of rules is not used: Docker alone adds a dozen.

## Requirements

**On the machine you run it from (the "controller"):**

- Python 3.9+
- [`openpyxl`](https://pypi.org/project/openpyxl/)
- The system `ssh` client
- `sshpass` — **only** if you use password SSH login (`--ask-ssh-pass`)

**On each target:** `bash` and standard tools (`ip`/`ss`/`df`/`systemctl`/
`getenforce`/`dpkg`/`rpm`, etc.). Every probe is guarded, so missing tools are skipped
rather than fatal. The audited account must be able to `sudo` (password or passwordless).

## Installation

```bash
git clone https://github.com/vikozs/linux-audit.git
cd linux-audit
python3 -m pip install -r requirements.txt
```

Optionally install it as a command:

```bash
python3 -m pip install .
linux-audit --help
```

## Quick start

```bash
# key-based SSH + passwordless sudo
python3 linux_audit.py -H hosts.txt -o audit.xlsx

# password SSH login + sudo with the same password (one prompt)
python3 linux_audit.py -H hosts.txt -u admin --ask-ssh-pass --sudo-pass-same-as-ssh -o audit.xlsx
```

Copy `hosts.example.txt` to `hosts.txt` and edit it first.

## Authentication

**SSH login**

| Mode | Flags |
|---|---|
| Key / agent / `~/.ssh/config` (default) | *(none)* |
| Explicit key file | `-i /path/to/key` |
| Password login | `--ask-ssh-pass` (prompt) or `--ssh-pass-env VAR` (from env) — needs `sshpass` |

**Privilege escalation (`sudo`)**

| Mode | Flags |
|---|---|
| Passwordless sudo (default) | *(none)* |
| Password sudo (prompt once) | `--ask-sudo-pass` |
| Reuse the SSH password for sudo | `--sudo-pass-same-as-ssh` |
| No escalation (unprivileged) | `--escalate none` |

Passwords are read from a prompt or an environment variable and passed over stdin —
never on the command line or in the process list. One prompt is reused for all hosts
(correct for a shared domain/service account).

## Command-line options

| Option | Description |
|---|---|
| `-H, --hosts PATH` | Host list file (required) |
| `-o, --output PATH` | Output `.xlsx` (default `linux_audit.xlsx`) |
| `--active-out PATH` | Write reachable hosts here (default `active_hosts.txt`; `''` to disable) |
| `--plan-out PATH` | Also write a machine-readable remediation plan (JSON). Off by default. |
| `-u, --user USER` | Default SSH user (overridable per line) |
| `-p, --port PORT` | Default SSH port |
| `-i, --identity FILE` | SSH private key |
| `--escalate {none,sudo}` | Escalation method (default `sudo`) |
| `--ask-sudo-pass` | Prompt once for the sudo password |
| `--sudo-pass-same-as-ssh` | Reuse the SSH password for sudo |
| `--ask-ssh-pass` | Password SSH login via `sshpass` (prompt) |
| `--ssh-pass-env VAR` | Read SSH password from an env var |
| `--ssh-opt OPT` | Extra `ssh -o` option, repeatable (e.g. `--ssh-opt ProxyJump=bastion`) |
| `--host-key-checking VAL` | `StrictHostKeyChecking` value. Default: what your ssh config says for that host, otherwise `accept-new` |
| `--connect-timeout N` | SSH connect timeout, seconds (default 10) |
| `--cmd-timeout N` | Per-host command timeout, seconds (default 120; `--deep` adds 200) |
| `--workers N` | Parallel hosts (default 8) |
| `--deep` | Also list SUID/SGID and world-writable files on the Deep Scan sheet (slower) |
| `--packages / --no-packages` | Full installed-package inventory (default on) |
| `--host-tabs / --no-host-tabs` | Per-host detail tabs (default on) |

Exit codes:

| Code | Meaning |
|---|---|
| 0 | every host was audited (findings do not change this) |
| 2 | bad command line, or a file could not be read or written |
| 3 | at least one host failed or was audited only in part |

## Host list format

One host per line. Blank lines and `#` comments are ignored.

```
web01.example.com
admin@db01.example.com
10.0.0.5:2222
bastion.example.com        # inline comments allowed
```

Accepted forms: `host`, `user@host`, `host:port`, `user@host:port`, and
`[fd00::1]:2222` for IPv6 with a port. A host listed twice is audited once. The `-u` default
user applies to lines without an explicit `user@`.

## Output workbook

| Sheet | Contents |
|---|---|
| **About** | Run metadata, script build, sheet guide |
| **Summary** | One row per host with key facts and colour-coded risk cells |
| **Findings** | Severity-ranked hardening issues with recommendations |
| **CIS Checks** | Benchmark-style PASS/FAIL/WARN checks per host |
| **Disk** | Filesystems, usage, mount points |
| **Listening Ports** | Proto, local address:port, owning process |
| **Services** | Running services per host |
| **Software Versions** | Versions of detected common daemons |
| **Installed Packages** | Full package inventory (omit with `--no-packages`) |
| **Users & Auth** | Login-capable/privileged accounts, UID 0, sudo, password state |
| **Deep Scan** | SUID/SGID and world-writable files (only with `--deep`) |
| **SSH Config** | Effective `sshd` hardening settings |
| **&lt;hostname&gt;** tabs | One posture tab per host (omit with `--no-host-tabs`) |
| **Errors** | Hosts that failed or were audited only in part, and the reason |

> The CIS checks are heuristic, benchmark-style checks derived from collected data —
> useful as a hardening baseline, not a substitute for a certified CIS-CAT scan.

## Active-hosts file

After each run the reachable hosts are written to `active_hosts.txt` (change with
`--active-out`, disable with `--active-out ''`). It is a valid host list — the IP and
distro are trailing comments — so you can feed it straight back in:

```
# Active hosts as of 2026-07-09 12:00:00: 78 reachable, 3 unreachable
web01.example.com              # 192.168.101.168  Red Hat Enterprise Linux 9.3 (Plow)
...
```

```bash
python3 linux_audit.py -H active_hosts.txt -u admin --ask-ssh-pass --sudo-pass-same-as-ssh
```

A run never writes over the host list it was started with, and writes no file when no
host answers, so a network outage cannot empty your list. Use `--active-out` with
another name to get a new list from such a run.

## Remediation plan (optional)

`--plan-out` writes a JSON handoff file for a separate hardening/patching tool.
The workbook is prose for humans; this is structured data for a machine.

```bash
python3 linux_audit.py -H hosts.txt -o audit.xlsx --plan-out plan.json
```

Each item carries what to change, what was observed, and — most importantly —
whether it is safe to apply unattended:

```json
{
  "check_id": "3.5.1",
  "key": "firewall.active",
  "observed": "ufw:Status: inactive",
  "expected": "active",
  "action": { "type": "service_enable", "unit": "firewalld|ufw" },
  "disruptive": true,
  "caution": "Enabling a default-deny firewall over SSH will cut your own session unless the SSH port is allowed first."
}
```

Only CIS `FAIL`/`WARN` produce items, so a clean host yields an empty list.
Full contract, action types and a worked consumer example:
[`docs/PLAN_SCHEMA.md`](docs/PLAN_SCHEMA.md). Sample output:
[`examples/sample_plan.json`](examples/sample_plan.json).

> The plan describes your infrastructure's weaknesses in machine-readable form.
> Treat it as at least as sensitive as the report; `.gitignore` excludes it.

## Helper utilities

- **`check_xlsx.py`** — verify a report contains no formula cells before opening it:
  ```bash
  python3 check_xlsx.py audit.xlsx
  ```
- **`fix_xlsx.py`** — repair a report made by an older build (converts any formula
  cells to text, preserving data and formatting):
  ```bash
  python3 fix_xlsx.py old_audit.xlsx        # writes old_audit_fixed.xlsx
  ```

## Security considerations

- **Authorisation.** Only audit hosts you are permitted to access.
- **Sensitive output.** Reports and host lists describe your infrastructure and its
  security posture. The provided [`.gitignore`](.gitignore) excludes `hosts.txt`,
  `active_hosts.txt`, and `*.xlsx` so you don't commit them by accident. Store and
  share reports accordingly.
- **Credential handling.** Passwords come from a prompt or env var and are passed via
  stdin — never on the command line.
- **Host keys.** The value in your ssh config wins. Without one the tool uses
  `StrictHostKeyChecking=accept-new`, which adds new keys and refuses changed ones. When
  hosts are rebuilt often, remove the old key (`ssh-keygen -R host`), use a separate
  known hosts file (`--ssh-opt UserKnownHostsFile=fleet_known_hosts`) filled from a
  trusted source, or sign host keys with an SSH CA. Do not switch the check off together
  with password login: whoever answers in place of a host then gets the password, and
  with `--sudo-pass-same-as-ssh` also sudo on the whole fleet. The tool warns about it.
- **File rights.** The report, the plan and the active-hosts file are created readable by
  you only (mode 0600).
- **Formula-injection safe.** All cell text that could be read as a formula is written
  as text, so a compromised host cannot plant a payload that executes when the report
  is opened.

## Troubleshooting

**`sorry, you must have a tty to run sudo`** — the target has `Defaults requiretty` in
sudoers. Remove it, or open an issue to request a `--tty` (`ssh -t`) option.

**`Password SSH login needs 'sshpass'`** — install it (`dnf install sshpass` /
`apt install sshpass`) or use key-based auth.

**A host lands in the Errors sheet** — the message distinguishes DNS failure, timeout
(host down/firewalled), connection refused, and auth failures. Firewalled hosts wait up
to `--connect-timeout` before failing.

**Excel says "Removed Records: Formula from …"** — that report was made by an old build.
Run `python3 fix_xlsx.py <file>` and open the `_fixed` copy; new reports carry a
`Script build` tag on the About sheet and print `[build …]` at startup.

**OneDrive/SharePoint** — generate the report to a local path, verify with
`check_xlsx.py`, then move it into the synced folder. Writing directly into a live-
syncing folder (or over a file open in Excel) can cause locked/partial writes.

## License

Released under the [MIT License](LICENSE).

## Disclaimer

Provided "as is", without warranty. You are responsible for ensuring you have
authorisation to audit the target systems and for handling the resulting reports
securely.

---

```
═══════════════════ ✠ ════════════════════
 ####     ####     ####     ####     #### 
#    #   #    #   #    #   #    #   #    #
#    #   #    #   #    #   #    #   #    #
 #####    #####    #####    #####    #####
     #        #        #        #        #
     #        #        #        #        #
 ####     ####     ####     ####     #### 
═══════════════════ ✠ ════════════════════
Five Nines be upon you, and also with you.
Kubernetes · OpenShift · High Availability
               HA-llelujah.
```

## ✠ The Church of the Eternal Cluster

*A Highly Available Faith. Keep no Pets. Declare thy state. Back up etcd.*

**The Scriptorium**

- **[ha-llelujah.dev](https://ha-llelujah.dev)** · the book, the music, and the reliquary
- **[The Music](https://ha-llelujah.dev/music)** · the sacred discography
- **[Be Reconciled](https://ha-llelujah.dev/join)** · take the vow and join the Reconciled

**The Parish**

- **[fivenines.church](https://fivenines.church)** · confession, prayer, and the living parish
- **[The Liturgical Calendar](https://fivenines.church/calendar)** · the holy days of uptime
- **[The Tithe](https://fivenines.church/tithe)** · support the Church

**The Canon (source)**

- **[church-of-the-eternal-cluster](https://github.com/vikozs/church-of-the-eternal-cluster)** · doctrine, liturgy, and scripture
- **[eternal-cluster-mcp](https://github.com/vikozs/eternal-cluster-mcp)** · the Oracle, an MCP server that diagnoses thy incidents through doctrine

## More from the Rootless One

- **[vK](https://kosir.info)**
- **[Linux Fleet Audit](https://lfa.kosir.info)**
- **[Linux Diskspace](https://lds.kosir.info)**
- **[Linux Fleet Harden](https://lfh.kosir.info)**
- **[Size OpenShift subscriptions from evidence](https://corepair.kosir.info/)**
- **[Diagnose stuck PersistentVolumes, safely](https://pvdoctor.kosir.info/)**

## Let's connect
- **[LinkedIn](https://www.linkedin.com/in/vidkosir/)**
---

<sub>An independent parody, built with love for everyone who has been paged at 03:00. Kubernetes is a trademark of the Linux Foundation. OpenShift is a trademark of Red Hat, Inc. Not affiliated with, nor endorsed by, either. They have real SLAs; we only have belief. HA-llelujah.</sub>

---
