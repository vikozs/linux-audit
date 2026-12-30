# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/), and this project adheres to
[Semantic Versioning](https://semver.org/).

## [1.2.0] - 2026-12-30

**Re-run your audits: reports of earlier versions can show PASS where the data was
missing or the host was not protected.**

### Fixed
- **A check without data is `N/A`, not PASS.** This covers security updates, empty
  passwords, legacy packages, UID 0, automatic updates, sysctl and SSH. A collection that
  breaks off is reported as partial instead of `[ OK ]`.
- **Firewall (3.5.1)** is judged by whether input is denied by default, not by the number
  of rules. An empty nftables table or the rules of Docker no longer count.
- Security updates that need a new package, such as an Ubuntu kernel, are counted. `yum`
  hosts get a count too. `dnf` and `yum` read only the existing cache, as documented.
- Automatic updates (1.8) must be switched on, not just installed.
- SELinux in permissive mode is `WARN`. `LoginGraceTime 0` and `PASS_MAX_DAYS -1` fail.
- Owner and group of passwd, shadow, group and gshadow are checked, not only the mode.
- Accounts with an empty shell field can log in and are treated so. The Sudo column knows
  sudoers rules, aliases and primary groups.
- The `sshd_config` fallback uses the first value, reads drop-ins and stops at `Match`.
- Control characters from one host no longer stop the report for all, and are not sent to
  the terminal. Section markers carry a random token, so a file name cannot forge data.
- `--deep` results are shown (sheet Deep Scan) and its time is added to `--cmd-timeout`.
- Snap mounts are not reported as full disks. Versions of nginx, httpd, sshd and others
  are read correctly, and so are process names from `netstat`. Removed Debian packages are
  not listed. "Reboot required" is known on more systems.
- `active_hosts.txt` is not overwritten when it is the input, or when no host answered.
- `check_xlsx.py` sees formulas with attributes and returns 1 when it finds any.

### Changed
- **Removing legacy packages (2.3) is `disruptive` in the plan**, and the plan names only
  packages from the fixed list, whatever a host answers.
- Host key checking follows your ssh config; `accept-new` is used only when it says
  nothing. `--ssh-opt` overrides the built-in options.
- Exit codes: 2 for errors, 3 when a host failed or was audited only in part.
- Reports, plan and active-hosts file are created with mode 0600. Output of one host is
  limited to 50 MB. Abbreviated options are no longer accepted.
- Plan schema 1.1 (additive): `complete`, `firewall_state`, `hosts_partial`, `packages.yum`.

### Added
- Check 5.2.9: password login through keyboard-interactive.
- `[address]:port` for IPv6 in the host list; names that ssh would read as options are
  refused; a host listed twice is audited once.
- The `.gitignore` that SECURITY.md describes: reports, plans and host lists.

## [1.1.0] - 2026-07-17

### Added
- `--plan-out PATH`: optional machine-readable **remediation plan** (JSON) intended as
  the input to a separate hardening/patching tool. Structured, safety-annotated fixes
  with `observed`/`expected`, a typed `action`, and `disruptive` / `requires_reboot` /
  `caution` metadata so an unattended run knows what it must not touch.
  Schema `linux-audit.remediation-plan` v1.0, documented in `docs/PLAN_SCHEMA.md`.
- `examples/sample_plan.json` and schema documentation.

### Fixed
- **Firewall detection reported unprotected hosts as protected.** `parse_firewall`
  used substring tests, and `"active" in "inactive"` is true (likewise
  `"running" in "not running"`). A host with ufw inactive or firewalld stopped was
  recorded as having an active firewall — a false PASS on CIS 3.5.1 and a missing
  "No active host firewall detected" finding. Now matches the status value exactly.
  **Anyone who ran v1.0.0 should re-run: firewall results in existing reports may be
  wrong in the unsafe direction.**

### Changed
- Version 1.1.0; build tag `2026-07-17.plan-export`.
- Test fixture made representative (adds `file_perms`, `timesync`, `login.defs`), plus
  regression tests for the firewall bug and tests that police the remediation table
  against the CIS engine so the contract cannot silently rot.

## [1.0.0] - 2026-07-09

### Added
- Agentless SSH collector with a single `@@SECTION`-delimited remote pass per host.
- Inventory: IP, distro, kernel/arch, uptime/load, disk, listening ports, services,
  common-daemon versions, and full installed-package list.
- Severity-ranked hardening **Findings** with recommendations.
- ~30 CIS-style **PASS/FAIL/WARN** checks per host.
- Per-host detail tabs and a colour-coded Summary sheet.
- Parallel execution (`--workers`) and graceful per-host failure handling (Errors sheet).
- Authentication: SSH keys/agent, password login via `sshpass` (`--ask-ssh-pass`,
  `--ssh-pass-env`), passwordless/password sudo, and `--sudo-pass-same-as-ssh`.
- `active_hosts.txt` output listing reachable hosts as a reusable host list.
- Helper utilities `check_xlsx.py` (verify) and `fix_xlsx.py` (repair).

### Security
- Formula-safety: all cell text that could be read as a spreadsheet formula is written
  as text, preventing Excel "Removed Records: Formula" repair warnings and neutralising
  spreadsheet formula-injection from untrusted host data.
- Passwords are passed via stdin/env, never on the command line.
