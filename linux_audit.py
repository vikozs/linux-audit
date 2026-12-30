#!/usr/bin/env python3
"""
linux_audit.py - SSH fleet inventory & security-hardening baseline collector.

Reads a list of hosts from a text file, connects over SSH (reusing your existing
keys / ssh-agent / ~/.ssh/config), escalates privileges with sudo, runs ONE
remote collection pass per host, and writes a formatted multi-sheet .xlsx report.

Exit codes: 0 every host was audited, 2 bad command line or a file problem,
3 at least one host failed or was audited only in part.

You must only run this against hosts you are authorised to access.

Requires locally: python3, the system `ssh` client, and `openpyxl`
    pip install openpyxl

Typical use:
    python3 linux_audit.py -H hosts.txt -o audit.xlsx -u admin
    python3 linux_audit.py -H hosts.txt --ask-sudo-pass --deep

hosts.txt format (one per line; blank lines and #comments ignored):
    web01.example.com
    admin@db01.example.com
    10.0.0.5:2222            # host:port
    [fd00::1]:2222           # IPv6 with a port
    bastion.example.com:22   # inline comments ok
"""

import argparse
import os
import concurrent.futures as cf
import getpass
import json
import re
import secrets
import stat
import subprocess
import sys
import threading
from datetime import datetime

# ----------------------------------------------------------------------------
# Remote collector. Runs on each target. Pure POSIX-ish bash, defensive:
# every probe is guarded so a missing tool never aborts the run. Output is
# split into "@@SECTION token name" blocks that the Python side parses. The token
# is random for every host and run, so that nothing the target prints (a file
# name with a newline, a banner) can pass for a section.
# A probe that fails prints nothing rather than a zero: the checks then say N/A.
# NOTE: kept as a plain string (NOT an f-string) so $ and () are left intact.
# ----------------------------------------------------------------------------
COLLECTOR = r'''
export LC_ALL=C
PATH="$PATH:/usr/local/sbin:/usr/sbin:/sbin"
emit(){ printf '@@SECTION %s %s\n' "$TOK" "$1"; }
have(){ command -v "$1" >/dev/null 2>&1; }
limit(){ if have timeout; then timeout "$@"; else shift; "$@"; fi; }

emit hostname
( hostname -f 2>/dev/null || hostname 2>/dev/null || cat /proc/sys/kernel/hostname 2>/dev/null )

emit whoami
id 2>/dev/null

emit os_release
cat /etc/os-release 2>/dev/null || cat /etc/redhat-release 2>/dev/null

emit kernel
uname -sr 2>/dev/null
uname -m 2>/dev/null

emit uptime
uptime -p 2>/dev/null
cat /proc/uptime 2>/dev/null
cat /proc/loadavg 2>/dev/null

emit ipaddr
if have ip; then ip -o addr show scope global 2>/dev/null | awk '{print $2, $3, $4}';
else hostname -I 2>/dev/null; fi

emit disk
limit 30 df -hPT 2>/dev/null | awk 'NR>1 && $2 !~ /^(tmpfs|devtmpfs|udev|overlay|squashfs|erofs|iso9660|efivarfs)$/'

emit mem
if have free; then free -m 2>/dev/null;
else grep -E 'MemTotal|MemAvailable|SwapTotal' /proc/meminfo 2>/dev/null; fi

emit listening
if have ss; then ss -tulpnH 2>/dev/null;
elif have netstat; then netstat -tulpn 2>/dev/null | grep -iE 'LISTEN|udp'; fi

emit services
if have systemctl; then systemctl list-units --type=service --state=running --no-legend --no-pager 2>/dev/null | awk '{print $1}';
else service --status-all 2>/dev/null; fi

emit software
for b in sshd nginx httpd apache2 mysqld mariadbd mysql psql postgres postgresql docker containerd kubelet php python3 perl openssl redis-server mongod named vsftpd postfix dovecot haproxy java node smbd; do
  if have "$b"; then
    case "$b" in
      nginx|httpd|apache2|haproxy|vsftpd|named) opts="-v" ;;
      java) opts="-version" ;;
      openssl) opts="version" ;;
      sshd) opts="-V" ;;
      postfix) opts="" ;;
      *) opts="--version -v -V" ;;
    esac
    v=""
    # postfix has no version option; an old sshd rejects -V but prints its version
    [ "$b" = postfix ] && v="$(postconf -d mail_version 2>/dev/null)"
    for o in $opts; do
      out="$(limit 5 "$b" "$o" </dev/null 2>&1)" || [ "$b" = sshd ] || continue
      if [ "$b" = sshd ]; then v="$(printf '%s\n' "$out" | grep -m1 OpenSSH)"
      else v="$(printf '%s\n' "$out" | grep -m1 .)"; fi
      [ -n "$v" ] && break
    done
    printf '%s\t%s\n' "$b" "$(printf '%s' "$v" | cut -c1-300)"
  fi
done
if have ssh; then printf 'openssh\t%s\n' "$(ssh -V 2>&1 | head -1)"; fi

emit users
awk -F: '{print $1":"$3":"$4":"$7}' /etc/passwd 2>/dev/null

emit uid0
awk -F: '($3==0){print $1}' /etc/passwd 2>/dev/null

emit groups
{ getent group; getent group sudo wheel admin; } 2>/dev/null | cut -d: -f1,3,4 | sort -u

emit sudoers
for f in /etc/sudoers /etc/sudoers.d/*; do
  # sudo itself skips names with a dot or a trailing ~
  case "${f#/etc/sudoers.d/}" in /etc/sudoers) ;; *.*|*~) continue ;; esac
  [ -r "$f" ] && sed -e ':a' -e '/\\$/{N;s/\\\n//;ba' -e '}' "$f" 2>/dev/null
done | grep -vE '^[[:space:]]*(#([^0-9]|$)|@|$|Defaults|(Runas|Host|Cmnd|Cmd)_Alias)' | sed '/^[[:space:]]*User_Alias/!s/=.*/=/'

emit passwd_status
if have passwd; then
  awk -F: '{print $1}' /etc/passwd 2>/dev/null | while read -r u; do passwd -S "$u" 2>/dev/null; done
fi

emit ssh_effective
if have sshd; then sshd -T 2>/dev/null | grep -iE '^(permitrootlogin|passwordauthentication|permitemptypasswords|x11forwarding|maxauthtries|challengeresponseauthentication|kbdinteractiveauthentication|pubkeyauthentication|clientaliveinterval|logingracetime|allowtcpforwarding|permituserenvironment|usepam) '; fi

emit ssh_file
inc=""
grep -qiE '^[[:space:]]*include[[:space:]=]+"?(/etc/ssh/)?sshd_config\.d/' /etc/ssh/sshd_config 2>/dev/null && inc=1
for f in ${inc:+/etc/ssh/sshd_config.d/*.conf} /etc/ssh/sshd_config; do
  [ -r "$f" ] || continue
  printf '@file\n'
  grep -iE '^[[:space:]]*(permitrootlogin|passwordauthentication|permitemptypasswords|x11forwarding|maxauthtries|challengeresponseauthentication|kbdinteractiveauthentication|pubkeyauthentication|clientaliveinterval|logingracetime|allowtcpforwarding|permituserenvironment|usepam|match)[[:space:]=]' "$f" 2>/dev/null
done

emit firewall
if have ufw; then printf 'ufw:%s\n' "$(ufw status 2>/dev/null | head -1)"; fi
if have firewall-cmd; then printf 'firewalld:%s\n' "$(firewall-cmd --state 2>/dev/null)"; fi
# A firewall protects a host when the input path denies by default: a drop policy,
# or a drop/reject that no condition narrows. The number of rules says nothing.
if have nft; then
  if out="$(nft list ruleset 2>/dev/null)"; then
    printf '%s\n' "$out" | awk '
      /^[ \t]*chain /     { inp = 0 }
      /hook input/        { inp = 1; seen = 1; if (/policy drop/) deny = 1; next }
      inp && /(drop|reject)/ {
        r = $0; sub(/#.*/, "", r)
        gsub(/counter( packets [0-9]+ bytes [0-9]+)?/, "", r)
        gsub(/comment "[^"]*"/, "", r); gsub(/log( prefix "[^"]*")?( (level|flags|group) [a-z0-9]+)*/, "", r)
        if (r ~ /^[ \t]*(drop|reject( with .*)?)[ \t]*$/) deny = 1; else some = 1 }
      END { print "nftables:" (deny ? "deny" : some ? "rules" : seen ? "open" : "empty") }'
  else printf 'nftables:error\n'; fi
fi
if have iptables; then
  if out="$(iptables -S INPUT 2>/dev/null)"; then
    printf '%s\n' "$out" | awk '
      /^-P INPUT (DROP|REJECT)/ { deny = 1 }
      /^-A INPUT .*-j (DROP|REJECT)/ {
        r = $0; gsub(/ -m comment --comment ("[^"]*"|[^ ]+)/, "", r)
        if (r ~ /^-A INPUT -j (DROP|REJECT)/) deny = 1; else some = 1 }
      END { print "iptables:" (deny ? "deny" : some ? "rules" : "open") }'
  else printf 'iptables:error\n'; fi
fi
printf 'checked:yes\n'

emit selinux
if have getenforce; then printf 'selinux:%s\n' "$(getenforce 2>/dev/null)";
elif [ -r /sys/fs/selinux/enforce ]; then
  if [ "$(cat /sys/fs/selinux/enforce 2>/dev/null)" = 1 ]; then printf 'selinux:Enforcing\n'; else printf 'selinux:Permissive\n'; fi
else printf 'selinux:absent\n'; fi
if have aa-status; then
  if aa-status --enabled 2>/dev/null; then printf 'apparmor:enabled\n'; else printf 'apparmor:disabled\n'; fi
elif [ "$(cat /sys/module/apparmor/parameters/enabled 2>/dev/null)" = Y ]; then printf 'apparmor:enabled\n';
else printf 'apparmor:absent\n'; fi

emit updates
count(){ printf '%s\n' "$1" | grep -cE "$2"; }
if have apt-get; then
  printf 'mgr:apt\n'
  # dist-upgrade: plain upgrade leaves out what needs a new package, such as a kernel
  if out="$(apt-get -s -o Debug::NoLocking=true dist-upgrade 2>/dev/null)"; then
    printf 'pending:%s\n' "$(count "$out" '^Inst')"
    printf 'security:%s\n' "$(printf '%s\n' "$out" | grep '^Inst' | grep -ci 'security')"
  fi
elif have dnf || have yum; then
  M=yum; ALL="all"; have dnf && { M=dnf; ALL="--all"; }
  printf 'mgr:%s\n' "$M"
  # -C: only what is already in the cache; nothing is downloaded or written
  out="$("$M" -C -q check-update 2>/dev/null)"; rc=$?; pend=""
  if [ "$rc" = 0 ] || [ "$rc" = 100 ]; then
    pend="$(printf '%s\n' "$out" | sed '/^Obsoleting/,$d' | grep -cE '^[[:alnum:]]')"
    printf 'pending:%s\n' "$pend"
  fi
  if out="$("$M" -C -q updateinfo list security 2>/dev/null)"; then
    sec="$(count "$out" '^[[:alnum:]]')"
    # Some repositories (CentOS) carry no advisories at all: then 0 means nothing
    if [ "$sec" != 0 ] || [ "$pend" = 0 ] || [ -n "$("$M" -C -q updateinfo list $ALL 2>/dev/null | head -1)" ]; then
      printf 'security:%s\n' "$sec"
    fi
  fi
fi

emit reboot_required
newest="$(ls -v /boot/vmlinuz-[0-9]* 2>/dev/null | tail -1)"
if [ -f /var/run/reboot-required ] || [ -f /run/reboot-required ]; then printf 'yes\n';
elif [ -x /usr/share/update-notifier/notify-reboot-required ]; then printf 'no\n';
elif have needs-restarting; then
  needs-restarting -r >/dev/null 2>&1
  case $? in 0) printf 'no\n' ;; 1) printf 'yes\n' ;; *) printf 'unknown\n' ;; esac
elif [ -n "$newest" ] && [ "$newest" = "/boot/vmlinuz-$(uname -r)" ]; then printf 'no\n';
else printf 'unknown\n'; fi

emit sysctl
for k in net.ipv4.ip_forward kernel.randomize_va_space net.ipv4.tcp_syncookies net.ipv4.conf.all.rp_filter kernel.kptr_restrict kernel.dmesg_restrict net.ipv4.conf.all.accept_redirects; do
  printf '%s=%s\n' "$k" "$(sysctl -n "$k" 2>/dev/null)"
done

emit timesync
if have timedatectl; then timedatectl show -p NTP -p NTPSynchronized 2>/dev/null; fi

emit autoupdate
on(){ systemctl is-enabled "$1" >/dev/null 2>&1; }
applies(){ grep -qiE '^[[:space:]]*apply_updates[[:space:]]*=[[:space:]]*(yes|true|1|on)' "$1" 2>/dev/null; }
if have unattended-upgrade || have unattended-upgrades; then
  v="$(apt-config dump APT::Periodic::Unattended-Upgrade 2>/dev/null | sed -n 's/.*"\(.*\)".*/\1/p')"
  case "$v" in ''|0) printf 'unattended-upgrades:disabled\n' ;; *) printf 'unattended-upgrades:enabled\n' ;; esac
elif on dnf-automatic-install.timer; then printf 'dnf-automatic:enabled\n';
elif on dnf-automatic.timer; then
  if applies /etc/dnf/automatic.conf; then printf 'dnf-automatic:enabled\n'; else printf 'dnf-automatic:not-installing\n'; fi
elif have dnf-automatic; then printf 'dnf-automatic:disabled\n';
elif on yum-cron; then
  if applies /etc/yum/yum-cron.conf; then printf 'yum-cron:enabled\n'; else printf 'yum-cron:not-installing\n'; fi
else printf 'auto-updates:none-detected\n'; fi

emit pkgcount
if have dpkg-query; then dpkg-query -f '${db:Status-Abbrev}\n' -W 2>/dev/null | grep -c '^.i';
elif have rpm; then rpm -qa 2>/dev/null | wc -l; fi

emit lastlogins
if have last; then last -n 6 -w 2>/dev/null | head -6; fi

emit logindefs
grep -E '^[[:space:]]*(PASS_MAX_DAYS|PASS_MIN_DAYS|PASS_WARN_AGE|UMASK|ENCRYPT_METHOD)' /etc/login.defs 2>/dev/null

emit insecure_pkgs
for p in @LEGACY@; do
  if have dpkg-query; then
    dpkg-query -W -f='${db:Status-Abbrev}' "$p" 2>/dev/null | grep -q '^.i' && printf '%s\n' "$p"
  elif have rpm; then
    rpm -q "$p" >/dev/null 2>&1 && printf '%s\n' "$p"
  fi
done
if have dpkg-query || have rpm; then printf '#checked\n'; fi

emit file_perms
for f in /etc/ssh/sshd_config /etc/passwd /etc/shadow /etc/group /etc/gshadow /etc/crontab; do
  [ -e "$f" ] && stat -L -c '%n %a %U %G' "$f" 2>/dev/null
done

emit packages
if [ "$PKGS" = "1" ]; then
  if have dpkg-query; then dpkg-query -W -f='${db:Status-Abbrev}\t${Package}\t${Version}\n' 2>/dev/null | awk -F'\t' '$1 ~ /^.i/ {print $2 "\t" $3}' | sort;
  elif have rpm; then rpm -qa --qf '%{NAME}\t%{VERSION}-%{RELEASE}\n' 2>/dev/null | sort; fi
fi

if [ "$DEEP" = "1" ]; then
  # one path per line, whatever is in the name
  paths(){ tr '\n\r' '??' | tr '\0' '\n' | awk -v max="$1" 'NR<=max {print} END {if (NR>max) print "#more " NR-max}'; }
  emit suid
  { limit 90 find / -xdev \( -perm -4000 -o -perm -2000 \) -type f -print0 2>/dev/null || failed=1
    [ "${failed:-0}" = 0 ] || printf '#incomplete\0'; } | paths 2000
  emit worldwritable
  { limit 90 find / -xdev -type f -perm -0002 -print0 2>/dev/null || failed=2
    [ "${failed:-0}" = 0 ] || printf '#incomplete\0'; } | paths 300
fi

printf '@@END %s\n' "$TOK"
'''

RED, ORANGE, YELLOW, GREEN, GREY = "C00000", "ED7D31", "FFC000", "70AD47", "D9D9D9"

BUILD = "2026-12-30.no-false-pass"
__version__ = "1.2.0"

# Schema identifier for the machine-readable remediation plan (--plan-out).
# Downstream tools should assert on PLAN_SCHEMA and refuse unknown major versions.
PLAN_SCHEMA = "linux-audit.remediation-plan"
PLAN_SCHEMA_VERSION = "1.1"

EXIT_OK, EXIT_USAGE, EXIT_INCOMPLETE = 0, 2, 3

# Packages of check 2.3. A plan may only ever ask to remove a name from this list,
# whatever a host answers.
LEGACY_PKGS = ["telnet", "telnetd", "telnet-server", "rsh-client", "rsh-server",
               "rsh-redone-server", "talk", "talkd", "nis", "ypserv", "xinetd",
               "tftp", "tftp-server", "tftpd"]

# More output than this from one host is not an audit.
MAX_OUTPUT = 50 * 1024 * 1024
DEEP_EXTRA_TIMEOUT = 200        # the two find runs may take 90 s each

# ---------------------------------------------------------------------------
# Remediation table: CIS check id -> how a machine would actually fix it.
#
# This is the contract with the downstream hardening/patching tool. Each entry:
#   key         stable dotted identifier, independent of the CIS numbering
#   expected    the desired value
#   observed    callable(rec) -> the value found on the host
#   action      structured fix; 'type' selects the executor module
#   restart     services to restart/reload after applying
#   disruptive  True if applying this can drop connectivity or break a workload.
#               An unattended run MUST default to skipping these.
#   reboot      True if the change only takes effect after a reboot
#   caution     human-readable warning; keep it in the plan so the operator sees
#               it even if they never read this source file
#
# Action types a consumer must implement:
#   sshd_config | sysctl | file_mode | login_defs | package_remove |
#   package_update | service_enable | reboot | manual
# ---------------------------------------------------------------------------
REMEDIATION = {
    # ── SSH ────────────────────────────────────────────────────────────────
    "5.2.1": dict(
        key="ssh.permit_root_login", expected="no",
        observed=lambda r: r["ssh"].get("permitrootlogin"),
        action={"type": "sshd_config", "directive": "PermitRootLogin", "value": "no"},
        restart=["sshd"], disruptive=True, reboot=False,
        caution="Verify a sudo-capable non-root account can log in first. "
                "Automation that logs in as root will break."),
    "5.2.2": dict(
        key="ssh.password_authentication", expected="no",
        observed=lambda r: r["ssh"].get("passwordauthentication"),
        action={"type": "sshd_config", "directive": "PasswordAuthentication", "value": "no"},
        restart=["sshd"], disruptive=True, reboot=False,
        caution="Requires working key-based auth for every account that needs access. "
                "Applying this blind will lock you out."),
    "5.2.3": dict(
        key="ssh.permit_empty_passwords", expected="no",
        observed=lambda r: r["ssh"].get("permitemptypasswords"),
        action={"type": "sshd_config", "directive": "PermitEmptyPasswords", "value": "no"},
        restart=["sshd"], disruptive=False, reboot=False,
        caution=None),
    "5.2.4": dict(
        key="ssh.max_auth_tries", expected="4",
        observed=lambda r: r["ssh"].get("maxauthtries"),
        action={"type": "sshd_config", "directive": "MaxAuthTries", "value": "4"},
        restart=["sshd"], disruptive=False, reboot=False, caution=None),
    "5.2.5": dict(
        key="ssh.x11_forwarding", expected="no",
        observed=lambda r: r["ssh"].get("x11forwarding"),
        action={"type": "sshd_config", "directive": "X11Forwarding", "value": "no"},
        restart=["sshd"], disruptive=False, reboot=False,
        caution="Breaks remote GUI tooling if anyone relies on it."),
    "5.2.6": dict(
        key="ssh.client_alive_interval", expected="300",
        observed=lambda r: r["ssh"].get("clientaliveinterval"),
        action={"type": "sshd_config", "directive": "ClientAliveInterval", "value": "300"},
        restart=["sshd"], disruptive=False, reboot=False,
        caution="Long-running interactive sessions will be disconnected when idle."),
    "5.2.7": dict(
        key="ssh.login_grace_time", expected="60",
        observed=lambda r: r["ssh"].get("logingracetime"),
        action={"type": "sshd_config", "directive": "LoginGraceTime", "value": "60"},
        restart=["sshd"], disruptive=False, reboot=False, caution=None),
    "5.2.9": dict(
        key="ssh.kbd_interactive_authentication", expected="no",
        observed=lambda r: _kbd(r["ssh"]),
        action={"type": "sshd_config", "directive": "KbdInteractiveAuthentication",
                "value": "no"},
        restart=["sshd"], disruptive=True, reboot=False,
        caution="With PAM this is a second way to log in with a password. It also "
                "carries one-time codes: do not turn it off where MFA depends on it."),
    "5.2.8": dict(
        key="file.sshd_config.mode", expected="600",
        observed=lambda r: (r["file_perms"].get("/etc/ssh/sshd_config") or {}).get("mode"),
        action={"type": "file_mode", "path": "/etc/ssh/sshd_config",
                "mode": "0600", "owner": "root", "group": "root"},
        restart=[], disruptive=False, reboot=False, caution=None),

    # ── File permissions ───────────────────────────────────────────────────
    "6.1.2": dict(
        key="file.passwd.mode", expected="644",
        observed=lambda r: (r["file_perms"].get("/etc/passwd") or {}).get("mode"),
        action={"type": "file_mode", "path": "/etc/passwd", "mode": "0644",
                "owner": "root", "group": "root"},
        restart=[], disruptive=False, reboot=False, caution=None),
    "6.1.3": dict(
        key="file.shadow.mode", expected="0640_or_stricter",
        observed=lambda r: (r["file_perms"].get("/etc/shadow") or {}).get("mode"),
        action={"type": "file_mode", "path": "/etc/shadow", "mode": "0640",
                "owner": "root", "group": None},
        restart=[], disruptive=False, reboot=False,
        caution="Group differs by distro: 'shadow' on Debian/Ubuntu, 'root' on RHEL. "
                "Preserve the existing group rather than forcing one."),
    "6.1.4": dict(
        key="file.group.mode", expected="644",
        observed=lambda r: (r["file_perms"].get("/etc/group") or {}).get("mode"),
        action={"type": "file_mode", "path": "/etc/group", "mode": "0644",
                "owner": "root", "group": "root"},
        restart=[], disruptive=False, reboot=False, caution=None),
    "6.1.5": dict(
        key="file.gshadow.mode", expected="0640_or_stricter",
        observed=lambda r: (r["file_perms"].get("/etc/gshadow") or {}).get("mode"),
        action={"type": "file_mode", "path": "/etc/gshadow", "mode": "0640",
                "owner": "root", "group": None},
        restart=[], disruptive=False, reboot=False,
        caution="See /etc/shadow: group ownership differs by distro."),

    # ── Accounts ───────────────────────────────────────────────────────────
    "6.2.1": dict(
        key="accounts.uid0_unique", expected="root",
        observed=lambda r: ",".join(sorted(r["uid0"])),
        action={"type": "manual",
                "note": "Investigate every non-root UID 0 account. Never automate this: "
                        "a second UID 0 is either a backdoor or a deliberate break-glass "
                        "account, and both need a human decision."},
        restart=[], disruptive=True, reboot=False,
        caution="Do not auto-remediate. Escalate to a human."),
    "6.2.2": dict(
        key="accounts.no_empty_passwords", expected="none",
        observed=lambda r: ",".join(u["user"] for u in r["users"]
                                    if u["password"] == "EMPTY" and u["login_capable"] == "yes"),
        action={"type": "manual",
                "note": "Lock (passwd -l) or set a password on each listed account. "
                        "Locking a service account may break the service."},
        restart=[], disruptive=True, reboot=False,
        caution="Locking an account in use will break whatever uses it."),

    # ── Password policy ────────────────────────────────────────────────────
    "5.4.1": dict(
        key="login_defs.pass_max_days", expected="365",
        observed=lambda r: r["logindefs"].get("PASS_MAX_DAYS"),
        action={"type": "login_defs", "key": "PASS_MAX_DAYS", "value": "365"},
        restart=[], disruptive=False, reboot=False,
        caution="Applies to new accounts only; existing users need chage."),
    "5.4.2": dict(
        key="login_defs.pass_min_days", expected="1",
        observed=lambda r: r["logindefs"].get("PASS_MIN_DAYS"),
        action={"type": "login_defs", "key": "PASS_MIN_DAYS", "value": "1"},
        restart=[], disruptive=False, reboot=False, caution=None),
    "5.4.3": dict(
        key="login_defs.pass_warn_age", expected="7",
        observed=lambda r: r["logindefs"].get("PASS_WARN_AGE"),
        action={"type": "login_defs", "key": "PASS_WARN_AGE", "value": "7"},
        restart=[], disruptive=False, reboot=False, caution=None),

    # ── Kernel / sysctl ────────────────────────────────────────────────────
    "1.5.1": dict(
        key="sysctl.kernel.randomize_va_space", expected="2",
        observed=lambda r: r["sysctl"].get("kernel.randomize_va_space"),
        action={"type": "sysctl", "key": "kernel.randomize_va_space", "value": "2"},
        restart=[], disruptive=False, reboot=False, caution=None),
    "3.2.1": dict(
        key="sysctl.net.ipv4.ip_forward", expected="0",
        observed=lambda r: r["sysctl"].get("net.ipv4.ip_forward"),
        action={"type": "sysctl", "key": "net.ipv4.ip_forward", "value": "0"},
        restart=[], disruptive=True, reboot=False,
        caution="Docker, Kubernetes, VPNs, NAT and routers REQUIRE ip_forward=1. "
                "This check is WARN, not FAIL, for that reason. Never auto-apply."),
    "3.2.2": dict(
        key="sysctl.net.ipv4.conf.all.accept_redirects", expected="0",
        observed=lambda r: r["sysctl"].get("net.ipv4.conf.all.accept_redirects"),
        action={"type": "sysctl", "key": "net.ipv4.conf.all.accept_redirects", "value": "0"},
        restart=[], disruptive=False, reboot=False, caution=None),
    "3.2.3": dict(
        key="sysctl.net.ipv4.tcp_syncookies", expected="1",
        observed=lambda r: r["sysctl"].get("net.ipv4.tcp_syncookies"),
        action={"type": "sysctl", "key": "net.ipv4.tcp_syncookies", "value": "1"},
        restart=[], disruptive=False, reboot=False, caution=None),
    "3.2.4": dict(
        key="sysctl.net.ipv4.conf.all.rp_filter", expected="1",
        observed=lambda r: r["sysctl"].get("net.ipv4.conf.all.rp_filter"),
        action={"type": "sysctl", "key": "net.ipv4.conf.all.rp_filter", "value": "1"},
        restart=[], disruptive=True, reboot=False,
        caution="Breaks asymmetric routing and some multi-homed/VPN setups."),

    # ── Platform posture ───────────────────────────────────────────────────
    "1.6.1": dict(
        key="mac.enabled", expected="enforcing",
        observed=lambda r: "selinux=%s apparmor=%s" % (r["mac"].get("selinux", "n/a"),
                                                       r["mac"].get("apparmor", "n/a")),
        action={"type": "manual",
                "note": "Enable SELinux (enforcing) or AppArmor. Enabling SELinux on a "
                        "system that has run without it requires a full filesystem "
                        "relabel and a reboot, and commonly breaks unconfined apps."},
        restart=[], disruptive=True, reboot=True,
        caution="Do not auto-apply. Stage via permissive mode first and review denials."),
    "3.5.1": dict(
        key="firewall.active", expected="active",
        observed=lambda r: r["fw_detail"] or "none",
        action={"type": "service_enable", "unit": "firewalld|ufw",
                "note": "Must allow the SSH port BEFORE enabling, or the host is lost."},
        restart=[], disruptive=True, reboot=False,
        caution="Enabling a default-deny firewall over SSH will cut your own session "
                "unless the SSH port is allowed first. Highest-risk item in this table."),
    "2.2.1": dict(
        key="time.sync", expected="enabled",
        observed=lambda r: "NTP=%s synced=%s" % (r["timesync"].get("NTP", "?"),
                                                 r["timesync"].get("NTPSynchronized", "?")),
        action={"type": "service_enable", "unit": "chronyd|systemd-timesyncd"},
        restart=[], disruptive=False, reboot=False,
        caution="A large time step can upset databases and Kerberos."),

    # ── Patching ───────────────────────────────────────────────────────────
    "1.9": dict(
        key="updates.security_pending", expected="0",
        observed=lambda r: r["updates"].get("security"),
        action={"type": "package_update", "security_only": True},
        restart=["*"], disruptive=True, reboot=False,
        caution="Restarts services. Schedule in a maintenance window. "
                "Counts come from the existing package cache; refresh metadata first."),
    "1.8": dict(
        key="updates.automatic", expected="configured",
        observed=lambda r: r["autoupdate"],
        action={"type": "package_install",
                "packages": {"apt": ["unattended-upgrades"], "dnf": ["dnf-automatic"],
                             "yum": ["yum-cron"]},
                "note": "If the package is already there, it is switched off or only "
                        "downloads: enable it instead."},
        restart=[], disruptive=False, reboot=False,
        caution="Unattended patching on production hosts is a policy decision."),
    "1.10": dict(
        key="system.reboot_required", expected="no",
        observed=lambda r: r["reboot_required"],
        action={"type": "reboot"},
        restart=[], disruptive=True, reboot=True,
        caution="Obviously disruptive. Maintenance window only."),

    # ── Legacy services ────────────────────────────────────────────────────
    "2.3": dict(
        key="packages.legacy_insecure", expected="none",
        observed=lambda r: ",".join(r["insecure_pkgs"] or []),
        action={"type": "package_remove", "packages": "@observed"},
        restart=[], disruptive=True, reboot=False,
        caution="Removing nis or ypserv can end all logins, and xinetd or tftp-server "
                "can stop services that depend on them. Confirm nothing still uses these before removing (rare but real: "
                "old backup jobs over rsh, network kit flashed over tftp)."),
}


def _guard_formula(cell):
    """Force cell to string type if its text starts with a spreadsheet
    formula/injection trigger (=, +, -, @). Prevents Excel 'repair' warnings
    and neutralises formula injection from untrusted remote host data."""
    v = cell.value
    if isinstance(v, str) and v[:1] in ("=", "+", "-", "@"):
        cell.data_type = "s"


_ILLEGAL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f\ud800-\udfff\ufffe\uffff]")


def _text(v):
    """`v` without the characters that .xlsx cannot hold. openpyxl raises on them,
    so one host with an escape sequence would cost the report of all."""
    return _ILLEGAL.sub("?", v)[:32767] if isinstance(v, str) else v


def say(msg):
    """Print to stderr. Errors come from remote machines, so anything that could
    drive the terminal is shown as an escape instead."""
    msg = "".join(c if c.isprintable() or c == "\n"
                  else c.encode("unicode_escape").decode() for c in str(msg))
    print(msg.encode("utf-8", "backslashreplace").decode(), file=sys.stderr, flush=True)


# ----------------------------------------------------------------------------
# Host list parsing
# ----------------------------------------------------------------------------
def parse_hosts(path):
    hosts = []
    with open(path) as fh:
        for raw in fh:
            line = raw.split("#", 1)[0].strip()
            if not line:
                continue
            user = None
            port = None
            if "@" in line:
                user, line = line.split("@", 1)
            line = line.strip()
            b = re.match(r"^\[([0-9A-Fa-f:.]+(?:%[\w.-]+)?)\](?::(\d+))?$", line)
            # host:port (avoid tripping on IPv6 by requiring a plain :digits tail)
            m = re.match(r"^(.*):(\d+)$", line)
            if b:
                line, port = b.group(1), b.group(2)
            elif m and m.group(1).count(":") == 0:
                line, port = m.group(1), m.group(2)
            hosts.append({"target": line.strip(), "user": user, "port": port})
    return hosts


# ----------------------------------------------------------------------------
# SSH execution
# ----------------------------------------------------------------------------
def host_label(h):
    target = h["target"]
    if h["port"] and ":" in target:
        target = f"[{target}]"
    return (f"{h['user']}@" if h["user"] else "") + target + (f":{h['port']}" if h["port"] else "")


def build_ssh_base(host, args, ssh_pass, host_key_checking=None):
    cmd = []
    if ssh_pass is not None:
        # -e reads the SSH password from the SSHPASS env var (never argv)
        cmd += ["sshpass", "-e"]
    cmd += ["ssh"]
    # ssh takes the first value it sees, so the operator's options come first
    for opt in args.ssh_opt or []:
        cmd += ["-o", opt]
    cmd += ["-o", f"ConnectTimeout={args.connect_timeout}"]
    if host_key_checking:
        cmd += ["-o", f"StrictHostKeyChecking={host_key_checking}"]
    if ssh_pass is None:
        # BatchMode fails fast on key auth; must be OFF for password auth
        cmd += ["-o", "BatchMode=yes"]
    else:
        cmd += ["-o", "PubkeyAuthentication=no",
                "-o", "PreferredAuthentications=password,keyboard-interactive"]
    if args.identity:
        cmd += ["-i", args.identity]
    port = host["port"] or args.port
    if port:
        cmd += ["-p", str(port)]
    user = host["user"] or args.user
    target = f"{user}@{host['target']}" if user else host["target"]
    cmd.append(target)
    return cmd


def pick_host_key_checking(host, args):
    """What to pass as StrictHostKeyChecking, or None to leave it to ssh.

    Without --host-key-checking a value from ssh_config wins. Only the built-in
    "ask", which cannot work unattended, becomes accept-new.
    """
    if args.host_key_checking:
        return args.host_key_checking
    cmd = build_ssh_base(host, args, None)
    try:
        r = subprocess.run([cmd[0], "-G"] + cmd[1:], stdin=subprocess.DEVNULL,
                           stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=15)
    except (OSError, subprocess.TimeoutExpired):
        return "accept-new"
    m = re.search(rb"^stricthostkeychecking (\S+)", r.stdout, re.M)
    return None if m and m.group(1) != b"ask" else "accept-new"


class OutputTooBig(Exception):
    pass


def run_ssh(cmd, input_bytes, timeout, env=None, limit=MAX_OUTPUT):
    """subprocess.run with a limit on how much the remote side may send."""
    p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                         stderr=subprocess.PIPE, env=env)
    out, err, too_big = [], [], []

    def feed():
        try:
            p.stdin.write(input_bytes)
            p.stdin.close()
        except OSError:
            pass                    # the remote side stopped reading

    def drain(stream, chunks):
        size = 0
        while True:
            chunk = stream.read1(65536)
            if not chunk:
                return
            size += len(chunk)
            if size > limit:
                too_big.append(True)
                p.kill()
                return
            chunks.append(chunk)

    threads = [threading.Thread(target=t, args=a, daemon=True) for t, a in
               ((feed, ()), (drain, (p.stdout, out)), (drain, (p.stderr, err)))]
    for t in threads:
        t.start()
    timed_out = False
    try:
        p.wait(timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        p.kill()
        p.wait()
    for t in threads:
        t.join(5)                   # a ControlMaster may keep the pipe open
    if too_big:
        raise OutputTooBig(f"more than {limit // 1048576} MB of output, stopped")
    if timed_out:
        raise subprocess.TimeoutExpired(cmd, timeout, b"".join(out), b"".join(err))
    return subprocess.CompletedProcess(cmd, p.returncode, b"".join(out), b"".join(err))


_NOISE = re.compile(r"^(Warning: Permanently added|\*\* |Connection to \S+ closed)")


def _reason(stderr):
    """The line of stderr that explains the failure: warnings and banners come
    first, the cause last."""
    lines = [s for s in (x.strip() for x in stderr.decode(errors="replace").splitlines())
             if s and not _NOISE.match(s)]
    return lines[-1][:500] if lines else ""


def make_script(args, token):
    return (f"TOK={token}\n"
            + ("DEEP=1\n" if args.deep else "DEEP=0\n")
            + ("PKGS=1\n" if args.packages else "PKGS=0\n")
            + COLLECTOR.replace("@LEGACY@", " ".join(LEGACY_PKGS))).encode()


def collect_host(host, args, token, sudo_pass, ssh_pass):
    """Return (raw_output_str, error_str_or_None).

    Output with an error is what arrived before the collection broke off.
    """
    for part in (host["target"], host["user"] or args.user or ""):
        # ssh would read a leading "-" as an option, not as a host name
        if part.startswith("-") or re.search(r"\s", part):
            return "", f"refused: {part!r} is not a host or user name"
    script = make_script(args, token)
    base = build_ssh_base(host, args, ssh_pass, pick_host_key_checking(host, args))
    env = {**os.environ, "SSHPASS": ssh_pass} if ssh_pass is not None else None
    timeout = args.cmd_timeout + (DEEP_EXTRA_TIMEOUT if args.deep else 0)
    tmp = None
    try:
        if args.escalate == "none":
            r = run_ssh(base + ["bash -s"], script, timeout, env=env)
        elif sudo_pass is None:
            # passwordless sudo
            r = run_ssh(base + ["sudo -n bash -s"], script, timeout, env=env)
            if b"password is required" in r.stderr and not r.stdout:
                return "", "passwordless sudo failed - re-run with --ask-sudo-pass"
        else:
            # password sudo: stage script to a temp file, then run under sudo -S.
            # /dev/shm first: a full root filesystem must not stop the audit.
            name = ".audit_" + secrets.token_urlsafe(9) + ".sh"
            stage = run_ssh(base + [
                "umask 077; d=/dev/shm; [ -d $d ] && [ -w $d ] || d=/tmp; "
                f"cat > $d/{name} && echo staged:$d || {{ rm -f $d/{name}; exit 1; }}"],
                script, args.cmd_timeout, env=env)
            where = re.search(rb"^staged:(/dev/shm|/tmp)\s*$", stage.stdout, re.M)
            if stage.returncode != 0 or not where:
                return "", "failed to stage script: " + (_reason(stage.stderr) or "no answer")
            tmp = f"{where.group(1).decode()}/{name}"
            r = run_ssh(base + [f"trap 'rm -f {tmp}' EXIT HUP TERM; sudo -S -p '' bash {tmp}"],
                        (sudo_pass + "\n").encode(), timeout, env=env)
            tmp = None
    except subprocess.TimeoutExpired as exc:
        if tmp:
            try:
                run_ssh(base + [f"rm -f {tmp}"], b"", args.connect_timeout + 10, env=env)
            except Exception:  # noqa: BLE001 - best effort, the host may be gone
                pass
        return (exc.stdout or b"").decode(errors="replace"), f"timed out after {timeout}s"
    except Exception as exc:  # noqa: BLE001
        return "", f"{type(exc).__name__}: {exc}"

    out = r.stdout.decode(errors="replace")
    if is_complete(out, token):
        return out, None
    if f"@@SECTION {token} " in out:
        return out, "collection broke off" + (": " + _reason(r.stderr) if _reason(r.stderr) else "")
    return "", _reason(r.stderr) or f"no data returned (exit code {r.returncode})"


# ----------------------------------------------------------------------------
# Parsing of collector output
# ----------------------------------------------------------------------------
def is_complete(raw, token=""):
    end = f"@@END {token}".rstrip()
    return any(line.rstrip() == end for line in raw.split("\n"))


def split_sections(raw, token=""):
    """{section: [lines]}. Only markers with this run's token count, and a section
    cannot be replaced by a later one of the same name."""
    sections = {}
    current = None
    start = f"@@SECTION {token} " if token else "@@SECTION "
    end = f"@@END {token}".rstrip()
    for line in raw.split("\n"):
        if line.startswith(start):
            current = line[len(start):].strip()
            if current in sections:
                current = None
                continue
            sections[current] = []
        elif line.rstrip() == end:
            break
        elif current is not None:
            sections[current].append(line)
    return sections


def _first(lines):
    for l in lines:
        if l.strip():
            return l.strip()
    return ""


def parse_os_release(lines):
    kv = {}
    for l in lines:
        if "=" in l:
            k, v = l.split("=", 1)
            kv[k] = v.strip().strip('"')
    return kv.get("PRETTY_NAME") or (kv.get("NAME", "") + " " + kv.get("VERSION", "")).strip() or _first(lines)


def parse_uptime(lines):
    pretty = ""
    for l in lines:
        if l.startswith("up ") or l.strip().startswith("up "):
            pretty = l.strip()
    if not pretty:
        # derive from /proc/uptime seconds
        for l in lines:
            parts = l.split()
            if parts and re.match(r"^\d+\.\d+$", parts[0]):
                secs = int(float(parts[0]))
                d, rem = divmod(secs, 86400)
                h, rem = divmod(rem, 3600)
                m, _ = divmod(rem, 60)
                pretty = f"up {d}d {h}h {m}m"
                break
    load = ""
    for l in lines:
        p = l.split()
        if len(p) >= 3 and all(re.match(r"^\d+\.\d+$", x) for x in p[:3]):
            load = " ".join(p[:3])
    return pretty or "unknown", load


def parse_ipaddr(lines):
    ip_re = re.compile(r"^(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F:]+:[0-9a-fA-F:]*)(?:/\d+)?$")
    ips = []
    for l in lines:
        for tok in l.split():
            if tok in ("inet", "inet6") or tok.endswith(":"):
                continue
            if ip_re.match(tok):
                ips.append(tok.split("/")[0])
    # keep order, dedupe, drop loopback
    seen, out = set(), []
    for ip in ips:
        if ip in seen or ip.startswith("127.") or ip == "::1":
            continue
        seen.add(ip)
        out.append(ip)
    return out


def parse_disk(lines):
    rows = []
    for l in lines:
        f = l.split(None, 6)
        if len(f) >= 7 and f[5].endswith("%"):
            rows.append({
                "filesystem": f[0], "type": f[1], "size": f[2], "used": f[3],
                "avail": f[4], "use_pct": f[5], "mount": f[6],
            })
    return rows


def parse_listening(lines):
    rows = []
    for l in lines:
        if not l.strip():
            continue
        parts = l.split()
        proto = parts[0] if parts else ""
        local = ""
        # ss -H columns: Netid State Recv-Q Send-Q Local Peer Process
        m = re.findall(r"(\S+:\d+)\s", l + " ")
        if m:
            local = m[0]
        # ss prints users:(("sshd",pid=1,fd=3)), netstat prints 1234/sshd
        procs = re.findall(r'"([^"]+)"', l) or re.findall(r"\s\d+/(\S+)", l)
        rows.append({
            "proto": proto,
            "local": local or (parts[4] if len(parts) > 4 else ""),
            "process": ", ".join(sorted(set(procs))) if procs else "",
        })
    return rows


def parse_software(lines):
    rows = []
    for l in lines:
        if "\t" in l:
            name, ver = l.split("\t", 1)
            rows.append((name.strip(), ver.strip()))
    return rows


def parse_sudoers(lines, group_lines, user_lines):
    """Names of the accounts that a sudoers rule applies to."""
    primary, uid = {}, {}
    for l in user_lines:
        p = l.split(":")
        if len(p) >= 3:
            primary.setdefault(p[2], set()).add(p[0])
            uid[p[1]] = p[0]
    members = {}
    for l in group_lines:               # name:gid:members
        p = l.split(":")
        if len(p) >= 3:
            found = members.setdefault(p[0], set())
            found |= {x for x in p[2].split(",") if x} | primary.get(p[1], set())
            members["#" + p[1]] = found
    aliases, specs = {}, []
    for l in lines:
        l = l.strip()
        m = re.match(r"^User_Alias\s+(.*)$", l)
        if m:
            for part in m.group(1).split(":"):
                if "=" in part:
                    k, v = part.split("=", 1)
                    aliases[k.strip()] = [x.strip() for x in v.split(",")]
            continue
        # "alice, %ops HOST=": everything but the last word is the user list
        m = re.match(r"^(.*\S)\s+[^\s,]+(?:\s*,\s*[^\s,]+)*\s*=$", re.sub(r"\s*,\s*", ",", l))
        if m:
            specs += m.group(1).split(",")

    def expand(name, depth=0):
        name = name.strip().strip('"').replace("\\", "")
        if name in aliases and depth < 5:
            found = set()
            for x in aliases[name]:
                found |= expand(x, depth + 1)
            return found
        if name == "ALL":
            return set(uid.values())
        if name.startswith("%"):
            return members.get(name[1:], set())
        if name.startswith("#"):
            return {uid[name[1:]]} if name[1:] in uid else set()
        return set() if name.startswith(("!", "+")) else {name}

    users = set()
    for s in specs:
        users |= expand(s)
    # The usual groups count even when the rules could not be read
    for g in ("sudo", "wheel", "admin"):
        users |= members.get(g, set())
    return users


def parse_users(user_lines, uid0_lines, sudo_users, pw_lines):
    nologin = ("nologin", "false", "sync", "halt", "shutdown")
    pw_state = {}
    for l in pw_lines:
        p = l.split()
        if len(p) >= 2:
            pw_state[p[0]] = p[1]  # P / L / NP, on RHEL PS / LK / NP
    uid0 = set(x.strip() for x in uid0_lines if x.strip())
    names = {"P": "set", "PS": "set", "L": "locked", "LK": "locked", "NP": "EMPTY"}
    rows = []
    for l in user_lines:
        p = l.split(":")
        if len(p) < 4:
            continue
        name, uid, gid, shell = p[0], p[1], p[2], p[3].strip()
        # an empty shell field means /bin/sh, so that account can log in
        login = shell.rsplit("/", 1)[-1] not in nologin
        rows.append({
            "user": name, "uid": uid, "gid": gid, "shell": shell or "(empty: /bin/sh)",
            "login_capable": "yes" if login else "no",
            "uid0": "YES" if name in uid0 else "",
            "sudo": "yes" if name in sudo_users else "",
            "password": names.get(pw_state.get(name, ""), pw_state.get(name, "")),
        })
    return rows, uid0


def parse_kv_colon(lines):
    d = {}
    for l in lines:
        if ":" in l:
            k, v = l.split(":", 1)
            d[k.strip().lower()] = v.strip()
    return d


def parse_ssh_effective(lines):
    d = {}
    for l in lines:
        p = l.split(None, 1)
        if len(p) == 2:
            d[p[0].lower()] = p[1].strip()
    return d


def parse_ssh_file(lines):
    """The fallback when `sshd -T` gives nothing. As in sshd the first value wins,
    and what follows a Match line is not global."""
    d, in_match = {}, False
    for l in lines:
        if l.strip() == "@file":
            in_match = False
            continue
        p = re.split(r"[\s=]+", l.strip(), maxsplit=1)
        if len(p) != 2:
            continue
        if p[0].lower() == "match":
            in_match = True
        elif not in_match:
            d.setdefault(p[0].lower(), p[1].split("#", 1)[0].strip().strip('"'))
    return d


def _kbd(ssh):
    """keyboard-interactive login; older sshd calls it challenge-response."""
    return ssh.get("kbdinteractiveauthentication",
                   ssh.get("challengeresponseauthentication"))


def parse_updates(lines):
    d = {"mgr": "", "pending": None, "security": None}
    for l in lines:
        if l.startswith("mgr:"):
            d["mgr"] = l.split(":", 1)[1]
        elif l.startswith("pending:"):
            try:
                d["pending"] = int(l.split(":", 1)[1])
            except ValueError:
                pass
        elif l.startswith("security:"):
            try:
                d["security"] = int(l.split(":", 1)[1])
            except ValueError:
                pass
    return d


def parse_sysctl(lines):
    d = {}
    for l in lines:
        if "=" in l:
            k, v = l.split("=", 1)
            d[k.strip()] = v.strip()
    return d


def parse_firewall(lines):
    """Return (state, detail). state: active | partial | inactive | unknown.

    active means that input is denied by default. partial: some input is refused,
    but the default is to let it in. unknown: nothing could be read.

    Careful: naive substring tests are wrong here. 'inactive' contains 'active'
    and 'not running' contains 'running', so `if "active" in low` reports a
    firewall-less host as protected: a false PASS on a security check. The number
    of rules is no proof either, Docker alone adds a dozen.
    """
    states, detail, checked, read = set(), [], False, False
    for l in lines:
        s = l.strip()
        if ":" not in s:
            continue
        tag, val = (x.strip() for x in s.lower().split(":", 1))
        if tag == "checked":
            checked = True
            continue
        detail.append(s)
        if tag == "ufw":
            # e.g. "ufw:Status: active" / "ufw:Status: inactive"
            val = val.split("status:", 1)[1].strip() if "status:" in val else ""
            states.add({"active": "active", "inactive": "inactive"}.get(val, "unknown"))
        elif tag == "firewalld":
            # e.g. "firewalld:running" / "firewalld:not running" / "firewalld:"
            states.add("active" if val == "running" else "inactive")
        elif tag in ("nftables", "iptables"):
            states.add({"deny": "active", "rules": "partial",
                        "error": "unknown"}.get(val, "inactive"))
        read = read or (tag in ("nftables", "iptables") and val != "error")
    if read:                    # the kernel's own answer beats a tool that failed
        states.discard("unknown")
    for best in ("active", "unknown", "partial", "inactive"):
        if best in states:
            return best, "; ".join(detail)
    return ("inactive" if checked else "unknown"), "; ".join(detail)


# ----------------------------------------------------------------------------
# Build a normalised record + findings per host
# ----------------------------------------------------------------------------
def build_record(label, raw, token="", error=None):
    sec = split_sections(raw, token)
    rec = {"host": label, "raw_sections": sec, "error": error}

    rec["hostname"] = _first(sec.get("hostname", [])) or label
    rec["distro"] = parse_os_release(sec.get("os_release", []))
    kern = sec.get("kernel", [])
    rec["kernel"] = _first(kern)
    rec["arch"] = kern[1].strip() if len(kern) > 1 else ""
    rec["uptime"], rec["load"] = parse_uptime(sec.get("uptime", []))
    rec["ips"] = parse_ipaddr(sec.get("ipaddr", []))
    rec["disk"] = parse_disk(sec.get("disk", []))
    rec["listening"] = parse_listening(sec.get("listening", []))
    rec["services"] = [x.strip() for x in sec.get("services", []) if x.strip()]
    rec["software"] = parse_software(sec.get("software", []))
    rec["users"], rec["uid0"] = parse_users(
        sec.get("users", []), sec.get("uid0", []),
        parse_sudoers(sec.get("sudoers", []), sec.get("groups", []), sec.get("users", [])),
        sec.get("passwd_status", []),
    )
    rec["ssh"] = parse_ssh_effective(sec.get("ssh_effective", []))
    if not rec["ssh"]:  # fall back to raw file grep
        rec["ssh"] = parse_ssh_file(sec.get("ssh_file", []))
    rec["fw_state"], rec["fw_detail"] = parse_firewall(sec.get("firewall", []))
    rec["fw_active"] = rec["fw_state"] == "active"
    rec["mac"] = parse_kv_colon(sec.get("selinux", []))
    rec["updates"] = parse_updates(sec.get("updates", []))
    rec["reboot_required"] = _first(sec.get("reboot_required", [])) or "unknown"
    rec["sysctl"] = parse_sysctl(sec.get("sysctl", []))
    rec["pkgcount"] = _first(sec.get("pkgcount", []))
    rec["autoupdate"] = _first(sec.get("autoupdate", []))
    rec["logindefs"] = parse_logindefs(sec.get("logindefs", []))
    said = [x.strip() for x in sec.get("insecure_pkgs", []) if x.strip()]
    # None: the host has no package manager we know, or the answer is missing
    rec["insecure_pkgs"] = [x for x in said if x in LEGACY_PKGS] if "#checked" in said else None
    odd = [x for x in said if x not in LEGACY_PKGS and x != "#checked"]
    if odd:
        say(f"  [WARN] {label}: ignored {len(odd)} package name(s) that were not asked for")
    rec["file_perms"] = parse_file_perms(sec.get("file_perms", []))
    rec["packages"] = parse_software(sec.get("packages", []))  # name\tversion, same shape
    rec["deep"] = [(kind, x) for kind, name in (("SUID/SGID", "suid"),
                                                ("world-writable", "worldwritable"))
                   for x in sec.get(name, []) if x.strip()]
    rec["timesync"] = parse_kv_equals(sec.get("timesync", []))

    # root disk %
    root_pct = 0
    for d in rec["disk"]:
        if d["mount"] == "/":
            try:
                root_pct = int(d["use_pct"].rstrip("%"))
            except ValueError:
                pass
    rec["root_pct"] = root_pct

    rec["findings"] = derive_findings(rec)
    rec["cis"] = derive_cis(rec)
    return rec


def parse_logindefs(lines):
    d = {}
    for l in lines:
        p = l.split()
        if len(p) >= 2:
            d[p[0].upper()] = p[1]
    return d


def parse_kv_equals(lines):
    d = {}
    for l in lines:
        if "=" in l:
            k, v = l.split("=", 1)
            d[k.strip()] = v.strip()
    return d


def parse_file_perms(lines):
    d = {}
    for l in lines:
        p = l.split()
        if len(p) >= 4 and re.match(r"^[0-7]{1,4}$", p[1]):
            d[p[0]] = {"mode": p[1], "user": p[2], "group": p[3]}
    return d


def derive_cis(rec):
    """CIS-style benchmark checks. Each: (id, description, result, detail).
    result in {PASS, FAIL, WARN, N/A}. Derived from collected data only: what was
    not collected is N/A, never PASS."""
    out = []

    def chk(cid, desc, result, detail=""):
        out.append((cid, desc, result, detail))

    def yn(v):
        return str(v).strip().lower()

    ssh = rec["ssh"]

    def sshval(k):
        return yn(ssh.get(k, ""))

    def ssh_no(k, bad):
        return "PASS" if sshval(k) == "no" else bad if sshval(k) else "N/A"

    # ---- SSH ----
    chk("5.2.1", "SSH: root login disabled", ssh_no("permitrootlogin", "FAIL"),
        f"PermitRootLogin={ssh.get('permitrootlogin', '?')}")
    chk("5.2.2", "SSH: password authentication disabled",
        ssh_no("passwordauthentication", "WARN"),
        f"PasswordAuthentication={ssh.get('passwordauthentication', '?')}")
    chk("5.2.3", "SSH: empty passwords not permitted",
        ssh_no("permitemptypasswords", "FAIL"),
        f"PermitEmptyPasswords={ssh.get('permitemptypasswords', '?')}")
    chk("5.2.4", "SSH: MaxAuthTries <= 4",
        _num_cmp(ssh.get("maxauthtries"), lambda v: v <= 4),
        f"MaxAuthTries={ssh.get('maxauthtries', '?')}")
    chk("5.2.5", "SSH: X11 forwarding disabled", ssh_no("x11forwarding", "WARN"),
        f"X11Forwarding={ssh.get('x11forwarding', '?')}")
    chk("5.2.6", "SSH: idle timeout configured (ClientAliveInterval 1-300)",
        _num_cmp(_secs(ssh.get("clientaliveinterval")), lambda v: 0 < v <= 300),
        f"ClientAliveInterval={ssh.get('clientaliveinterval', '?')}")
    chk("5.2.7", "SSH: LoginGraceTime <= 60",
        _num_cmp(_secs(ssh.get("logingracetime")), lambda v: 0 < v <= 60),
        f"LoginGraceTime={ssh.get('logingracetime', '?')}")
    kbd = yn(_kbd(ssh) or "")
    chk("5.2.9", "SSH: no password login through keyboard-interactive",
        "N/A" if not kbd else "PASS" if kbd == "no" or sshval("usepam") == "no" else "WARN",
        f"KbdInteractiveAuthentication={kbd or '?'} UsePAM={ssh.get('usepam', '?')}")

    # sshd_config file perms (0600 / root:root)
    fp = rec["file_perms"].get("/etc/ssh/sshd_config")
    if fp:
        chk("5.2.8", "SSH: sshd_config owned by root and not group/world-writable",
            "PASS" if (fp["user"] == "root" and int(fp["mode"], 8) & 0o022 == 0) else "FAIL",
            f"{fp['mode']} {fp['user']}:{fp['group']}")

    # ---- Filesystem / accounts perms ----
    for path, mode_ok, cid in [
        ("/etc/passwd", lambda m: int(m, 8) & 0o022 == 0, "6.1.2"),
        ("/etc/shadow", lambda m: int(m, 8) & 0o037 == 0, "6.1.3"),
        ("/etc/group", lambda m: int(m, 8) & 0o022 == 0, "6.1.4"),
        ("/etc/gshadow", lambda m: int(m, 8) & 0o037 == 0, "6.1.5"),
    ]:
        fp = rec["file_perms"].get(path)
        if fp:
            owned = fp["user"] == "root" and fp["group"] in (
                ("root", "shadow") if "shadow" in path else ("root",))
            chk(cid, f"Permissions on {path} restricted",
                "PASS" if mode_ok(fp["mode"]) and owned else "FAIL",
                f"{fp['mode']} {fp['user']}:{fp['group']}")

    chk("6.2.1", "Only one UID 0 account (root)",
        "N/A" if not rec["uid0"] else "PASS" if len(rec["uid0"]) == 1 else "FAIL",
        ", ".join(sorted(rec["uid0"])) or "not collected")
    empties = [u["user"] for u in rec["users"]
               if u["password"] == "EMPTY" and u["login_capable"] == "yes"]
    unknown = [u["user"] for u in rec["users"]
               if not u["password"] and u["login_capable"] == "yes"]
    if empties:
        chk("6.2.2", "No login accounts with empty password", "FAIL", ", ".join(empties))
    elif unknown or not rec["users"]:
        chk("6.2.2", "No login accounts with empty password", "N/A",
            "password state not known" + (": " + ", ".join(unknown[:10]) if unknown else ""))
    else:
        chk("6.2.2", "No login accounts with empty password", "PASS", "none")

    # ---- Password policy (login.defs) ----
    ld = rec["logindefs"]
    chk("5.4.1", "PASS_MAX_DAYS <= 365",
        _num_cmp(ld.get("PASS_MAX_DAYS"), lambda v: 0 <= v <= 365, na_if_missing=True),
        f"PASS_MAX_DAYS={ld.get('PASS_MAX_DAYS', '?')}")
    chk("5.4.2", "PASS_MIN_DAYS >= 1",
        _num_cmp(ld.get("PASS_MIN_DAYS"), lambda v: v >= 1, na_if_missing=True),
        f"PASS_MIN_DAYS={ld.get('PASS_MIN_DAYS', '?')}")
    chk("5.4.3", "PASS_WARN_AGE >= 7",
        _num_cmp(ld.get("PASS_WARN_AGE"), lambda v: v >= 7, na_if_missing=True),
        f"PASS_WARN_AGE={ld.get('PASS_WARN_AGE', '?')}")

    # ---- Network / kernel hardening (sysctl) ----
    sc = rec["sysctl"]

    def kern(key, good, bad):
        return "N/A" if not sc.get(key) else "PASS" if sc[key] in good else bad

    chk("1.5.1", "ASLR enabled (randomize_va_space=2)",
        kern("kernel.randomize_va_space", ("2",), "FAIL"),
        f"randomize_va_space={sc.get('kernel.randomize_va_space') or '?'}")
    chk("3.2.1", "IP forwarding disabled",
        kern("net.ipv4.ip_forward", ("0",), "WARN"),
        f"ip_forward={sc.get('net.ipv4.ip_forward') or '?'} (WARN=router/gateway ok)")
    chk("3.2.2", "ICMP redirects not accepted",
        kern("net.ipv4.conf.all.accept_redirects", ("0",), "FAIL"),
        f"accept_redirects={sc.get('net.ipv4.conf.all.accept_redirects') or '?'}")
    chk("3.2.3", "TCP SYN cookies enabled",
        kern("net.ipv4.tcp_syncookies", ("1", "2"), "FAIL"),
        f"tcp_syncookies={sc.get('net.ipv4.tcp_syncookies') or '?'}")
    chk("3.2.4", "Reverse path filtering enabled",
        kern("net.ipv4.conf.all.rp_filter", ("1", "2"), "WARN"),
        f"rp_filter={sc.get('net.ipv4.conf.all.rp_filter') or '?'}")

    # ---- MAC, firewall, time, patching ----
    selinux = yn(rec["mac"].get("selinux", ""))
    apparmor = yn(rec["mac"].get("apparmor", ""))
    if selinux == "enforcing" or apparmor == "enabled":
        mac = "PASS"
    elif selinux == "permissive":
        mac = "WARN"                    # it logs, it does not stop anything
    else:
        mac = "FAIL" if selinux or apparmor else "N/A"
    chk("1.6.1", "Mandatory Access Control active (SELinux/AppArmor)",
        mac, f"selinux={selinux or 'n/a'} apparmor={apparmor or 'n/a'}")
    chk("3.5.1", "Host firewall active",
        {"active": "PASS", "partial": "WARN", "inactive": "FAIL"}.get(rec["fw_state"], "N/A"),
        rec["fw_detail"] or ("none" if rec["fw_state"] == "inactive" else "not collected"))
    ts = rec["timesync"]
    chk("2.2.1", "Time synchronization in use",
        "N/A" if not ts else
        "PASS" if ts.get("NTP") == "yes" or ts.get("NTPSynchronized") == "yes" else "WARN",
        f"NTP={ts.get('NTP', '?')} synced={ts.get('NTPSynchronized', '?')}")
    up = rec["updates"]
    chk("1.9", "No pending security updates",
        "N/A" if up.get("security") is None else "PASS" if up["security"] == 0 else "FAIL",
        f"security={_known(up.get('security'))} pending={_known(up.get('pending'))}")
    chk("1.8", "Automatic security updates configured",
        "N/A" if not rec["autoupdate"] else
        "PASS" if rec["autoupdate"].endswith(":enabled") else "WARN",
        rec["autoupdate"] or "not collected")
    chk("1.10", "No reboot pending",
        "PASS" if rec["reboot_required"] == "no" else ("N/A" if rec["reboot_required"] == "unknown" else "WARN"),
        rec["reboot_required"])

    # ---- Legacy insecure services ----
    chk("2.3", "No legacy insecure services installed (telnet/rsh/tftp/…)",
        "N/A" if rec["insecure_pkgs"] is None else "FAIL" if rec["insecure_pkgs"] else "PASS",
        "not collected" if rec["insecure_pkgs"] is None else
        ", ".join(rec["insecure_pkgs"]) or "none")

    return out


def _known(v):
    return "unknown" if v is None else v


def _secs(v):
    """sshd time format to seconds: 90, 2m, 1h30m. sshd -T prints plain seconds,
    the file may not."""
    parts = re.findall(r"(\d+)([smhdw]?)", str(v or "").lower())
    if not parts or "".join(a + b for a, b in parts) != str(v).lower():
        return v
    unit = {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}
    return sum(int(a) * unit[b] for a, b in parts)


def _num_cmp(val, predicate, na_if_missing=False):
    try:
        return "PASS" if predicate(int(str(val).strip())) else "FAIL"
    except (TypeError, ValueError):
        return "N/A" if na_if_missing else ("N/A" if val in (None, "") else "FAIL")


def derive_findings(rec):
    """Each finding: (severity, category, finding, detail, recommendation)."""
    f = []
    S_HIGH, S_MED, S_LOW, S_INFO = "High", "Medium", "Low", "Info"

    # Disk pressure
    for d in rec["disk"]:
        try:
            pct = int(d["use_pct"].rstrip("%"))
        except ValueError:
            continue
        if pct >= 90:
            f.append((S_HIGH, "Disk", f"Filesystem {d['mount']} {pct}% full",
                      f"{d['used']}/{d['size']} used", "Free space or expand volume; full disks cause outages"))
        elif pct >= 80:
            f.append((S_MED, "Disk", f"Filesystem {d['mount']} {pct}% full",
                      f"{d['used']}/{d['size']} used", "Plan capacity; approaching full"))

    # SSH hardening
    ssh = rec["ssh"]
    prl = ssh.get("permitrootlogin", "").lower()
    if prl in ("yes",):
        f.append((S_HIGH, "SSH", "PermitRootLogin is enabled", prl,
                  "Set 'PermitRootLogin no' and use sudo from a named account"))
    elif prl in ("prohibit-password", "without-password"):
        f.append((S_LOW, "SSH", "Root login allowed via key", prl,
                  "Prefer 'PermitRootLogin no' if not needed for automation"))
    if ssh.get("passwordauthentication", "").lower() == "yes":
        f.append((S_MED, "SSH", "Password authentication enabled", "passwordauthentication yes",
                  "Move to key-based auth and set 'PasswordAuthentication no'"))
    elif ((_kbd(ssh) or "").lower() == "yes" and ssh.get("usepam", "yes").lower() == "yes"
          and ssh.get("passwordauthentication")):
        f.append((S_MED, "SSH", "Password login possible through keyboard-interactive",
                  "passwordauthentication no, but keyboard-interactive with PAM",
                  "Set 'KbdInteractiveAuthentication no' unless MFA depends on it"))
    if ssh.get("permitemptypasswords", "").lower() == "yes":
        f.append((S_HIGH, "SSH", "Empty passwords permitted over SSH", "permitemptypasswords yes",
                  "Set 'PermitEmptyPasswords no' immediately"))
    if ssh.get("x11forwarding", "").lower() == "yes":
        f.append((S_LOW, "SSH", "X11 forwarding enabled", "x11forwarding yes",
                  "Disable unless required"))
    try:
        if int(ssh.get("maxauthtries") or 0) > 4:
            f.append((S_LOW, "SSH", "MaxAuthTries is high", ssh.get("maxauthtries"),
                      "Lower to 3-4 to slow brute forcing"))
    except ValueError:
        pass

    # Firewall
    if rec["fw_state"] == "partial":
        f.append((S_MED, "Firewall", "Firewall lets input in by default", rec["fw_detail"],
                  "Set a default-deny inbound policy"))
    elif rec["fw_state"] == "inactive":
        f.append((S_MED, "Firewall", "No active host firewall detected", rec["fw_detail"] or "none",
                  "Enable ufw/firewalld/nftables with a default-deny inbound policy"))

    # MAC (SELinux/AppArmor)
    selinux = rec["mac"].get("selinux", "").lower()
    apparmor = rec["mac"].get("apparmor", "").lower()
    if selinux == "permissive" and apparmor != "enabled":
        f.append((S_MED, "Kernel/MAC", "SELinux only logs, it does not enforce",
                  "selinux=permissive", "Review the denials, then set SELinux to enforcing"))
    elif rec["mac"] and selinux != "enforcing" and apparmor != "enabled":
        f.append((S_MED, "Kernel/MAC", "No mandatory access control active",
                  f"selinux={selinux or 'n/a'} apparmor={apparmor or 'n/a'}",
                  "Enable SELinux (enforcing) or AppArmor"))

    # Updates
    up = rec["updates"]
    if up.get("security"):
        f.append((S_HIGH, "Patching", f"{up['security']} pending security update(s)",
                  f"package manager: {up.get('mgr')}", "Apply security updates promptly"))
    elif up.get("pending"):
        f.append((S_MED, "Patching", f"{up['pending']} pending update(s)",
                  f"package manager: {up.get('mgr')}", "Schedule patching"))
    if rec["reboot_required"] == "yes":
        f.append((S_MED, "Patching", "Reboot required", "kernel/libs updated",
                  "Schedule a maintenance reboot"))
    if rec["autoupdate"] and not rec["autoupdate"].endswith(":enabled"):
        f.append((S_LOW, "Patching", "No automatic security updates configured", rec["autoupdate"],
                  "Consider unattended-upgrades / dnf-automatic for security patches"))

    # Accounts
    if len(rec["uid0"]) > 1:
        f.append((S_HIGH, "Accounts", "Multiple UID 0 accounts", ", ".join(sorted(rec["uid0"])),
                  "Only 'root' should have UID 0; investigate the others"))
    empties = [u["user"] for u in rec["users"] if u["password"] == "EMPTY" and u["login_capable"] == "yes"]
    if empties:
        f.append((S_HIGH, "Accounts", "Login account(s) with empty password", ", ".join(empties),
                  "Lock or set passwords on these accounts"))

    writable = [x for kind, x in rec["deep"] if kind == "world-writable" and x[:1] != "#"]
    if writable:
        f.append((S_MED, "Files", f"{len(writable)} world-writable file(s)",
                  ", ".join(writable[:5]), "Remove write access for others; see the Deep Scan sheet"))

    # Sysctl hardening
    sc = rec["sysctl"]
    if sc.get("kernel.randomize_va_space") not in (None, "2", ""):
        f.append((S_MED, "Kernel", "ASLR not fully enabled",
                  f"kernel.randomize_va_space={sc.get('kernel.randomize_va_space')}",
                  "Set kernel.randomize_va_space=2"))
    if sc.get("net.ipv4.tcp_syncookies") == "0":
        f.append((S_LOW, "Kernel", "TCP SYN cookies disabled", "net.ipv4.tcp_syncookies=0",
                  "Enable to mitigate SYN floods"))
    if sc.get("net.ipv4.ip_forward") == "1":
        f.append((S_INFO, "Kernel", "IP forwarding enabled", "net.ipv4.ip_forward=1",
                  "Expected on routers/gateways; disable otherwise"))

    return f


# ----------------------------------------------------------------------------
# Excel writer
# ----------------------------------------------------------------------------
FW_LABEL = {"active": "active", "partial": "PARTIAL", "inactive": "INACTIVE",
            "unknown": "unknown"}


def make_workbook(records, errors, args):
    from openpyxl import Workbook
    from openpyxl.styles import Font, PatternFill, Alignment, Border, Side
    from openpyxl.utils import get_column_letter

    FONT = "Arial"
    hdr_font = Font(name=FONT, bold=True, color="FFFFFF", size=10)
    hdr_fill = PatternFill("solid", fgColor="1F3864")
    base_font = Font(name=FONT, size=10)
    thin = Side(style="thin", color="D0D0D0")
    border = Border(left=thin, right=thin, top=thin, bottom=thin)

    sev_fill = {
        "High": PatternFill("solid", fgColor=RED),
        "Medium": PatternFill("solid", fgColor=ORANGE),
        "Low": PatternFill("solid", fgColor=YELLOW),
        "Info": PatternFill("solid", fgColor=GREY),
    }
    sev_font = {
        "High": Font(name=FONT, bold=True, color="FFFFFF", size=10),
        "Medium": Font(name=FONT, bold=True, color="FFFFFF", size=10),
        "Low": Font(name=FONT, size=10),
        "Info": Font(name=FONT, size=10),
    }

    wb = Workbook()

    def add_sheet(title, headers, rows, widths, cell_style=None, freeze="A2"):
        ws = wb.create_sheet(title)
        ws.append(headers)
        for c in range(1, len(headers) + 1):
            cell = ws.cell(row=1, column=c)
            cell.font = hdr_font
            cell.fill = hdr_fill
            cell.alignment = Alignment(vertical="center", horizontal="left", wrap_text=True)
            cell.border = border
        for r, row in enumerate(rows, start=2):
            for c, val in enumerate(row, start=1):
                cell = ws.cell(row=r, column=c, value=_text(val))
                _guard_formula(cell)
                cell.font = base_font
                cell.alignment = Alignment(vertical="top", wrap_text=False)
                cell.border = border
                if cell_style:
                    cell_style(ws, r, c, headers, row)
        for i, w in enumerate(widths, start=1):
            ws.column_dimensions[get_column_letter(i)].width = w
        ws.freeze_panes = freeze
        if rows:
            ws.auto_filter.ref = f"A1:{get_column_letter(len(headers))}{len(rows) + 1}"
        ws.sheet_view.showGridLines = False
        return ws

    # ---- Summary -----------------------------------------------------------
    sum_hdr = ["Host", "Hostname", "Primary IP", "Distro", "Kernel", "Arch",
               "Uptime", "Load (1/5/15m)", "Root Disk %", "Listening Ports",
               "Firewall", "SELinux/AppArmor", "Root SSH Login",
               "Password Auth", "Pending Updates", "Security Updates",
               "Reboot Req.", "Packages", "CIS Fail/Warn", "Findings (H/M/L)"]
    sum_rows = []
    for r in records:
        sev_counts = {"High": 0, "Medium": 0, "Low": 0, "Info": 0}
        for s, *_ in r["findings"]:
            sev_counts[s] = sev_counts.get(s, 0) + 1
        cis_fail = sum(1 for c in r["cis"] if c[2] == "FAIL")
        cis_warn = sum(1 for c in r["cis"] if c[2] == "WARN")
        mac = f"{r['mac'].get('selinux', 'n/a')}/{r['mac'].get('apparmor', 'n/a')}"
        sum_rows.append([
            r["host"], r["hostname"], (r["ips"][0] if r["ips"] else ""),
            r["distro"], r["kernel"], r["arch"], r["uptime"], r["load"],
            r["root_pct"], len(r["listening"]),
            FW_LABEL[r["fw_state"]], mac,
            r["ssh"].get("permitrootlogin", "?"),
            r["ssh"].get("passwordauthentication", "?"),
            (r["updates"].get("pending") if r["updates"].get("pending") is not None else ""),
            (r["updates"].get("security") if r["updates"].get("security") is not None else ""),
            r["reboot_required"], r["pkgcount"],
            f"{cis_fail}/{cis_warn}",
            f"{sev_counts['High']}/{sev_counts['Medium']}/{sev_counts['Low']}",
        ])

    def summary_style(ws, row, col, headers, rowvals):
        h = headers[col - 1]
        cell = ws.cell(row=row, column=col)
        if h == "Root Disk %":
            try:
                v = int(cell.value)
                if v >= 90:
                    cell.fill = sev_fill["High"]; cell.font = sev_font["High"]
                elif v >= 80:
                    cell.fill = sev_fill["Medium"]; cell.font = sev_font["Medium"]
            except (TypeError, ValueError):
                pass
        elif h == "Firewall" and cell.value in ("INACTIVE", "PARTIAL"):
            cell.fill = sev_fill["Medium"]; cell.font = sev_font["Medium"]
        elif h == "Root SSH Login" and str(cell.value).lower() == "yes":
            cell.fill = sev_fill["High"]; cell.font = sev_font["High"]
        elif h == "Password Auth" and str(cell.value).lower() == "yes":
            cell.fill = sev_fill["Medium"]; cell.font = sev_font["Medium"]
        elif h == "Security Updates":
            try:
                if int(cell.value) > 0:
                    cell.fill = sev_fill["High"]; cell.font = sev_font["High"]
            except (TypeError, ValueError):
                pass
        elif h == "Reboot Req." and cell.value == "yes":
            cell.fill = sev_fill["Medium"]; cell.font = sev_font["Medium"]
        elif h == "CIS Fail/Warn":
            try:
                fail = int(str(cell.value).split("/")[0])
                if fail > 0:
                    cell.fill = sev_fill["High"]; cell.font = sev_font["High"]
            except (TypeError, ValueError):
                pass

    add_sheet("Summary", sum_hdr, sum_rows,
              [22, 24, 15, 30, 20, 8, 16, 14, 11, 14, 12, 18, 15, 14, 14, 15, 11, 10, 13, 14],
              cell_style=summary_style)

    # ---- Findings ----------------------------------------------------------
    sev_order = {"High": 0, "Medium": 1, "Low": 2, "Info": 3}
    find_rows = []
    for r in records:
        for s, cat, finding, detail, rec_txt in r["findings"]:
            find_rows.append([r["host"], s, cat, finding, detail, rec_txt])
    find_rows.sort(key=lambda x: (x[0], sev_order.get(x[1], 9)))

    def findings_style(ws, row, col, headers, rowvals):
        if headers[col - 1] == "Severity":
            cell = ws.cell(row=row, column=col)
            sv = cell.value
            if sv in sev_fill:
                cell.fill = sev_fill[sv]; cell.font = sev_font[sv]

    add_sheet("Findings",
              ["Host", "Severity", "Category", "Finding", "Detail", "Recommendation"],
              find_rows, [22, 10, 14, 40, 40, 55], cell_style=findings_style)

    # ---- CIS Checks --------------------------------------------------------
    cis_fill = {
        "PASS": PatternFill("solid", fgColor=GREEN),
        "FAIL": PatternFill("solid", fgColor=RED),
        "WARN": PatternFill("solid", fgColor=ORANGE),
        "N/A": PatternFill("solid", fgColor=GREY),
    }
    cis_txtfont = {
        "PASS": Font(name=FONT, bold=True, color="FFFFFF", size=10),
        "FAIL": Font(name=FONT, bold=True, color="FFFFFF", size=10),
        "WARN": Font(name=FONT, bold=True, color="FFFFFF", size=10),
        "N/A": Font(name=FONT, size=10),
    }
    res_order = {"FAIL": 0, "WARN": 1, "N/A": 2, "PASS": 3}
    cis_rows = []
    for r in records:
        for cid, desc, result, detail in r["cis"]:
            cis_rows.append([r["host"], cid, desc, result, detail])
    cis_rows.sort(key=lambda x: (x[0], res_order.get(x[3], 9), x[1]))

    def cis_style(ws, row, col, headers, rowvals):
        if headers[col - 1] == "Result":
            cell = ws.cell(row=row, column=col)
            if cell.value in cis_fill:
                cell.fill = cis_fill[cell.value]
                cell.font = cis_txtfont[cell.value]
                cell.alignment = Alignment(horizontal="center", vertical="top")

    add_sheet("CIS Checks",
              ["Host", "Check ID", "Description", "Result", "Detail"],
              cis_rows, [22, 10, 52, 10, 46], cell_style=cis_style)

    # ---- Disk --------------------------------------------------------------
    disk_rows = []
    for r in records:
        for d in r["disk"]:
            disk_rows.append([r["host"], d["filesystem"], d["type"], d["size"],
                              d["used"], d["avail"], d["use_pct"], d["mount"]])

    def disk_style(ws, row, col, headers, rowvals):
        if headers[col - 1] == "Use%":
            cell = ws.cell(row=row, column=col)
            try:
                v = int(str(cell.value).rstrip("%"))
                if v >= 90:
                    cell.fill = sev_fill["High"]; cell.font = sev_font["High"]
                elif v >= 80:
                    cell.fill = sev_fill["Medium"]; cell.font = sev_font["Medium"]
            except (TypeError, ValueError):
                pass

    add_sheet("Disk",
              ["Host", "Filesystem", "Type", "Size", "Used", "Avail", "Use%", "Mount"],
              disk_rows, [22, 26, 10, 10, 10, 10, 8, 26], cell_style=disk_style)

    # ---- Listening ports ---------------------------------------------------
    port_rows = []
    for r in records:
        for p in r["listening"]:
            port_rows.append([r["host"], p["proto"], p["local"], p["process"]])
    add_sheet("Listening Ports",
              ["Host", "Proto", "Local Address:Port", "Process"],
              port_rows, [22, 8, 30, 40])

    # ---- Services ----------------------------------------------------------
    svc_rows = [[r["host"], s] for r in records for s in r["services"]]
    add_sheet("Services", ["Host", "Running Service"], svc_rows, [22, 50])

    # ---- Software versions -------------------------------------------------
    sw_rows = [[r["host"], n, v] for r in records for n, v in r["software"]]
    add_sheet("Software Versions", ["Host", "Software", "Version"],
              sw_rows, [22, 18, 70])

    # ---- Installed packages (full inventory) -------------------------------
    if getattr(args, "packages", True):
        pkg_rows = [[r["host"], n, v] for r in records for n, v in r["packages"]]
        if pkg_rows:
            add_sheet("Installed Packages", ["Host", "Package", "Version"],
                      pkg_rows, [22, 34, 34])

    # ---- Users & Auth ------------------------------------------------------
    user_rows = []
    for r in records:
        for u in r["users"]:
            if u["login_capable"] == "yes" or u["uid0"] or u["sudo"]:
                user_rows.append([r["host"], u["user"], u["uid"], u["gid"],
                                  u["shell"], u["login_capable"], u["uid0"],
                                  u["sudo"], u["password"]])

    def user_style(ws, row, col, headers, rowvals):
        cell = ws.cell(row=row, column=col)
        h = headers[col - 1]
        if h == "UID0" and cell.value == "YES":
            cell.fill = sev_fill["High"]; cell.font = sev_font["High"]
        elif h == "Password" and cell.value == "EMPTY":
            cell.fill = sev_fill["High"]; cell.font = sev_font["High"]

    add_sheet("Users & Auth",
              ["Host", "User", "UID", "GID", "Shell", "Login", "UID0", "Sudo", "Password"],
              user_rows, [22, 18, 8, 8, 22, 8, 8, 8, 12], cell_style=user_style)

    # ---- Deep scan ---------------------------------------------------------
    if args.deep:
        note = {"#incomplete": "(scan did not finish, the list is not complete)"}
        deep_rows = [[r["host"], kind,
                      f"({x[6:]} more, not listed)" if x.startswith("#more ") else note.get(x, x)]
                     for r in records for kind, x in r["deep"]]
        add_sheet("Deep Scan", ["Host", "Type", "Path"], deep_rows, [22, 16, 90])

    # ---- SSH config --------------------------------------------------------
    ssh_keys = ["permitrootlogin", "passwordauthentication", "pubkeyauthentication",
                "kbdinteractiveauthentication", "permitemptypasswords", "x11forwarding",
                "maxauthtries", "clientaliveinterval", "logingracetime", "allowtcpforwarding"]
    ssh_hdr = ["Host"] + [k for k in ssh_keys]
    ssh_rows = [[r["host"]] + [r["ssh"].get(k, "") for k in ssh_keys] for r in records]
    add_sheet("SSH Config", ssh_hdr, ssh_rows,
              [22] + [20] * len(ssh_keys))

    # ---- Per-host detail tabs ---------------------------------------------
    if getattr(args, "host_tabs", True):
        used_names = set()

        def safe_sheet_name(name):
            clean = re.sub(r"[\[\]\:\*\?\/\\]", "-", _text(name))[:31].strip("'")
            base, i = clean, 1
            while clean.lower() in used_names or not clean:
                suffix = f"~{i}"
                clean = (base[:31 - len(suffix)] + suffix)
                i += 1
            used_names.add(clean.lower())
            return clean

        sec_font = Font(name=FONT, bold=True, color="FFFFFF", size=10)
        sec_fill = PatternFill("solid", fgColor="1F3864")
        key_font = Font(name=FONT, bold=True, size=10)
        val_font = Font(name=FONT, size=10)

        for r in records:
            ws = wb.create_sheet(safe_sheet_name(r["hostname"] or r["host"]))
            ws.sheet_view.showGridLines = False
            ws.column_dimensions["A"].width = 26
            ws.column_dimensions["B"].width = 90
            row = [1]

            def title(txt):
                c = ws.cell(row=row[0], column=1, value=_text(txt))
                _guard_formula(c)
                c.font = Font(name=FONT, bold=True, size=14, color="1F3864")
                row[0] += 1

            def section(txt):
                row[0] += 1
                for col in (1, 2):
                    cc = ws.cell(row=row[0], column=col, value=txt if col == 1 else "")
                    cc.font = sec_font
                    cc.fill = sec_fill
                row[0] += 1

            def kv(k, v, fill=None, fillfont=None):
                a = ws.cell(row=row[0], column=1, value=_text(k))
                b = ws.cell(row=row[0], column=2, value=_text(v))
                _guard_formula(a)
                _guard_formula(b)
                a.font = key_font
                b.font = fillfont or val_font
                b.alignment = Alignment(wrap_text=True, vertical="top")
                if fill:
                    b.fill = fill
                row[0] += 1

            title(f"{r['hostname']}  ({r['host']})")
            section("System")
            kv("Distro", r["distro"])
            kv("Kernel / Arch", f"{r['kernel']}  {r['arch']}")
            kv("Uptime", r["uptime"])
            kv("Load (1/5/15m)", r["load"])
            kv("Installed packages", r["pkgcount"])
            kv("Reboot required", r["reboot_required"],
               fill=(sev_fill["Medium"] if r["reboot_required"] == "yes" else None),
               fillfont=(sev_font["Medium"] if r["reboot_required"] == "yes" else None))

            section("Network")
            kv("IP addresses", ", ".join(r["ips"]) or "-")
            for p in r["listening"]:
                kv(f"Listening {p['proto']}", f"{p['local']}  ->  {p['process'] or '?'}")

            section("Disk")
            for d in r["disk"]:
                try:
                    pct = int(d["use_pct"].rstrip("%"))
                except ValueError:
                    pct = 0
                fill = sev_fill["High"] if pct >= 90 else (sev_fill["Medium"] if pct >= 80 else None)
                ff = sev_font["High"] if pct >= 90 else (sev_font["Medium"] if pct >= 80 else None)
                kv(f"{d['mount']} ({d['type']})",
                   f"{d['used']}/{d['size']} used ({d['use_pct']}), {d['avail']} free",
                   fill=fill, fillfont=ff)

            section("Security posture")
            fw = FW_LABEL[r["fw_state"]]
            alarm = r["fw_state"] in ("inactive", "partial")
            kv("Firewall", fw,
               fill=(sev_fill["Medium"] if alarm else None),
               fillfont=(sev_font["Medium"] if alarm else None))
            kv("SELinux / AppArmor",
               f"{r['mac'].get('selinux', 'n/a')} / {r['mac'].get('apparmor', 'n/a')}")
            kv("SSH PermitRootLogin", r["ssh"].get("permitrootlogin", "?"))
            kv("SSH PasswordAuth", r["ssh"].get("passwordauthentication", "?"))
            kv("Pending / security updates",
               f"{_known(r['updates'].get('pending'))} / {_known(r['updates'].get('security'))}")
            cis_fail_n = sum(1 for c in r["cis"] if c[2] == "FAIL")
            cis_warn_n = sum(1 for c in r["cis"] if c[2] == "WARN")
            cis_pass_n = sum(1 for c in r["cis"] if c[2] == "PASS")
            kv("CIS pass / fail / warn", f"{cis_pass_n} / {cis_fail_n} / {cis_warn_n}",
               fill=(sev_fill["High"] if cis_fail_n else None),
               fillfont=(sev_font["High"] if cis_fail_n else None))

            section("Accounts (login-capable / privileged)")
            for u in r["users"]:
                if u["login_capable"] == "yes" or u["uid0"] or u["sudo"]:
                    tags = []
                    if u["uid0"]:
                        tags.append("UID0")
                    if u["sudo"]:
                        tags.append("sudo")
                    tags.append(f"pw:{u['password']}")
                    kv(u["user"], f"uid={u['uid']} shell={u['shell']}  [{', '.join(tags)}]")

            section("Top findings")
            hi = [f for f in r["findings"] if f[0] in ("High", "Medium")]
            if not hi:
                kv("-", "No high/medium findings")
            for s, cat, finding, detail, rec_txt in hi:
                kv(s, f"[{cat}] {finding}: {rec_txt}",
                   fill=sev_fill.get(s), fillfont=sev_font.get(s))

            ws.freeze_panes = "A2"

    # ---- Errors ------------------------------------------------------------
    if errors:
        add_sheet("Errors", ["Host", "Error"], errors, [28, 90])

    # ---- Cover / metadata --------------------------------------------------
    cover = wb.active
    cover.title = "About"
    cover.sheet_view.showGridLines = False
    meta = [
        ("Linux Fleet Audit Report", ""),
        ("Generated", datetime.now().strftime("%Y-%m-%d %H:%M:%S")),
        ("Script build", BUILD),
        ("Hosts audited", str(len(records))),
        ("Hosts failed", str(len(errors) - sum(1 for r in records if r["error"]))),
        ("Hosts audited only in part", str(sum(1 for r in records if r["error"]))),
        ("Total findings", str(sum(len(r["findings"]) for r in records))),
        ("Total CIS FAILs", str(sum(1 for r in records for c in r["cis"] if c[2] == "FAIL"))),
        ("Escalation", args.escalate),
        ("Deep scan (SUID/world-writable)", "yes" if args.deep else "no"),
        ("Full package inventory", "yes" if getattr(args, "packages", True) else "no"),
        ("Per-host detail tabs", "yes" if getattr(args, "host_tabs", True) else "no"),
        ("", ""),
        ("Sheet guide", ""),
        ("Summary", "One row per host with key facts and colour-coded risk cells"),
        ("Findings", "Prioritised hardening findings with severity and recommendations"),
        ("CIS Checks", "CIS-style PASS/FAIL/WARN benchmark checks per host"),
        ("Disk / Listening Ports / Services / Software Versions", "Raw inventory detail"),
        ("Installed Packages", "Full installed-package inventory per host"),
        ("Users & Auth / SSH Config", "Account and SSH hardening detail"),
        ("<hostname> tabs", "One detail tab per host (system, network, disk, posture)"),
        ("Errors", "Hosts that could not be reached, or were audited only in part"),
        ("", ""),
        ("Note", "Update counts reflect the package cache as-is (no repo refresh was run)."),
        ("Note", "CIS checks are heuristic, benchmark-style; not a certified CIS-CAT scan."),
    ]
    cover["A1"].font = Font(name=FONT, bold=True, size=16, color="1F3864")
    for i, (k, v) in enumerate(meta, start=1):
        a = cover.cell(row=i, column=1, value=k)
        b = cover.cell(row=i, column=2, value=v)
        if i == 1:
            continue
        a.font = Font(name=FONT, bold=True, size=10)
        b.font = Font(name=FONT, size=10)
    cover.column_dimensions["A"].width = 44
    cover.column_dimensions["B"].width = 70
    wb.move_sheet("About", -(len(wb.sheetnames) - 1))

    # Final safety sweep: no cell may be saved as a formula. Any value openpyxl
    # typed as a formula (string starting with '=') is forced back to text. This
    # guarantees Excel never emits a "Removed Records: Formula" repair warning and
    # neutralises spreadsheet formula injection from untrusted host data.
    swept = 0
    for ws in wb.worksheets:
        for row in ws.iter_rows():
            for cell in row:
                if cell.data_type == "f":
                    cell.data_type = "s"
                    swept += 1
    if swept:
        say(f"  (formula-safety sweep neutralised {swept} cell(s))")

    make_private(args.output)
    wb.save(args.output)


def make_private(path):
    """Create `path` for the owner only, or take the others' rights away: the
    outputs list weaknesses. Devices such as /dev/stdout are left alone."""
    fd = os.open(path, os.O_CREAT | os.O_WRONLY, 0o600)
    try:
        if stat.S_ISREG(os.fstat(fd).st_mode):
            os.fchmod(fd, 0o600)
    finally:
        os.close(fd)


def _positive(v):
    n = int(v)
    if n < 1:
        raise argparse.ArgumentTypeError("must be 1 or more")
    return n


# ----------------------------------------------------------------------------
# Main
# ----------------------------------------------------------------------------
def main(argv=None):
    ap = argparse.ArgumentParser(
        allow_abbrev=False,
        description="SSH Linux fleet inventory & hardening baseline -> Excel.")
    ap.add_argument("-H", "--hosts", required=True, help="text file, one host per line")
    ap.add_argument("-o", "--output", default="linux_audit.xlsx", help="output .xlsx path")
    ap.add_argument("--active-out", default="active_hosts.txt", metavar="PATH",
                    help="write reachable hosts to this file (default: active_hosts.txt; "
                         "pass '' to disable)")
    ap.add_argument("--plan-out", default=None, metavar="PATH",
                    help="also write a machine-readable remediation plan (JSON) for a "
                         "downstream hardening/patching tool, e.g. --plan-out plan.json")
    ap.add_argument("-u", "--user", default=None, help="default SSH user (overridable per-line)")
    ap.add_argument("-p", "--port", default=None, help="default SSH port")
    ap.add_argument("-i", "--identity", default=None, help="SSH private key file")
    ap.add_argument("--escalate", choices=["none", "sudo"], default="sudo",
                    help="privilege escalation method (default: sudo)")
    ap.add_argument("--ask-sudo-pass", action="store_true",
                    help="prompt once for a sudo password (fed via sudo -S)")
    ap.add_argument("--sudo-pass-same-as-ssh", action="store_true",
                    help="reuse the SSH login password for sudo (no second prompt)")
    ap.add_argument("--ask-ssh-pass", action="store_true",
                    help="use password SSH login via sshpass (prompt once)")
    ap.add_argument("--ssh-pass-env", default=None, metavar="VAR",
                    help="read the SSH login password from this env var instead of prompting")
    ap.add_argument("--ssh-opt", action="append",
                    help="extra ssh -o option, repeatable (e.g. --ssh-opt ProxyJump=bastion)")
    ap.add_argument("--host-key-checking", default=None, metavar="VAL",
                    help="StrictHostKeyChecking value (default: what your ssh config "
                         "says, else accept-new)")
    ap.add_argument("--connect-timeout", type=_positive, default=10, help="SSH connect timeout (s)")
    ap.add_argument("--cmd-timeout", type=_positive, default=120, help="per-host command timeout (s)")
    ap.add_argument("--workers", type=_positive, default=8, help="parallel hosts (default: 8)")
    ap.add_argument("--deep", action="store_true",
                    help="also list SUID/SGID and world-writable files (slower; adds "
                         f"{DEEP_EXTRA_TIMEOUT} s to --cmd-timeout)")
    ap.add_argument("--packages", action=argparse.BooleanOptionalAction, default=True,
                    help="collect full installed-package inventory (default: on)")
    ap.add_argument("--host-tabs", action=argparse.BooleanOptionalAction, default=True,
                    help="add one detail tab per host (default: on)")
    args = ap.parse_args(argv)

    try:
        import openpyxl  # noqa: F401
    except ImportError:
        sys.exit("Missing dependency: pip install openpyxl")

    try:
        listed = parse_hosts(args.hosts)
    except (OSError, UnicodeDecodeError) as exc:
        ap.error(f"cannot read the host list: {exc}")
    hosts, seen = [], set()
    for h in listed:                    # one entry per host, also in the plan
        if host_label(h) in seen:
            say(f"note: {host_label(h)} is in the host list twice, used once")
        else:
            seen.add(host_label(h))
            hosts.append(h)
    if not hosts:
        ap.error("no hosts found in " + args.hosts)

    # SSH password login (via sshpass)
    ssh_pass = None
    if args.ssh_pass_env:
        ssh_pass = os.environ.get(args.ssh_pass_env)
        if ssh_pass is None:
            ap.error(f"Env var {args.ssh_pass_env} is not set")
    elif args.ask_ssh_pass:
        ssh_pass = getpass.getpass("SSH login password (reused for all hosts): ")
    if ssh_pass is not None:
        import shutil
        if not shutil.which("sshpass"):
            ap.error("Password SSH login needs 'sshpass'. Install it "
                     "(apt install sshpass / dnf install sshpass) or use key-based auth.")

    sudo_pass = None
    if args.escalate == "sudo":
        if args.sudo_pass_same_as_ssh:
            if ssh_pass is None:
                ap.error("--sudo-pass-same-as-ssh requires --ask-ssh-pass or --ssh-pass-env")
            sudo_pass = ssh_pass
        elif args.ask_sudo_pass:
            sudo_pass = getpass.getpass("sudo password (reused for all hosts): ")

    if ssh_pass is not None and (args.host_key_checking or "").lower() in ("no", "off", "false"):
        say("WARNING: host keys are not checked and a password is sent. Whoever answers "
            "in place of a host gets the password.")

    say(f"Auditing {len(hosts)} host(s) with {args.workers} worker(s)...  [build {BUILD}]")

    records, errors = [], []

    def work(h):
        token = secrets.token_hex(8)
        raw, err = collect_host(h, args, token, sudo_pass, ssh_pass)
        return host_label(h), token, raw, err

    with cf.ThreadPoolExecutor(max_workers=args.workers) as ex:
        for label, token, raw, err in ex.map(work, hosts):
            rec = None
            if raw:
                try:
                    rec = build_record(label, raw, token, err)
                except Exception as exc:  # noqa: BLE001 - one host must not cost the rest
                    err = f"unusable answer: {type(exc).__name__}: {exc}"
            if rec is None:
                say(f"  [FAIL] {label}: {err}")
                errors.append([label, err])
                continue
            records.append(rec)
            if err:
                say(f"  [PART] {label}: {err}")
                errors.append([label, "audited only in part: " + err])
            else:
                say(f"  [ OK ] {label}")

    records.sort(key=lambda r: r["host"])
    if not records:
        say("No hosts succeeded; writing errors-only report.")
    part = sum(1 for r in records if r["error"])
    failed = len(errors) - part

    try:
        make_workbook(records, errors, args)
        say(f"\nWrote {args.output}  ({len(records) - part} ok, {part} in part, {failed} failed)")

        if args.active_out and os.path.realpath(args.active_out) == os.path.realpath(args.hosts):
            say(f"{args.active_out} is the host list of this run and was left as it is; "
                "use --active-out for another name")
        elif args.active_out and not records:
            say(f"{args.active_out} was not written: no host answered")
        elif args.active_out:
            write_active_file(records, errors, args.active_out)
            say(f"Wrote {args.active_out}  ({len(records)} active host(s))")

        if args.plan_out:
            sm = write_plan(records, errors, args, args.plan_out)["summary"]
            say(f"Wrote {args.plan_out}  ({sm['remediation_items']} remediation item(s): "
                f"{sm['auto_applicable']} auto-applicable, {sm['needs_human']} need a human)")
    except OSError as exc:
        say(f"error: {exc}")
        return EXIT_USAGE
    return EXIT_INCOMPLETE if errors else EXIT_OK


def os_family(rec):
    """Coarse family for the downstream executor: debian | rhel | suse | unknown."""
    d = (rec.get("distro") or "").lower()
    mgr = (rec.get("updates") or {}).get("mgr") or ""
    if mgr == "apt" or any(k in d for k in ("debian", "ubuntu", "mint", "raspbian")):
        return "debian"
    if mgr in ("dnf", "yum") or any(k in d for k in
                                    ("red hat", "rhel", "centos", "rocky", "alma", "fedora", "oracle")):
        return "rhel"
    if "suse" in d or mgr == "zypper":
        return "suse"
    return "unknown"


def build_plan(records, errors, args):
    """Build the machine-readable remediation plan (--plan-out).

    Deliberately decoupled from the Excel writer: the workbook is prose for
    humans, this is structured data for a machine. Both derive from the same
    parsed records, and CIS pass/fail remains the single source of truth for
    whether an item is included.
    """
    hosts = []
    for r in records:
        items = []
        for cid, title, result, detail in r["cis"]:
            if result not in ("FAIL", "WARN"):
                continue
            spec = REMEDIATION.get(cid)
            if not spec:
                continue
            try:
                obs = spec["observed"](r)
            except Exception:  # noqa: BLE001 - never let the exporter die on odd data
                obs = None

            action = dict(spec["action"])
            # '@observed' is a late-bound placeholder: the package list to remove
            # is whatever this host actually has.
            if action.get("packages") == "@observed":
                action["packages"] = [p for p in (obs or "").split(",") if p]
            # sshd before 8.7 knows the setting only by its old name
            if (action.get("directive") == "KbdInteractiveAuthentication"
                    and "kbdinteractiveauthentication" not in r["ssh"]):
                action["directive"] = "ChallengeResponseAuthentication"

            items.append({
                "check_id": cid,
                "key": spec["key"],
                "title": title,
                "result": result,
                "observed": obs,
                "expected": spec["expected"],
                "detail": detail,
                "action": action,
                "restart": spec.get("restart", []),
                "disruptive": bool(spec.get("disruptive")),
                "requires_reboot": bool(spec.get("reboot")),
                "caution": spec.get("caution"),
            })

        auto = [i for i in items if not i["disruptive"]]
        hosts.append({
            "host": r["host"],
            "hostname": r["hostname"],
            "reachable": True,
            "complete": not r["error"],
            "facts": {
                "distro": r["distro"],
                "os_family": os_family(r),
                "kernel": r["kernel"],
                "arch": r["arch"],
                "package_manager": r["updates"].get("mgr") or None,
                "ips": r["ips"],
                "uptime": r["uptime"],
                "reboot_required": r["reboot_required"] == "yes",
                "selinux": r["mac"].get("selinux"),
                "apparmor": r["mac"].get("apparmor"),
                "firewall_active": bool(r["fw_active"]),
                "firewall_state": r["fw_state"],
                "package_count": r["pkgcount"] or None,
                "updates_pending": r["updates"].get("pending"),
                "updates_security": r["updates"].get("security"),
            },
            "counts": {
                "cis_pass": sum(1 for c in r["cis"] if c[2] == "PASS"),
                "cis_fail": sum(1 for c in r["cis"] if c[2] == "FAIL"),
                "cis_warn": sum(1 for c in r["cis"] if c[2] == "WARN"),
                "findings_high": sum(1 for f in r["findings"] if f[0] == "High"),
                "findings_medium": sum(1 for f in r["findings"] if f[0] == "Medium"),
                "findings_low": sum(1 for f in r["findings"] if f[0] == "Low"),
                "remediation_items": len(items),
                "auto_applicable": len(auto),
                "needs_human": len(items) - len(auto),
            },
            "remediation": items,
            "findings": [
                {"severity": s.lower(), "category": cat, "finding": fi,
                 "detail": de, "recommendation": rc}
                for s, cat, fi, de, rc in r["findings"]
            ],
        })

    whole = {r["host"] for r in records}
    return {
        "schema": PLAN_SCHEMA,
        "schema_version": PLAN_SCHEMA_VERSION,
        "generated": datetime.now().astimezone().isoformat(timespec="seconds"),
        "generator": {"tool": "linux-audit", "version": __version__, "build": BUILD},
        "notes": [
            "CIS checks are heuristic, benchmark-style checks derived from collected "
            "data. This is a hardening baseline, not a certified CIS-CAT scan.",
            "Update counts reflect each host's existing package cache; no repository "
            "refresh was performed during the audit.",
            "Items with disruptive=true can drop connectivity or break workloads. An "
            "unattended run must skip them unless a human has explicitly opted in.",
            "observed/expected describe state at audit time. Re-verify before applying; "
            "the host may have changed.",
            "A host with complete=false was audited only in part: checks without data "
            "are N/A and produce no item.",
        ],
        "summary": {
            "hosts_total": len(records) + sum(1 for h, _ in errors if h not in whole),
            "hosts_ok": len(records),
            "hosts_failed": sum(1 for h, _ in errors if h not in whole),
            "hosts_partial": sum(1 for r in records if r["error"]),
            "remediation_items": sum(h["counts"]["remediation_items"] for h in hosts),
            "auto_applicable": sum(h["counts"]["auto_applicable"] for h in hosts),
            "needs_human": sum(h["counts"]["needs_human"] for h in hosts),
        },
        "hosts": hosts,
        "unreachable": [{"host": h, "error": e} for h, e in errors if h not in whole],
    }


def write_plan(records, errors, args, path):
    plan = build_plan(records, errors, args)
    make_private(path)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(plan, fh, indent=2, ensure_ascii=False, sort_keys=False)
        fh.write("\n")
    return plan


def write_active_file(records, errors, path):
    """Write reachable hosts as a reusable hosts file (comments are ignored on
    re-read, so each line stays valid input for a later run)."""
    stamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    down = len(errors) - sum(1 for r in records if r["error"])
    make_private(path)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(f"# Active hosts as of {stamp}: "
                 f"{len(records)} reachable, {down} unreachable\n")
        fh.write("# Host token is first; trailing '# ...' is just annotation.\n")
        for r in records:
            ip = r["ips"][0] if r["ips"] else "?"
            note = "".join(c if c.isprintable() else "?" for c in f"{ip}  {r['distro']}".strip())
            fh.write(f"{r['host']:<32}# {note}\n")


if __name__ == "__main__":
    sys.exit(main())
