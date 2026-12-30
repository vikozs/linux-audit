"""Unit tests for linux_audit. Deterministic; no network or SSH required."""
import json
import os
import stat
import subprocess
import sys
import zipfile
import types
import tempfile

import pytest

import linux_audit as la


RHEL = """@@SECTION hostname
db01.corp.internal
@@SECTION os_release
PRETTY_NAME="Red Hat Enterprise Linux 9.3 (Plow)"
@@SECTION kernel
Linux 5.14.0-362.el9.x86_64
x86_64
@@SECTION uptime
up 5 days
0.10 0.05 0.01 1/200 1234
@@SECTION ipaddr
2: ens192 inet 172.16.4.20/22
@@SECTION disk
/dev/mapper/rhel-root xfs 50G 21G 29G 42% /
/dev/mapper/rhel-var xfs 30G 27G 3G 91% /var
@@SECTION listening
tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=1,fd=3))
@@SECTION ssh_effective
permitrootlogin no
passwordauthentication no
permitemptypasswords no
maxauthtries 3
x11forwarding no
clientaliveinterval 300
logingracetime 60
@@SECTION selinux
selinux:Enforcing
apparmor:absent
@@SECTION firewall
firewalld:running
@@SECTION updates
mgr:dnf
pending:0
security:0
@@SECTION reboot_required
no
@@SECTION sysctl
kernel.randomize_va_space=2
net.ipv4.ip_forward=0
net.ipv4.tcp_syncookies=1
net.ipv4.conf.all.rp_filter=1
net.ipv4.conf.all.accept_redirects=0
@@SECTION uid0
root
@@SECTION logindefs
PASS_MAX_DAYS\t90
PASS_MIN_DAYS\t7
PASS_WARN_AGE\t7
@@SECTION timesync
NTP=yes
NTPSynchronized=yes
@@SECTION file_perms
/etc/ssh/sshd_config 600 root root
/etc/passwd 644 root root
/etc/shadow 000 root root
/etc/group 644 root root
/etc/gshadow 000 root root
@@SECTION packages
bash\t5.1.8-6.el9
openssl\t3.0.7-2.el9
@@END
"""


def test_version_and_build():
    assert la.__version__
    assert la.BUILD


def test_parse_hosts(tmp_path):
    p = tmp_path / "hosts.txt"
    p.write_text("# comment\n\nweb01.example.com\nadmin@db01:2222   # inline\n")
    hosts = la.parse_hosts(str(p))
    assert len(hosts) == 2
    assert hosts[0]["target"] == "web01.example.com"
    assert hosts[1]["user"] == "admin" and hosts[1]["port"] == "2222"


def test_split_sections():
    sec = la.split_sections(RHEL)
    assert "hostname" in sec and "disk" in sec
    assert sec["hostname"][0] == "db01.corp.internal"


def test_parse_ipaddr_strips_cidr_and_loopback():
    ips = la.parse_ipaddr(["2: lo inet 127.0.0.1/8", "2: ens192 inet 172.16.4.20/22"])
    assert ips == ["172.16.4.20"]


def test_parse_disk():
    rows = la.parse_disk(["/dev/sda1 ext4 40G 37G 1.2G 97% /"])
    assert rows[0]["mount"] == "/" and rows[0]["use_pct"] == "97%"


def test_build_record_core_fields():
    rec = la.build_record("db01", RHEL)
    assert rec["distro"].startswith("Red Hat")
    assert rec["arch"] == "x86_64"
    assert "172.16.4.20" in rec["ips"]
    assert rec["root_pct"] == 42


def test_findings_flag_full_disk():
    rec = la.build_record("db01", RHEL)
    cats = [f[1] for f in rec["findings"]]
    # /var is 91% -> a High disk finding must exist
    assert any(f[0] == "High" and f[1] == "Disk" for f in rec["findings"]), cats


def test_cis_hardened_host_passes_key_checks():
    rec = la.build_record("db01", RHEL)
    results = {cid: res for cid, _desc, res, _det in rec["cis"]}
    assert results["5.2.1"] == "PASS"      # root login disabled
    assert results["1.5.1"] == "PASS"      # ASLR
    assert results["3.5.1"] == "PASS"      # firewall active
    assert results["6.2.1"] == "PASS"      # single UID 0


def test_guard_formula_forces_text():
    from openpyxl import Workbook
    wb = Workbook()
    c = wb.active.cell(row=1, column=1, value="=2")
    la._guard_formula(c)
    assert c.data_type == "s"


def test_workbook_has_no_formula_cells():
    rec = la.build_record("db01", RHEL)
    args = types.SimpleNamespace(escalate="sudo", deep=False,
                                 packages=True, host_tabs=True)
    with tempfile.TemporaryDirectory() as d:
        out = os.path.join(d, "out.xlsx")
        args.output = out
        la.make_workbook([rec], [], args)
        z = zipfile.ZipFile(out)
        offenders = [n for n in z.namelist()
                     if n.startswith("xl/worksheets/") and n.endswith(".xml")
                     and b"<f>" in z.read(n)]
    assert offenders == [], offenders


# ── regression: firewall substring bug (v1.0.0) ─────────────────────────────
# 'inactive' contains 'active' and 'not running' contains 'running'. A naive
# substring test reported firewall-less hosts as protected: a false PASS.

def fw(*lines):
    return la.parse_firewall(list(lines) + ["checked:yes"])[0]


def test_firewall_inactive_is_not_active():
    assert fw("ufw:Status: inactive", "iptables:open") == "inactive"
    assert fw("firewalld:not running") == "inactive"
    assert fw() == "inactive"


def test_firewall_active_states_detected():
    assert fw("ufw:Status: active") == "active"
    assert fw("firewalld:running") == "active"
    assert fw("nftables:deny") == "active"
    assert fw("ufw:Status: inactive", "iptables:deny") == "active"


def test_firewall_without_data_is_unknown():
    assert la.parse_firewall([])[0] == "unknown"
    assert fw("ufw:", "iptables:error") == "unknown"
    assert fw("iptables:rules") == "partial"


# ── remediation plan (--plan-out) ───────────────────────────────────────────

def _plan_for(raw, host="h1"):
    rec = la.build_record(host, raw)
    args = types.SimpleNamespace(output="x.xlsx", escalate="sudo", deep=False,
                                 packages=True, host_tabs=True, plan_out="p.json")
    return la.build_plan([rec], [], args), rec


def test_plan_schema_and_shape():
    plan, _ = _plan_for(RHEL)
    assert plan["schema"] == la.PLAN_SCHEMA
    assert plan["schema_version"] == la.PLAN_SCHEMA_VERSION
    assert plan["generator"]["version"] == la.__version__
    assert set(["summary", "hosts", "unreachable", "notes"]).issubset(plan)


def test_plan_hardened_host_has_no_remediation():
    plan, _ = _plan_for(RHEL)
    h = plan["hosts"][0]
    assert h["counts"]["cis_fail"] == 0
    assert h["remediation"] == []


def test_plan_os_family_detection():
    plan, _ = _plan_for(RHEL)
    assert plan["hosts"][0]["facts"]["os_family"] == "rhel"


def test_plan_is_json_serialisable():
    import json as _json
    plan, _ = _plan_for(RHEL)
    s = _json.dumps(plan)          # must not raise: no lambdas/sets may leak in
    assert _json.loads(s)["schema"] == la.PLAN_SCHEMA


def test_every_remediation_entry_is_wellformed():
    """The table is the contract with the downstream tool: police its shape."""
    for cid, spec in la.REMEDIATION.items():
        assert callable(spec["observed"]), cid
        assert "type" in spec["action"], cid
        assert isinstance(spec.get("disruptive", False), bool), cid
        assert isinstance(spec.get("reboot", False), bool), cid
        assert isinstance(spec.get("restart", []), list), cid


def test_remediation_ids_match_real_checks():
    """Every id in REMEDIATION must be produced by derive_cis, or it is dead code
    that will silently never fire."""
    _, rec = _plan_for(RHEL)
    known = {c[0] for c in rec["cis"]}
    unknown = set(la.REMEDIATION) - known
    assert not unknown, "REMEDIATION ids not emitted by derive_cis: %s" % sorted(unknown)


def test_disruptive_items_are_flagged():
    """Safety-critical: these must never be auto-applied."""
    for cid in ("3.5.1", "5.2.2", "5.2.9", "1.10", "3.2.1", "2.3"):
        assert la.REMEDIATION[cid]["disruptive"] is True, cid
        assert la.REMEDIATION[cid]["caution"], "%s needs a caution note" % cid


# ── no data is never a PASS ─────────────────────────────────────────────────

def checks(raw):
    return {c[0]: c[2] for c in la.build_record("h", raw)["cis"]}


def with_section(name, body):
    """RHEL with one section replaced or added."""
    parts = RHEL.replace("@@END\n", "").split("@@SECTION ")
    kept = [p for p in parts if not p.startswith(name + "\n")]
    return "@@SECTION ".join(kept) + "@@SECTION %s\n%s\n@@END\n" % (name, body)


def test_missing_sections_give_no_pass():
    assert set(checks("@@SECTION hostname\nh\n").values()) == {"N/A"}
    # and no invented findings either
    assert la.build_record("h", "@@SECTION hostname\nh\n")["findings"] == []


@pytest.mark.parametrize("section,body,cid,want", [
    ("updates", "mgr:yum\npending:4", "1.9", "N/A"),
    ("updates", "mgr:dnf\npending:4\nsecurity:2", "1.9", "FAIL"),
    ("autoupdate", "unattended-upgrades:disabled", "1.8", "WARN"),
    ("autoupdate", "dnf-automatic:not-installing", "1.8", "WARN"),
    ("autoupdate", "dnf-automatic:enabled", "1.8", "PASS"),
    ("selinux", "selinux:Permissive\napparmor:absent", "1.6.1", "WARN"),
    ("selinux", "selinux:absent\napparmor:enabled", "1.6.1", "PASS"),
    ("firewall", "iptables:rules\nchecked:yes", "3.5.1", "WARN"),
    ("insecure_pkgs", "#checked", "2.3", "PASS"),
    ("insecure_pkgs", "telnet\n#checked", "2.3", "FAIL"),
    ("logindefs", "PASS_MAX_DAYS -1", "5.4.1", "FAIL"),
    ("ssh_effective", "logingracetime 0", "5.2.7", "FAIL"),
    ("ssh_effective", "port 22", "5.2.3", "N/A"),
    ("ssh_effective", "passwordauthentication no\nkbdinteractiveauthentication yes\nusepam yes",
     "5.2.9", "WARN"),
    ("ssh_effective", "challengeresponseauthentication no", "5.2.9", "PASS"),
    ("file_perms", "/etc/passwd 644 alice root", "6.1.2", "FAIL"),
    ("file_perms", "/etc/shadow 640 root users", "6.1.3", "FAIL"),
    ("file_perms", "/etc/shadow 640 root shadow", "6.1.3", "PASS"),
])
def test_check_results(section, body, cid, want):
    assert checks(with_section(section, body))[cid] == want


def test_file_mode_that_is_not_octal_is_ignored():
    assert "6.1.2" not in checks(with_section("file_perms", "/etc/passwd 999 root root"))


def test_empty_password_check():
    def res(users, status):
        raw = with_section("users", users).replace(
            "@@END", "@@SECTION passwd_status\n%s\n@@END" % status)
        return checks(raw)["6.2.2"]
    assert res("bob:1:1:/bin/sh", "bob PS 2024-01-01") == "PASS"
    assert res("bob:1:1:/bin/sh", "") == "N/A"              # no root, no state
    assert res("bob:1:1:", "bob NP 2024-01-01") == "FAIL"   # empty shell is /bin/sh
    assert res("bob:1:1:/sbin/nologin", "bob NP x") == "PASS"


def test_sshd_config_fallback_first_value_wins_and_match_is_not_global():
    d = la.parse_ssh_file(["@file", "MaxAuthTries 3", "Match User x", "X11Forwarding no",
                           "@file", "PasswordAuthentication yes  # why", "MaxAuthTries=9",
                           "Match all", "PasswordAuthentication no"])
    assert d == {"maxauthtries": "3", "passwordauthentication": "yes"}
    assert la._secs("2m") == 120 and la._secs("1h30m") == 5400 and la._secs("x") == "x"


def test_sudo_column_knows_rules_aliases_and_primary_group():
    users = la.parse_sudoers(
        ["User_Alias OPS = carol, dave", "OPS ALL =", "deploy ALL=", "%app host1, host2=",
         "#1005 ALL="],
        ["wheel:10:alice", "app:50:erin"],
        ["bob:1001:10:/bin/sh", "frank:1002:50:/bin/sh", "gina:1005:5:/bin/sh"])
    assert users == {"carol", "dave", "deploy", "alice", "bob", "erin", "frank", "gina"}


def test_netstat_process_name():
    rows = la.parse_listening(["tcp 0 0 0.0.0.0:22 0.0.0.0:* LISTEN 1234/sshd"])
    assert rows[0]["process"] == "sshd"


# ── what a hostile target can send ──────────────────────────────────────────

def test_sections_need_the_token_and_cannot_be_replaced():
    raw = ("@@SECTION t1 uid0\nroot\ntoor\n@@SECTION uid0\nroot\n"
           "@@SECTION t2 uid0\nroot\n@@SECTION t1 uid0\nroot\n@@END\n@@END t1\n")
    assert la.split_sections(raw, "t1")["uid0"][:2] == ["root", "toor"]
    assert la.is_complete(raw, "t1") and not la.is_complete(raw, "t9")
    assert not la.is_complete("@@SECTION t1 disk\n", "t1")


def test_plan_removes_only_packages_that_were_asked_for(capsys):
    plan, _ = _plan_for(with_section(
        "insecure_pkgs", "openssh-server\n--purge\ntelnet\n#checked"))
    item = [i for i in plan["hosts"][0]["remediation"] if i["check_id"] == "2.3"][0]
    assert item["action"]["packages"] == ["telnet"] and item["disruptive"]
    assert "ignored 2" in capsys.readouterr().err


def test_control_characters_do_not_break_the_report(tmp_path):
    raw = RHEL.replace("db01.corp.internal", "db\x1b[2J01").replace("sshd", "ss\x01hd")
    args = types.SimpleNamespace(escalate="sudo", deep=True, packages=True, host_tabs=True,
                                 output=str(tmp_path / "o.xlsx"))
    raw = raw.replace("@@END", "@@SECTION worldwritable\n/tmp/a\x07b\n#more 7\n@@END")
    la.make_workbook([la.build_record("db01", raw)], [["x", "bad \x1b[31m"]], args)
    from openpyxl import load_workbook
    wb = load_workbook(args.output)
    assert [r[2].value for r in wb["Deep Scan"].iter_rows(min_row=2)] == [
        "/tmp/a?b", "(7 more, not listed)"]


def test_output_limit():
    with pytest.raises(la.OutputTooBig):
        la.run_ssh(["cat", "/dev/zero"], b"", 20, limit=1 << 20)
    r = la.run_ssh(["sh", "-c", "cat; echo e >&2; exit 3"], b"x" * 300000, 20)
    assert (len(r.stdout), r.stderr, r.returncode) == (300000, b"e\n", 3)


# ── the whole tool; a stub ssh runs the real collector in bash ──────────────

STUBS = {
    "nft": "exit 1", "ufw": "echo Status: inactive", "iptables": "echo '-P INPUT ACCEPT'",
    "firewall-cmd": "echo not running", "getenforce": "echo Permissive",
    "sshd": 'if [ "$1" = -T ]; then echo permitrootlogin no; else echo "unknown option -- V" >&2;'
            " echo OpenSSH_8.7p1 >&2; exit 1; fi",
    "nginx": 'if [ "$1" = -v ]; then echo nginx version: nginx/1.24 >&2;'
             " else echo invalid option >&2; exit 1; fi",
    "df": "echo Filesystem Type Size Used Avail Use% Mounted on;"
          "echo /dev/loop0 squashfs 64M 64M 0 100% /snap/core/1;"
          "echo /dev/sda1 ext4 40G 10G 30G 25% /",
    "apt-get": 'case "$*" in *dist-upgrade*) echo "Inst linux-image-9 (9 Ubuntu:24.04/noble-security)";;'
               " esac",
    "dnf": "exit 1",
}


@pytest.fixture
def fleet(tmp_path, monkeypatch):
    bindir = tmp_path / "bin"
    bindir.mkdir()

    def stub(name, body):
        (bindir / name).write_text("#!/bin/bash\n" + body + "\n")
        (bindir / name).chmod(0o755)
    for name, body in STUBS.items():
        stub(name, body)
    stub("ssh", 'if [ "$1" = -G ]; then echo stricthostkeychecking ${SHK:-ask}; exit; fi\n'
                'echo "$*" >> "%s/calls"\n[ -f "%s/down" ] && { echo Warning: >&2; '
                'echo "x: No route to host" >&2; exit 255; }\n'
                'if [ -f "%s/cut" ]; then bash -c "${@: -1}" | sed "/ users$/,\\$d"; exit 255; fi\n'
                'exec bash -c "${@: -1}"' % ((tmp_path,) * 3))
    monkeypatch.setenv("PATH", "%s:%s" % (bindir, os.environ["PATH"]))
    monkeypatch.chdir(tmp_path)
    (tmp_path / "hosts").write_text("web01\nweb01\n")

    def run(*a):
        rc = la.main(["-H", "hosts", "--escalate", "none", "--plan-out", "p.json",
                      "--no-packages", *a])
        with open("p.json") as fh:
            run.plan = json.load(fh)
        return rc
    run.stub = stub
    return run


def items(run):
    return {i["check_id"]: i for i in run.plan["hosts"][0]["remediation"]}


def test_collector_end_to_end(fleet, tmp_path):
    assert fleet() == 0
    h, = run_hosts = fleet.plan["hosts"]        # listed twice, audited once
    assert len(run_hosts) == 1 and h["complete"]
    assert h["facts"]["updates_security"] == 1  # the held back kernel
    got = items(fleet)
    assert got["3.5.1"]["observed"].startswith("ufw:Status: inactive")
    assert got["1.6.1"]["result"] == "WARN"     # permissive
    assert not [f for f in h["findings"] if f["category"] == "Disk"]
    for name in ("p.json", "linux_audit.xlsx", "active_hosts.txt"):
        assert stat.S_IMODE(os.stat(name).st_mode) == 0o600
    from openpyxl import load_workbook
    sw = {r[1]: r[2] for r in load_workbook("linux_audit.xlsx")["Software Versions"].iter_rows(
        min_row=2, values_only=True)}
    assert sw["nginx"] == "nginx version: nginx/1.24" and sw["sshd"] == "OpenSSH_8.7p1"
    assert "StrictHostKeyChecking=accept-new" in (tmp_path / "calls").read_text()


@pytest.mark.parametrize("tool,out,want", [
    # Docker only: many lines, but input is open
    ("iptables", "-P INPUT ACCEPT\n-A INPUT -i docker0 -j ACCEPT", "inactive"),
    ("iptables", "-P INPUT ACCEPT\n-A INPUT -s 10.0.0.1/32 -j DROP", "partial"),
    ("iptables", "-P INPUT DROP", "active"),
    ("iptables", '-P INPUT ACCEPT\n-A INPUT -m comment --comment "the rest" -j REJECT '
                 "--reject-with icmp-host-prohibited", "active"),
    ("nft", "table ip filter {\n chain INPUT {\n type filter hook input priority 0; policy accept;"
            "\n }\n chain FORWARD {\n type filter hook forward priority 0; policy drop;\n }\n}",
     "inactive"),
    ("nft", "table inet f {\n chain input {\n type filter hook input priority 0; policy drop;\n }\n}",
     "active"),
    ("nft", "table inet f {\n chain input {\n type filter hook input priority 0; policy accept;\n"
            "  tcp dport 22 accept\n  counter packets 3 bytes 9 reject with icmpx admin-prohibited\n }\n}",
     "active"),
    ("nft", "table inet f {\n chain input {\n type filter hook input priority 0; policy accept;\n"
            "  ct state invalid drop\n }\n}", "partial"),
])
def test_firewall_is_judged_by_the_input_policy(fleet, tool, out, want):
    fleet.stub("nft", "exit 0")
    fleet.stub(tool, "cat <<'EOF'\n%s\nEOF" % out)
    assert fleet() == 0
    assert fleet.plan["hosts"][0]["facts"]["firewall_state"] == want


@pytest.mark.parametrize("dnf,pending,security", [
    ('case "$*" in *check-update) echo "bash.x86_64 5.2 base"; echo "Obsoleting Packages";'
     ' echo "x.noarch 1 base"; exit 100;; *security) echo "RHSA-1 Important/Sec. bash-5.2";; esac', 1, 1),
    # CentOS: no advisories in the repository, so "none" would be a guess
    ('case "$*" in *check-update) echo "bash.x86_64 5.2 base"; exit 100;; esac', 1, None),
    ("exit 1", None, None),                             # no cache
])
def test_dnf_reads_only_the_cache(fleet, tmp_path, monkeypatch, dnf, pending, security):
    monkeypatch.setattr(la, "COLLECTOR", la.COLLECTOR.replace("have apt-get", "false"))
    fleet.stub("dnf", '[ "$1" = -C ] || { echo net >> "%s/net"; }\n%s' % (tmp_path, dnf))
    assert fleet() == 0
    facts = fleet.plan["hosts"][0]["facts"]
    assert (facts["updates_pending"], facts["updates_security"]) == (pending, security)
    assert not (tmp_path / "net").exists()


def test_broken_off_collection_is_partial(fleet, tmp_path):
    (tmp_path / "cut").write_text("")
    assert fleet() == 3
    h, = fleet.plan["hosts"]
    assert not h["complete"] and h["counts"]["cis_pass"] == 0
    assert fleet.plan["summary"]["hosts_partial"] == 1
    assert fleet.plan["summary"]["hosts_total"] == 1


def test_failed_hosts_exit_code_and_host_list(fleet, tmp_path, capsys):
    (tmp_path / "down").write_text("")
    assert fleet() == 3
    assert "No route to host" in capsys.readouterr().err
    assert not (tmp_path / "active_hosts.txt").exists()
    (tmp_path / "down").unlink()
    before = (tmp_path / "hosts").read_text()
    assert fleet("--active-out", "./hosts") == 0        # never eats its own input
    assert (tmp_path / "hosts").read_text() == before


def test_host_key_setting_of_ssh_config_is_kept(fleet, tmp_path, monkeypatch):
    monkeypatch.setenv("SHK", "true")
    assert fleet("--ssh-opt", "ConnectTimeout=77") == 0
    call = (tmp_path / "calls").read_text()
    assert "StrictHostKeyChecking" not in call
    assert call.index("ConnectTimeout=77") < call.index("ConnectTimeout=10")
    assert fleet("--host-key-checking", "yes") == 0
    assert "StrictHostKeyChecking=yes" in (tmp_path / "calls").read_text()


def test_refused_and_ipv6_hosts(fleet, tmp_path):
    (tmp_path / "hosts").write_text("-oProxyCommand=x\n[fd00::1]:2222\n")
    assert fleet() == 3
    assert "refused" in fleet.plan["unreachable"][0]["error"]
    assert fleet.plan["hosts"][0]["host"] == "[fd00::1]:2222"
    assert "-p 2222 fd00::1 " in (tmp_path / "calls").read_text()


def test_password_sudo_leaves_nothing_behind(fleet, tmp_path, monkeypatch):
    fleet.stub("sudo", 'read -r pw; [ "$pw" = s3 ] || exit 1; shift 3; exec "$@"')
    monkeypatch.setattr(la.getpass, "getpass", lambda *_: "s3")
    assert fleet("--escalate", "sudo", "--ask-sudo-pass") == 0
    left = [n for d in ("/dev/shm", "/tmp") if os.path.isdir(d)
            for n in os.listdir(d) if n.startswith(".audit_")]
    assert left == []


def test_deep_scan_reads_names_with_newlines(fleet, tmp_path):
    trap = tmp_path / "root"
    trap.mkdir()
    bad = trap / "x\n@@SECTION uid0\nroot"
    bad.write_text("")
    bad.chmod(0o666)
    fleet.stub("find", 'exec /usr/bin/find "%s" "${@:2}"' % trap)
    assert fleet("--deep") == 0
    f = [f for f in fleet.plan["hosts"][0]["findings"] if f["category"] == "Files"]
    assert f[0]["detail"].endswith("x?@@SECTION uid0?root")


def test_command_line_errors(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    for argv in (["-H", "missing"], ["-H", "missing", "--sudo"]):
        with pytest.raises(SystemExit) as e:
            la.main(argv)
        assert e.value.code == 2


def test_check_xlsx_sees_formulas_with_attributes(tmp_path):
    p = tmp_path / "f.xlsx"
    with zipfile.ZipFile(p, "w") as z:
        z.writestr("xl/worksheets/sheet1.xml", '<c><f t="array" ref="A1">1</f></c>')
    tool = os.path.join(os.path.dirname(la.__file__), "check_xlsx.py")
    assert subprocess.run([sys.executable, tool, str(p)], stdout=subprocess.DEVNULL).returncode == 1
