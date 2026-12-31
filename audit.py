#!/usr/bin/env python3
"""
Quick host check for fresh or inherited Linux VPS boxes.
Reads `ss -tulnp`, `sshd -T`, and `ufw status` (or local snapshots for testing)
and flags public listeners + risky sshd defaults.
"""

import argparse
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
from datetime import datetime, timezone

from authorized_keys_check import audit_file
from fail2ban_check import query_sshd_jail
from sysctl_check import check_live_sysctl
from systemd_check import get_failed_units


WILDCARD_ADDRS = {"0.0.0.0", "*", "::", "[::]"}
COMMON_PUBLIC_PORTS = {22, 80, 443}

# Substrings that mark an algorithm as weak in `sshd -T` output.
# HMAC-SHA1 is left alone on purpose: HMAC does not depend on SHA-1 collision resistance.
WEAK_SSH_ALGORITHMS = {
    "ciphers": ("ciphers", ("cbc", "3des", "arcfour", "blowfish", "cast128")),
    "macs": ("MACs", ("md5", "ripemd", "-96")),
    "kexalgorithms": ("key exchange", ("sha1",)),
}


def run_cmd(cmd):
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=8, check=False)
        return proc.returncode, proc.stdout
    except Exception as exc:
        return 1, str(exc)


def parse_ss_output(raw):
    listeners = []
    for line in raw.splitlines():
        line = line.strip()
        if not line or line.startswith("Netid"):
            continue
        parts = line.split()
        if len(parts) < 5:
            continue
        proto = parts[0]
        state = parts[1]
        if proto.startswith("tcp") and state != "LISTEN":
            continue
        local = parts[4]
        proc_info = " ".join(parts[6:]) if len(parts) > 6 else ""

        # Handle IPv6 [::]:22, 0.0.0.0:80, 127.0.0.53%lo:53
        host, sep, port_str = local.rpartition(":")
        if not sep or not port_str.isdigit():
            continue
        host = host.split("%")[0]
        port = int(port_str)
        proc_match = re.search(r'"([^"]+)"', proc_info)
        process = proc_match.group(1) if proc_match else "unknown"

        public = host in WILDCARD_ADDRS or (
            not host.startswith("127.") and host != "::1" and host != "[::1]"
        )
        listeners.append(
            {
                "proto": proto,
                "address": host,
                "port": port,
                "process": process,
                "public": public,
            }
        )
    return listeners


def parse_sshd_config(raw):
    cfg = {}
    for line in raw.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        if len(parts) == 2:
            cfg[parts[0].lower()] = parts[1].strip().lower()
    return cfg


def evaluate_sshd(cfg):
    issues = []
    if not cfg:
        return issues

    permit_root = cfg.get("permitrootlogin", "")
    if permit_root not in ("no", "prohibit-password"):
        issues.append(f"sshd: permitrootlogin is '{permit_root}' (expected 'no')")

    if cfg.get("passwordauthentication") == "yes":
        issues.append("sshd: passwordauthentication is enabled")

    if cfg.get("permitenptypasswords") == "yes" or cfg.get("permitemptypasswords") == "yes":
        issues.append("sshd: permitemptypasswords is enabled")

    max_tries = cfg.get("maxauthtries")
    if max_tries and max_tries.isdigit() and int(max_tries) > 4:
        issues.append(f"sshd: maxauthtries is {max_tries} (recommend <= 4)")

    for key, (label, markers) in WEAK_SSH_ALGORITHMS.items():
        weak = [a for a in cfg.get(key, "").split(",") if a and any(m in a for m in markers)]
        if weak:
            issues.append(f"sshd: weak {label} enabled: {', '.join(weak)}")

    return issues


def find_unexpected_public_ports(listeners, allowed_ports):
    flagged = []
    for item in listeners:
        if item["public"] and item["port"] not in allowed_ports:
            flagged.append(item)
    return flagged


def check_tls_expiry(hostname, port=443, timeout=5):
    ctx = ssl.create_default_context()
    with socket.create_connection((hostname, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=hostname) as tls:
            cert = tls.getpeercert()
    not_after = cert.get("notAfter")
    if not not_after:
        return None
    exp = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
    days_left = (exp - datetime.now(timezone.utc)).days
    return {"host": hostname, "expires": exp.strftime("%Y-%m-%d"), "days_left": days_left}


def collect_live(allowed_ports, tls_host=None):
    report = {"listeners": [], "unexpected_public": [], "sshd_issues": [], "ufw": "not installed"}

    if shutil.which("ss"):
        rc, out = run_cmd(["ss", "-tulnp"])
        if rc == 0:
            report["listeners"] = parse_ss_output(out)
            report["unexpected_public"] = find_unexpected_public_ports(report["listeners"], allowed_ports)

    if shutil.which("sshd"):
        rc, out = run_cmd(["sshd", "-T"])
        if rc == 0:
            report["sshd_issues"] = evaluate_sshd(parse_sshd_config(out))

    if shutil.which("ufw"):
        rc, out = run_cmd(["ufw", "status"])
        if rc == 0 and out.strip():
            report["ufw"] = out.strip().splitlines()[0]

    if tls_host:
        try:
            report["tls"] = check_tls_expiry(tls_host)
        except Exception as exc:
            report["tls"] = {"host": tls_host, "error": str(exc)}

    return report


def collect_services(report):
    """Add service-level checks: failed units, sshd bans, kernel settings, root's keys."""
    report["failed_units"] = get_failed_units()
    report["sshd_bans"] = query_sshd_jail()
    report["sysctl_issues"] = check_live_sysctl()
    keys = os.path.expanduser("~/.ssh/authorized_keys")
    try:
        report["key_issues"] = audit_file(keys) if os.path.exists(keys) else []
    except OSError as exc:
        report["key_issues"] = [f"cannot read {keys}: {exc.strerror}"]
    return report


def has_findings(report):
    keys = ("unexpected_public", "sshd_issues", "failed_units", "sysctl_issues", "key_issues")
    return any(report.get(k) for k in keys)


def print_human(report):
    pub = [x for x in report["listeners"] if x["public"]]
    print(f"public listeners: {len(pub)} (total sockets: {len(report['listeners'])})")
    for item in pub:
        marker = "!" if item in report["unexpected_public"] else " "
        print(f" {marker} {item['proto']:4s} {item['address']}:{item['port']} ({item['process']})")

    print(f"\nfirewall: {report['ufw']}")

    if report["sshd_issues"]:
        print("\nsshd warnings:")
        for msg in report["sshd_issues"]:
            print(f" - {msg}")
    else:
        print("\nsshd warnings: none (or sshd -T requires root)")

    if "tls" in report and report["tls"]:
        tls = report["tls"]
        if "error" in tls:
            print(f"\ntls ({tls['host']}): error - {tls['error']}")
        else:
            print(f"\ntls ({tls['host']}): expires {tls['expires']} ({tls['days_left']} days left)")

    for title, key in (("failed units", "failed_units"), ("kernel settings", "sysctl_issues"), ("ssh keys", "key_issues")):
        if key in report:
            print(f"\n{title}: {len(report[key]) or 'ok'}")
            for msg in report[key]:
                print(f" - {msg}")
    if report.get("sshd_bans"):
        bans = report["sshd_bans"]
        print(f"\nfail2ban sshd: {bans['currently_banned']} banned now, {bans['total_banned']} total")


def main():
    parser = argparse.ArgumentParser(description="Audit public ports, sshd settings, and TLS expiry.")
    parser.add_argument(
        "--allow",
        default="22,80,443",
        help="comma-separated list of expected public ports (default: 22,80,443)",
    )
    parser.add_argument("--tls", help="optional domain to check TLS cert days remaining")
    parser.add_argument("--services", action="store_true", help="also check systemd, fail2ban, sysctl and SSH keys")
    parser.add_argument("--json", action="store_true", help="print JSON output")
    args = parser.parse_args()

    allowed = {int(x.strip()) for x in args.allow.split(",") if x.strip().isdigit()}
    if not allowed:
        allowed = set(COMMON_PUBLIC_PORTS)

    report = collect_live(allowed, tls_host=args.tls)
    if args.services:
        collect_services(report)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print_human(report)

    sys.exit(1 if has_findings(report) else 0)


if __name__ == "__main__":
    main()
