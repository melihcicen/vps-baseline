import shutil
import subprocess

RECOMMENDED = {
    "net.ipv4.conf.all.rp_filter": "1",
    "net.ipv4.tcp_syncookies": "1",
    "net.ipv4.conf.all.accept_redirects": "0",
    "fs.protected_symlinks": "1",
}


def parse_sysctl_output(raw):
    values = {}
    for line in raw.splitlines():
        if "=" not in line:
            continue
        k, v = line.split("=", 1)
        values[k.strip()] = v.strip()
    return values


def audit_sysctl_map(values):
    findings = []
    for key, expected in RECOMMENDED.items():
        actual = values.get(key)
        if actual is not None and actual != expected:
            findings.append(f"sysctl: {key}={actual} (expected {expected})")
    return findings


def check_live_sysctl():
    if not shutil.which("sysctl"):
        return []
    proc = subprocess.run(["sysctl", "-a"], capture_output=True, text=True, timeout=6, check=False)
    return audit_sysctl_map(parse_sysctl_output(proc.stdout)) if proc.returncode == 0 else []
