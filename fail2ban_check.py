import re
import shutil
import subprocess


def parse_jail_status(raw):
    cur = re.search(r"Currently banned:\s*(\d+)", raw)
    tot = re.search(r"Total banned:\s*(\d+)", raw)
    ips = re.search(r"Banned IP list:\s*(.*)", raw)
    if not cur and not tot:
        return None
    ip_list = ips.group(1).split() if ips and ips.group(1).strip() else []
    return {
        "currently_banned": int(cur.group(1)) if cur else 0,
        "total_banned": int(tot.group(1)) if tot else 0,
        "banned_ips": ip_list,
    }


def query_sshd_jail():
    if not shutil.which("fail2ban-client"):
        return None
    proc = subprocess.run(
        ["fail2ban-client", "status", "sshd"],
        capture_output=True,
        text=True,
        timeout=5,
        check=False,
    )
    return parse_jail_status(proc.stdout) if proc.returncode == 0 else None
