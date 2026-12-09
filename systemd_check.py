import shutil
import subprocess


def parse_failed_units(raw):
    failed = []
    for line in raw.splitlines():
        line = line.strip().lstrip("●*").strip()
        if not line or line.startswith("UNIT ") or "loaded units listed" in line:
            continue
        parts = line.split()
        if len(parts) >= 4 and parts[2] == "failed":
            failed.append(parts[0])
    return failed


def get_failed_units():
    if not shutil.which("systemctl"):
        return []
    proc = subprocess.run(
        ["systemctl", "--failed", "--no-legend", "--plain"],
        capture_output=True,
        text=True,
        timeout=6,
        check=False,
    )
    return parse_failed_units(proc.stdout) if proc.returncode == 0 else []
