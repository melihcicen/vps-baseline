# vps-baseline

Small scripts I keep around when spinning up a new Ubuntu VPS or checking an existing machine for exposed ports and loose SSH settings.

Years ago a Windows game server box I ran got hit through an exposed remote management port. Since then the first thing I do on any fresh instance is check what is actually bound to `0.0.0.0` / `[::]` and lock down SSH before putting anything on it.

## Files

- `audit.py` — parses `ss -tulnp`, `sshd -T`, and `ufw status`. Flags anything listening on a public interface outside `--allow` (defaults to `22,80,443`), checks `sshd` settings (`PermitRootLogin`, `PasswordAuthentication`, `MaxAuthTries`, and weak ciphers, MACs or key exchange algorithms such as CBC modes, `hmac-md5` or `diffie-hellman-group1-sha1`), and optionally checks TLS certificate expiry (`--tls example.com`). Exits `1` if warnings are found so it can be run from cron.
- `harden-ubuntu.sh` — Ubuntu 22.04 / 24.04 first-boot script. Writes an `/etc/ssh/sshd_config.d/90-baseline.conf` drop-in, validates with `sshd -t` (rolls back automatically if invalid), enables UFW with SSH rate-limiting, and applies basic `rp_filter` / `tcp_syncookies` sysctl settings. Refuses to disable password auth if no `authorized_keys` file exists on disk.

## Usage

Check a machine without changing anything:

```bash
sudo python3 audit.py --allow 22,80,443 --tls example.org
```

Example output when an unexpected listener (`3389`) and default SSH password auth are still active:

```text
public listeners: 3 (total sockets: 5)
   tcp  0.0.0.0:22 (sshd)
   tcp  0.0.0.0:443 (nginx)
 ! tcp  [::]:3389 (xrdp)

firewall: Status: inactive

sshd warnings:
 - sshd: permitrootlogin is 'yes' (expected 'no')
 - sshd: passwordauthentication is enabled
 - sshd: maxauthtries is 6 (recommend <= 4)
```

Preview baseline changes before applying on a live box:

```bash
./harden-ubuntu.sh --dry-run
sudo ./harden-ubuntu.sh --ssh-port 22
```

> Keep your current SSH session open and test logging in from a second terminal before closing it.

## Tests

Stdlib `unittest`, no third-party packages required:

```bash
python3 -m unittest discover -s tests -v
```
