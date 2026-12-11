"""Shared host options. Mutations require explicit dispatch by the wizard/helper."""

from __future__ import annotations

import ipaddress
import json
import os
import pwd
import re
import shutil
import stat
import subprocess
import tempfile
import time
from pathlib import Path

DEVELOPER_PACKAGES = (
    "python-pip",
    "python-virtualenv",
    "python-pipx",
    "base-devel",
    "nvtop",
    "iotop",
    "lm_sensors",
    "smartmontools",
)
JOURNAL_CONFIG = """# Managed by OmarchyUtils; retained across reboot with bounded storage.
[Journal]
Storage=persistent
SystemMaxUse=2G
SystemKeepFree=2G
SystemMaxFileSize=128M
MaxRetentionSec=1month
"""


def atomic(path: Path, data: bytes, mode=0o644):
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, name = tempfile.mkstemp(prefix=".omarchyutils-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as out:
            out.write(data)
            out.flush()
            os.fsync(out.fileno())
        os.chmod(name, mode)
        os.replace(name, path)
    finally:
        Path(name).unlink(missing_ok=True)


class Host:
    def __init__(self, root=Path("/"), run=subprocess.run):
        self.root = Path(root)
        self.run = run
        self.backup = None
        self.files = []

    def path(self, path):
        return self.root / str(path).lstrip("/")

    def command(self, *argv, **kwargs):
        return self.run(list(map(str, argv)), check=True, text=True, **kwargs)

    def write(self, name, text, mode=0o644):
        path = self.path(name)
        data = text.encode()
        if path.exists() and path.read_bytes() == data:
            return
        self.track(name, mode)
        atomic(path, data, stat.S_IMODE(path.stat().st_mode) if path.exists() else mode)

    def track(self, name, mode=0o644):
        """Back up a file before either Python or an existing helper edits it."""
        if any(e["path"] == str(name) for e in self.files):
            return
        path = self.path(name)
        if self.backup is None:
            self.backup = self.path("/var/lib/omarchyutils/backups") / str(
                time.time_ns()
            )
            self.backup.mkdir(parents=True, mode=0o700)
        entry = {
            "path": str(name),
            "existed": path.exists(),
            "mode": stat.S_IMODE(path.stat().st_mode) if path.exists() else mode,
            "backup": str(len(self.files)),
        }
        if path.exists():
            entry.update(uid=path.stat().st_uid, gid=path.stat().st_gid)
        if path.exists():
            atomic(self.backup / entry["backup"], path.read_bytes(), 0o600)
        self.files.append(entry)
        atomic(
            self.backup / "manifest.json",
            json.dumps({"files": self.files}, indent=2).encode(),
            0o600,
        )

    def rollback(self):
        if not self.backup:
            return
        for entry in reversed(self.files):
            path = self.path(entry["path"])
            if entry["existed"]:
                atomic(
                    path, (self.backup / entry["backup"]).read_bytes(), entry["mode"]
                )
                os.chown(path, entry["uid"], entry["gid"])
            else:
                path.unlink(missing_ok=True)

    def packages(self, packages):
        if not packages or any(
            not re.fullmatch(r"[A-Za-z0-9@._+:-]+", p) for p in packages
        ):
            raise ValueError("Invalid package list")
        db = Path(
            self.command("pacman-conf", "DBPath", capture_output=True).stdout.strip()
        )
        repos = self.command(
            "pacman-conf", "--repo-list", capture_output=True
        ).stdout.splitlines()
        if not repos or any(
            not (db / "sync" / (repo + ".db")).is_file() for repo in repos if repo
        ):
            raise ValueError(
                "Package databases are missing; run omarchy update as the desktop user first"
            )
        self.command("pacman", "-S", "--needed", "--noconfirm", *packages)


def install_developer_tools(run=subprocess.run):
    if os.geteuid() == 0:
        Host(run=run).packages(DEVELOPER_PACKAGES)
    else:
        run(["omarchy", "pkg", "add", *DEVELOPER_PACKAGES], check=True)


def persistent_journal(host):
    host.write("/etc/systemd/journald.conf.d/persistent.conf", JOURNAL_CONFIG)
    host.path("/var/log/journal").mkdir(parents=True, exist_ok=True)
    host.command("systemd-tmpfiles", "--create", "--prefix", "/var/log/journal")
    host.command("systemctl", "restart", "systemd-journald")
    host.command("journalctl", "--flush")


def ini_fields(text, section, values):
    pattern = re.compile(
        r"(?ms)^\[" + re.escape(section) + r"\][^\n]*\n(.*?)(?=^\[|\Z)"
    )
    match = pattern.search(text)
    body = match[1] if match else ""
    for key, value in values.items():
        line = re.compile(r"(?m)^\s*" + re.escape(key) + r"\s*=.*$")
        body = (
            line.sub(lambda _, key=key, value=value: key + "=" + str(value), body)
            if line.search(body)
            else body.rstrip("\n") + "\n" + key + "=" + str(value) + "\n"
        )
    block = "[" + section + "]\n" + body.lstrip("\n").rstrip("\n") + "\n"
    return (
        text[: match.start()] + block + text[match.end() :]
        if match
        else text.rstrip("\n") + "\n" + block
    )


def login_security(host, mode, user):
    account = pwd.getpwnam(user)
    if mode not in ["lock", "password", "autologin"]:
        raise ValueError("Invalid login-security mode")
    path = "/etc/sddm.conf"
    old = host.path(path).read_text() if host.path(path).exists() else ""
    host.write(
        path,
        ini_fields(
            old,
            "Autologin",
            {
                "User": "" if mode == "password" else user,
                "Session": "hyprland.desktop",
                "Relogin": "false",
            },
        ),
    )
    # Retain the proven autologin-lock helper shared with the legacy installer.
    legacy = Path(__file__).resolve().parents[1] / "scripts/unattended-setup.sh"
    source = legacy.read_text()
    library = source.split("# >>> HYPR AUTOLOCK LIB >>>", 1)[1].split(
        "# <<< HYPR AUTOLOCK LIB <<<", 1
    )[0]
    fn = "hypr_add_autolock" if mode == "lock" else "hypr_remove_autolock"
    for name in ["hyprland.lua", "hyprland.conf", "autostart.lua", "autostart.conf"]:
        host.track(str(Path(account.pw_dir) / ".config/hypr" / name))
    host.command(
        "/bin/bash",
        "-eu",
        "-c",
        library + "\n" + fn + ' "$1" "$2"',
        "omarchyutils",
        str(host.path(account.pw_dir)),
        user,
    )


def validate(feature, config, user, interactive=False):
    if feature == "network":
        for key in ["interface", "address", "gateway"]:
            if not config.get(key):
                raise ValueError("Missing network parameter: " + key)
        if not re.fullmatch(r"[A-Za-z0-9_.:-]+", config["interface"]):
            raise ValueError("Invalid interface")
        if (
            ipaddress.ip_interface(config["address"]).version != 4
            or ipaddress.ip_address(config["gateway"]).version != 4
        ):
            raise ValueError("This option configures IPv4; use IPv4 addresses")
        for server in config.get("dns", "").replace(",", " ").split():
            ipaddress.ip_address(server)
    elif feature == "ssh":
        port = int(config.get("port", 22))
        if not 1 <= port <= 65535:
            raise ValueError("SSH port must be 1–65535")
    elif feature == "authorized-key":
        key = config.get("public_key", "").strip()
        if not re.fullmatch(
            r"(?:ssh-ed25519|ssh-rsa|ecdsa-sha2-[^ ]+) [A-Za-z0-9+/=]+(?: [^\r\n]*)?",
            key,
        ):
            raise ValueError("A single valid SSH public key is required")
    elif feature == "packages":
        if not config.get("packages"):
            raise ValueError("Specify packages")
        packages = (
            config["packages"].split()
            if isinstance(config["packages"], str)
            else config["packages"]
        )
        if any(not re.fullmatch(r"[A-Za-z0-9@._+:-]+", p) for p in packages):
            raise ValueError("Invalid package name")
    elif feature == "disk-unlock":
        for key in ["device", "keyfile"]:
            if not re.fullmatch(r"/[A-Za-z0-9_./-]+", config.get(key, "")):
                raise ValueError(
                    "Specify an absolute " + key + " path without shell characters"
                )
            if ".." in Path(config[key]).parts:
                raise ValueError("Paths must not contain parent traversal")
        if not config["device"].startswith("/dev/"):
            raise ValueError("The encrypted device must be under /dev/")
        if (
            config.get("existing_keyfile")
            and not Path(config["existing_keyfile"]).is_absolute()
        ):
            raise ValueError("existing_keyfile must be an absolute path")
        if config.get("security", "lock") not in ["lock", "password", "autologin"]:
            raise ValueError("Invalid disk-unlock security choice")
        if not interactive and not config.get("existing_keyfile"):
            raise ValueError(
                "Headless disk enrollment requires existing_keyfile; passwords are never accepted in JSON"
            )
    elif feature == "login-security" and config.get("mode", "lock") not in [
        "lock",
        "password",
        "autologin",
    ]:
        raise ValueError("Invalid login mode")
    pwd.getpwnam(user)


def apply_host(feature, config, user, *, host=None, interactive=False):
    validate(feature, config, user, interactive)
    h = host or Host()
    account = pwd.getpwnam(user)
    enrolled = False
    generated = False
    boot_changed = False
    device = config.get("device")
    keyfile = config.get("keyfile")
    network_undo = None

    def rebuild_boot():
        h.command(
            "limine-mkinitcpio" if shutil.which("limine-mkinitcpio") else "mkinitcpio",
            *(() if shutil.which("limine-mkinitcpio") else ("-P",)),
        )
        if shutil.which("limine-update"):
            h.command("limine-update")

    try:
        if feature == "swap-alt-super":
            if not shutil.which("keyd"):
                h.packages(("keyd",))
            h.command(
                "/usr/bin/python3",
                str(
                    Path(__file__).resolve().parents[2]
                    / "floating-desktop/macos_keys.py"
                ),
            )
        elif feature == "developer-tools":
            h.packages(DEVELOPER_PACKAGES)
        elif feature == "persistent-journal":
            persistent_journal(h)
        elif feature == "packages":
            h.packages(
                config["packages"].split()
                if isinstance(config["packages"], str)
                else config["packages"]
            )
        elif feature == "remote-tools":
            h.packages(("rsync", "mosh"))
        elif feature == "network":
            iface = config["interface"]
            profile = config.get("profile")
            if not profile:
                profile = h.command(
                    "nmcli",
                    "-g",
                    "GENERAL.CON-UUID",
                    "device",
                    "show",
                    iface,
                    capture_output=True,
                ).stdout.strip()
            if not profile or profile == "--" or "\n" in profile:
                raise ValueError(
                    "Choose a saved NetworkManager profile UUID (required for inactive Wi-Fi)"
                )
            actual = h.command(
                "nmcli",
                "-g",
                "connection.uuid",
                "connection",
                "show",
                profile,
                capture_output=True,
            ).stdout.strip()
            if not actual or "\n" in actual:
                raise ValueError("Profile must identify one connection")
            fields = ["ipv4.method", "ipv4.addresses", "ipv4.gateway", "ipv4.dns"]
            previous = [
                h.command(
                    "nmcli",
                    "-g",
                    field,
                    "connection",
                    "show",
                    "uuid",
                    actual,
                    capture_output=True,
                ).stdout.strip()
                for field in fields
            ]
            network_undo = [
                "nmcli",
                "connection",
                "modify",
                "uuid",
                actual,
                *[v for pair in zip(fields, previous) for v in pair],
            ]
            # NetworkManager owns its connection files; retain a reviewable recovery command.
            h.write(
                "/var/lib/omarchyutils/network-before.json",
                json.dumps(
                    {"profile": actual, "restore_command": network_undo}, indent=2
                )
                + "\n",
                0o600,
            )
            h.command(
                "nmcli",
                "connection",
                "modify",
                "uuid",
                actual,
                "ipv4.method",
                "manual",
                "ipv4.addresses",
                config["address"],
                "ipv4.gateway",
                config["gateway"],
                "ipv4.dns",
                config.get("dns") or config["gateway"],
            )
            active = h.command(
                "nmcli",
                "-g",
                "GENERAL.CON-UUID",
                "device",
                "show",
                iface,
                capture_output=True,
            ).stdout.strip()
            if active == actual:
                h.command("nmcli", "device", "reapply", iface)
        elif feature == "ssh":
            h.packages(("openssh", "ufw"))
            port = str(config.get("port", 22))
            h.write(
                "/etc/ssh/sshd_config.d/00-omarchyutils.conf", "Port " + port + "\n"
            )
            main = "/etc/ssh/sshd_config"
            old = h.path(main).read_text()
            # Port directives are additive; keep existing listening ports as well.
            include = "Include /etc/ssh/sshd_config.d/00-omarchyutils.conf"
            if include not in old:
                h.write(main, include + "\n" + old)
            h.command("sshd", "-t")
            h.command("ufw", "allow", port + "/tcp", "comment", "sshd")
            h.command("systemctl", "enable", "--now", "ufw")
            h.command("ufw", "--force", "enable")
            h.command("systemctl", "enable", "sshd")
            h.command("systemctl", "restart", "sshd")
        elif feature == "authorized-key":
            name = Path(account.pw_dir) / ".ssh/authorized_keys"
            target = h.path(name)
            target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            old = target.read_text() if target.exists() else ""
            key = config["public_key"].strip()
            if key not in old.splitlines():
                h.write(str(name), old.rstrip("\n") + "\n" + key + "\n", 0o600)
                os.chown(target, account.pw_uid, account.pw_gid)
            os.chmod(target, 0o600)
            os.chmod(target.parent, 0o700)
            os.chown(target.parent, account.pw_uid, account.pw_gid)
        elif feature == "passwordless-sudo":
            path = "/etc/sudoers.d/omarchyutils-" + user
            h.write(path, user + " ALL=(ALL) NOPASSWD: ALL\n", 0o440)
            h.command("visudo", "-cf", str(h.path(path)))
        elif feature == "docker-access":
            h.packages(("docker",))
            h.command("systemctl", "enable", "--now", "docker")
            h.command("usermod", "-aG", "docker", user)
        elif feature == "headless-boot":
            old = h.command(
                "systemctl", "get-default", capture_output=True
            ).stdout.strip()
            if not h.path("/etc/omarchyutils-previous-target").exists():
                h.write("/etc/omarchyutils-previous-target", old + "\n")
            launcher = """#!/bin/bash
set -eu
if (( EUID == 0 )) || [[ -n ${SSH_CONNECTION:-}${WAYLAND_DISPLAY:-}${DISPLAY:-} || ! ${XDG_VTNR:-} =~ ^[1-9][0-9]*$ ]]; then
 echo "Run gui from a local TTY as your desktop user." >&2; exit 1
fi
exec uwsm start -g -1 -e -D Hyprland hyprland.desktop
"""
            h.write("/usr/local/bin/gui", launcher, 0o755)
            h.command("systemctl", "set-default", "multi-user.target")
            h.command("systemctl", "disable", "sddm")
            h.command("systemctl", "enable", "getty@tty1")
        elif feature == "no-suspend":
            h.write(
                "/etc/systemd/logind.conf.d/headless-server.conf",
                "[Login]\nHandlePowerKey=ignore\nHandleLidSwitch=ignore\nHandleLidSwitchDocked=ignore\nHandleLidSwitchExternalPower=ignore\nIdleAction=ignore\n",
            )
            h.command(
                "systemctl",
                "mask",
                "sleep.target",
                "suspend.target",
                "hibernate.target",
                "hybrid-sleep.target",
            )
            # Logind reads this on the next boot; do not restart it under a desktop session.
        elif feature == "login-security":
            login_security(h, config.get("mode", "lock"), user)
        elif feature == "disk-unlock":
            if not stat.S_ISBLK(h.path(device).stat().st_mode):
                raise ValueError("Device must be a LUKS block device")
            h.command("cryptsetup", "isLuks", device)
            mk = (
                "/etc/mkinitcpio.conf.d/omarchy_hooks.conf"
                if h.path("/etc/mkinitcpio.conf.d/omarchy_hooks.conf").exists()
                else "/etc/mkinitcpio.conf"
            )
            if not h.path(mk).exists() or not h.path("/etc/default/limine").exists():
                raise ValueError("Omarchy mkinitcpio/Limine config is required")
            if not h.path(keyfile).exists():
                atomic(h.path(keyfile), os.urandom(4096), 0o600)
                generated = True
            key_stat = h.path(keyfile).stat()
            if (
                not stat.S_ISREG(key_stat.st_mode)
                or key_stat.st_mode & 0o077
                or key_stat.st_uid != 0
            ):
                raise ValueError(
                    "Boot key must be a root-owned private regular file (mode 600)"
                )
            test = h.run(
                [
                    "cryptsetup",
                    "open",
                    "--test-passphrase",
                    "--key-file",
                    keyfile,
                    device,
                ],
                check=False,
            )
            if test.returncode:
                args = ["cryptsetup", "luksAddKey"]
                if config.get("existing_keyfile"):
                    args += ["--key-file", config["existing_keyfile"]]
                h.command(*args, device, keyfile)
                enrolled = True
            old = h.path(mk).read_text()
            begin = "# >>> OMARCHYUTILS UNLOCK FILE >>>"
            end = "# <<< OMARCHYUTILS UNLOCK FILE <<<"
            if old.count(begin) != old.count(end):
                raise ValueError("Incomplete initramfs managed block")
            old = re.sub(
                re.escape(begin) + ".*?" + re.escape(end) + "\n?",
                "",
                old,
                flags=re.DOTALL,
            )
            h.write(
                mk,
                old.rstrip("\n")
                + "\n"
                + begin
                + "\nFILES+=("
                + keyfile
                + ")\n"
                + end
                + "\n",
            )
            old = h.path("/etc/default/limine").read_text()
            if "cryptkey=" in old and ("cryptkey=rootfs:" + keyfile) not in old:
                raise ValueError("A different cryptkey is already configured")
            if ("cryptkey=rootfs:" + keyfile) not in old:
                h.write(
                    "/etc/default/limine",
                    old.rstrip("\n")
                    + '\nKERNEL_CMDLINE[default]+=" cryptkey=rootfs:'
                    + keyfile
                    + '"\n',
                )
            boot_changed = True
            rebuild_boot()
            login_security(h, config.get("security", "lock"), user)
        else:
            raise ValueError("Unknown system option: " + feature)
    except BaseException:
        h.rollback()
        if network_undo:
            h.run(network_undo, check=False)
            h.run(["nmcli", "device", "reapply", config["interface"]], check=False)
        recovered = True
        if boot_changed:
            try:
                rebuild_boot()
            except BaseException:  # noqa: BLE001 — retain key material even after interruption
                recovered = False
        removed = not enrolled
        if enrolled and recovered:
            removed = (
                h.run(
                    ["cryptsetup", "luksRemoveKey", device, keyfile], check=False
                ).returncode
                == 0
            )
        # Retain recovery material if restored boot images or slot removal fail.
        if generated and recovered and removed:
            h.path(keyfile).unlink(missing_ok=True)
        if not recovered or not removed:
            print(
                "Recovery incomplete: retained unlock key at "
                + str(keyfile)
                + ". Config backup: "
                + str(h.backup),
                file=__import__("sys").stderr,
            )
        raise
    return {
        "backup": str(h.backup) if h.backup else None,
        "relogin": feature
        in [
            "docker-access",
            "headless-boot",
            "no-suspend",
            "login-security",
            "disk-unlock",
        ],
    }
