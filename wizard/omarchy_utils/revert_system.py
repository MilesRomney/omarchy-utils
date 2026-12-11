"""Explicit removal paths for settings installed before per-feature history existed."""

from __future__ import annotations

import json
import pwd
import re
from pathlib import Path

from .history import History
from .system import DEVELOPER_PACKAGES, Host, login_security, validate


def revert(feature, config, user, *, host=None):
    h = host or Host()
    home = h.path(pwd.getpwnam(user).pw_dir)

    def remove(name):
        p = h.path(name)
        if p.exists():
            h.track(name)
            p.unlink()

    def edit(name, fn):
        p = h.path(name)
        if p.exists():
            h.write(name, fn(p.read_text()))

    if feature in ["developer-tools", "remote-tools", "packages"]:
        candidates = (
            list(DEVELOPER_PACKAGES)
            if feature == "developer-tools"
            else ["rsync", "mosh"]
            if feature == "remote-tools"
            else config.get("packages", "").split()
        )
        if feature == "packages":
            validate(feature, config, user)
        installed = set(
            h.command("pacman", "-Qq", capture_output=True).stdout.splitlines()
        )
        packages = [p for p in candidates if p in installed]
        if packages:
            h.command("pacman", "-R", "--print", *packages)
            h.command("pacman", "-R", "--noconfirm", *packages)
        return {"removed_packages": packages}
    try:
        if feature == "persistent-journal":
            name = "/etc/systemd/journald.conf.d/persistent.conf"
            text = h.path(name).read_text() if h.path(name).exists() else ""
            if text and not any(
                marker in text
                for marker in [
                    "Managed by OmarchyUtils",
                    "Persistent journal with bounded",
                ]
            ):
                raise ValueError(
                    "Journal configuration has no known ownership marker; retain it until its origin is reviewed"
                )
            remove(name)
            h.command("systemctl", "restart", "systemd-journald")
        elif feature == "passwordless-sudo":
            remove("/etc/sudoers.d/omarchyutils-" + user)
            legacy = "/etc/sudoers.d/" + user
            if (
                h.path(legacy).exists()
                and h.path(legacy).read_text().strip()
                == user + " ALL=(ALL) NOPASSWD: ALL"
            ):
                remove(legacy)
            h.command("visudo", "-c")
        elif feature == "authorized-key":
            validate(feature, config, user)
            chosen = config["public_key"].split()[:2]
            edit(
                str(Path(pwd.getpwnam(user).pw_dir) / ".ssh/authorized_keys"),
                lambda text: (
                    "\n".join(
                        line for line in text.splitlines() if line.split()[:2] != chosen
                    )
                    + "\n"
                ),
            )
        elif feature == "docker-access":
            groups = h.command("id", "-nG", user, capture_output=True).stdout.split()
            if "docker" in groups:
                h.command("gpasswd", "-d", user, "docker")
            # With no baseline, retain the daemon and its running workloads.
            # Revoke the access grant only; recorded installs restore service state.
        elif feature == "headless-boot":
            p = h.path("/etc/omarchyutils-previous-target")
            target = p.read_text().strip() if p.exists() else "graphical.target"
            if target not in ["graphical.target", "multi-user.target"]:
                raise ValueError("Unknown saved boot target")
            h.command("systemctl", "set-default", target)
            h.command("systemctl", "enable", "sddm")
            remove("/usr/local/bin/gui")
            remove("/etc/omarchyutils-previous-target")
        elif feature == "no-suspend":
            remove("/etc/systemd/logind.conf.d/headless-server.conf")
            h.command(
                "systemctl",
                "unmask",
                "sleep.target",
                "suspend.target",
                "hibernate.target",
                "hybrid-sleep.target",
            )
        elif feature == "login-security":
            login_security(h, "password", user)
        elif feature == "network":
            path = h.path("/var/lib/omarchyutils/network-before.json")
            if not path.exists():
                raise ValueError(
                    "No saved previous NetworkManager settings exist; refusing to guess your prior connection"
                )
            saved = json.loads(path.read_text())
            argv = saved["restore_command"]
            if (
                argv[:5] != ["nmcli", "connection", "modify", "uuid", saved["profile"]]
                or len(argv) != 13
                or argv[5::2]
                != ["ipv4.method", "ipv4.addresses", "ipv4.gateway", "ipv4.dns"]
            ):
                raise ValueError("Invalid saved network recovery record")
            h.command(*argv)
            interface = (
                config.get("interface")
                or h.command(
                    "nmcli",
                    "-g",
                    "GENERAL.DEVICES",
                    "connection",
                    "show",
                    "uuid",
                    saved["profile"],
                    capture_output=True,
                ).stdout.strip()
            )
            if interface and re.fullmatch(r"[A-Za-z0-9_.:-]+", interface):
                h.command("nmcli", "device", "reapply", interface)
        elif feature == "swap-alt-super":
            p = "/etc/keyd/default.conf"
            values = {
                "leftmeta": ["leftalt", "layer(alt)"],
                "leftalt": ["leftmeta", "layer(meta)"],
                "rightmeta": ["rightalt", "layer(altgr)"],
                "rightalt": ["rightmeta", "layer(meta)"],
            }

            def clean(text):
                lines = []
                section = ""
                for line in text.splitlines(True):
                    if line.strip().startswith("["):
                        section = line.strip()
                    if section == "[main]" and "=" in line:
                        key, value = line.split("=", 1)
                        if value.split("#", 1)[0].strip() in values.get(
                            key.strip(), []
                        ):
                            continue
                    lines.append(line)
                return "".join(lines)

            edit(p, clean)
            if h.path(p).exists():
                h.command("keyd", "check", str(h.path(p)))
                h.command("systemctl", "restart", "keyd")
        elif feature == "ssh":
            p = "/etc/ssh/sshd_config.d/00-omarchyutils.conf"
            text = h.path(p).read_text() if h.path(p).exists() else ""
            remove(p)
            edit(
                "/etc/ssh/sshd_config",
                lambda s: s.replace(
                    "Include /etc/ssh/sshd_config.d/00-omarchyutils.conf\n", ""
                ),
            )
            h.command("sshd", "-t")
            h.command("systemctl", "disable", "--now", "sshd")
            match = re.search(r"(?m)^Port (\d+)$", text)
            if match:
                h.command("ufw", "--force", "delete", "allow", match[1] + "/tcp")
        elif feature == "disk-unlock":
            boot = h.path("/etc/default/limine")
            existing = boot.read_text() if boot.exists() else ""
            if "cryptkey=" not in existing:
                raise ValueError(
                    "No automatic-unlock command line is configured; nothing was changed"
                )
            keys = re.findall(r'cryptkey=rootfs:([^\s"\']+)', existing)
            if not keys:
                raise ValueError(
                    "Only literal rootfs key paths from this installer can be removed automatically"
                )

            def clean_files(text):
                text = re.sub(
                    r"(?ms)^# >>> OMARCHYUTILS UNLOCK FILE >>>\n.*?^# <<< OMARCHYUTILS UNLOCK FILE <<<\n?",
                    "",
                    text,
                )
                inside = False
                lines = []
                for line in text.splitlines(True):
                    if re.match(r"\s*FILES\+?=\(", line):
                        inside = True
                    if inside:
                        for key in keys:
                            line = re.sub(
                                r'(?<![A-Za-z0-9_./-])(?:["\']?)'
                                + re.escape(key)
                                + r'(?:["\']?)(?![A-Za-z0-9_./-])',
                                "",
                                line,
                            )
                    if inside and ")" in line:
                        inside = False
                    lines.append(line)
                return "".join(lines)

            edit(
                "/etc/default/limine", lambda s: re.sub(r'cryptkey=[^\s"\']+\s*', "", s)
            )
            for name in [
                "/etc/mkinitcpio.conf",
                "/etc/mkinitcpio.conf.d/omarchy_hooks.conf",
            ]:
                edit(name, clean_files)
            History(
                home,
                h.path("/var/lib/omarchyutils/wizard-history") / user,
                system=True,
                host=h,
            ).rebuild_boot()
            return {
                "backup": str(h.backup),
                "retained": "Private key file and LUKS slot retained for recovery. Boot now requires the existing passphrase.",
            }
        else:
            raise ValueError("No removal handler for " + feature)
    except BaseException:
        h.rollback()
        if feature == "disk-unlock":
            History(
                home,
                h.path("/var/lib/omarchyutils/wizard-history") / user,
                system=True,
                host=h,
            ).rebuild_boot()
        raise
    return {
        "backup": str(h.backup) if h.backup else None,
        "originals": "No pre-wizard baseline was recorded; removed this managed configuration.",
    }
