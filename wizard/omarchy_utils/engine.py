"""Read-only state probes, validated plans and explicit execution for every option."""

from __future__ import annotations

import json
import os
import pwd
import re
import subprocess
import sys
import tempfile
from dataclasses import asdict, dataclass
from pathlib import Path

from .actions import install_command
from .catalog import BY_ID, OPTIONS, GAMING_ALIASES
from .history import History
from .system import DEVELOPER_PACKAGES, validate

REPO = Path(__file__).resolve().parents[2]


def run_headless(argv):
    """Also make sudo calls inside legacy package/build helpers non-interactive."""
    with tempfile.TemporaryDirectory(prefix="omarchyutils-headless-") as directory:
        wrapper = Path(directory) / "sudo"
        wrapper.write_text('#!/bin/sh\nexec /usr/bin/sudo -n "$@"\n')
        wrapper.chmod(0o755)
        env = {
            **os.environ,
            "OMARCHYUTILS_HEADLESS": "1",
            "SUDO_ASKPASS": "/bin/false",
            "SSH_ASKPASS": "/bin/false",
            "PATH": directory + os.pathsep + os.environ.get("PATH", os.defpath),
        }
        return subprocess.run(
            argv,
            check=False,
            stdin=subprocess.DEVNULL,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            env=env,
        )


@dataclass
class Status:
    id: str
    state: str
    evidence: list[str]
    undo_available: bool = False
    undo_reason: str = ""

    def json(self):
        return asdict(self)


class Context:
    def __init__(self, home=None, root=Path("/"), run=subprocess.run):
        self.home = Path(home or Path.home())
        self.root = Path(root)
        self.state = (
            Path(os.environ.get("XDG_STATE_HOME", str(self.home / ".local/state")))
            if self.home == Path.home()
            else self.home / ".local/state"
        )
        self.run = run
        self.cache = {}
        self.user = pwd.getpwuid(os.getuid()).pw_name

    def path(self, name):
        return self.root / str(name).lstrip("/")

    def read(self, path):
        try:
            return Path(path).read_text()
        except FileNotFoundError:
            return ""

    def command(self, *argv):
        key = tuple(argv)
        if key not in self.cache:
            try:
                p = self.run(
                    list(argv),
                    text=True,
                    capture_output=True,
                    timeout=5,
                    stdin=subprocess.DEVNULL,
                )
                self.cache[key] = (p.returncode, p.stdout.strip(), p.stderr.strip())
            except (OSError, subprocess.TimeoutExpired) as e:
                self.cache[key] = (127, "", str(e))
        return self.cache[key]

    def active(self, service):
        return self.command("systemctl", "is-active", service)[1] == "active"


class Engine:
    def __init__(self, context=None):
        self.ctx = context or Context()

    def statuses(self, configs=None):
        self.ctx.cache.clear()
        return [self.describe(o.id, (configs or {}).get(o.id, {})) for o in OPTIONS]

    def describe(self, feature, config=None):
        row = self.status(feature, config)
        row.undo_available, row.undo_reason = self.undo_info(feature)
        return row

    def history(self, interactive=False):
        return History(
            self.ctx.home,
            self.ctx.state / "omarchyutils/wizard-history",
            interactive=interactive,
        )

    def has_history(self, feature):
        o = BY_ID[feature]
        receipt = (
            self.ctx.path("/var/lib/omarchyutils/wizard-history")
            / self.ctx.user
            / (feature + ".json")
            if o.system
            else self.history().receipt(feature)
        )
        try:
            return receipt.exists()
        except OSError:
            return True

    def undo_info(self, feature):
        o = BY_ID[feature]
        receipt = (
            self.ctx.path("/var/lib/omarchyutils/wizard-history")
            / self.ctx.user
            / (feature + ".json")
            if o.system
            else self.history().receipt(feature)
        )
        try:
            recorded = receipt.exists()
        except OSError:
            return (
                True,
                "Privileged undo history is checked after authentication; managed removal is available when no baseline exists.",
            )
        if feature == "docker-access":
            return True, (
                "Restore recorded Docker service state and group membership; this may stop containers if Docker was originally off."
                if recorded
                else "Revoke Docker-group access. Keep the Docker daemon and running containers because no earlier service baseline is available."
            )
        if not recorded and feature == "ssh":
            return (
                True,
                "Disable SSH and remove this installer’s port rule. This can end remote SSH access; other firewall rules are retained.",
            )
        if not recorded and feature == "headless-boot":
            return (
                True,
                "Restore the saved boot target (or graphical boot when unknown), enable SDDM for the next boot and remove the managed gui launcher.",
            )
        if not recorded and feature == "login-security":
            return (
                True,
                "Return to password login and remove the autologin lock hook. The current desktop stays open.",
            )
        if not recorded and feature == "no-suspend":
            return (
                True,
                "Unmask sleep targets and remove the managed lid/power policy. Logind changes take effect on reboot.",
            )
        if recorded and feature == "disk-unlock":
            return (
                True,
                "Restore earlier boot/login files and rebuild images. Added private keys and LUKS slots are retained; the existing passphrase may be needed at the next boot.",
            )
        if recorded:
            return (
                True,
                "Restore the last recorded change. Later edits are merged; overlapping edits stop undo before files are replaced.",
            )
        if feature == "bluetooth-cache":
            return False, "No saved routing-state backup is available yet."
        if (
            feature == "network"
            and not self.ctx.path("/var/lib/omarchyutils/network-before.json").exists()
        ):
            return (
                False,
                "No saved earlier network profile exists; undo will not guess the previous connection.",
            )
        if feature in ["developer-tools", "remote-tools", "packages"]:
            return (
                True,
                "No earlier package baseline exists: undo removes the selected bundle using the package manager’s dependency checks.",
            )
        if feature == "disk-unlock":
            return (
                True,
                "Remove automatic-unlock boot configuration and rebuild images. Retain the private key and LUKS slot for recovery; the existing passphrase is needed at boot.",
            )
        return (
            True,
            "Older installation: remove only managed customization. No pre-install baseline is available; application data and unrelated settings are retained.",
        )

    def status(self, feature, config=None):
        c = self.ctx
        config = config or {}
        home = c.home

        def result(applied, *facts, partial=False):
            return Status(
                feature,
                "applied" if applied else ("partial" if partial else "missing"),
                list(facts),
            )

        try:
            bindings = c.read(home / ".config/hypr/bindings.lua")
            main = c.read(home / ".config/hypr/hyprland.lua")
            if feature in {
                "themify",
                "confirm-close",
                "zen-app",
                "steam-shaders",
                "game-mode",
                "game-center",
                "bluetooth-cache",
                "legacy-menu-favs",
            }:
                if feature == "themify":
                    rc, out, _ = c.command("pacman", "-Qq", "themify")
                    hook = home / ".config/omarchy/hooks/theme-set.d/80-themify"
                    return result(
                        not rc and hook.exists(),
                        "Themify package and theme hook checked.",
                        partial=not rc or hook.exists(),
                    )
                if feature == "confirm-close":
                    return result(
                        (home / ".config/hypr/scripts/confirm-close-window").exists()
                        and "BEGIN omarchy-utils confirm-close-window" in bindings,
                        "Managed confirmation helper and binding checked.",
                    )
                if feature == "zen-app":
                    return result(
                        (home / ".local/bin/zen-app").exists()
                        and (
                            home
                            / ".mozilla/native-messaging-hosts/io.omarchyutils.zen_app.json"
                        ).exists(),
                        "Zen launcher and native messaging registration checked; browser extension setup is user-controlled.",
                    )
                if feature == "steam-shaders":
                    unit = (
                        home / ".config/systemd/user/shader-watcher.service"
                    ).exists()
                    active = (
                        c.command(
                            "systemctl", "--user", "is-active", "shader-watcher.service"
                        )[1]
                        == "active"
                    )
                    plugin = (
                        home
                        / ".config/omarchy/plugins/omarchyutils.shader-watcher/Widget.qml"
                    ).exists()
                    return result(
                        unit and active and plugin,
                        "Steam shader applet, user unit and active service checked.",
                        partial=unit or plugin,
                    )
                if feature == "game-mode":
                    unit = (home / ".config/systemd/user/game-mode.service").exists()
                    active = c.command("systemctl", "--user", "is-active", "game-mode.service")[1] == "active"
                    plugin = (home / ".config/omarchy/plugins/omarchyutils.game-mode/Widget.qml").exists()
                    return result(
                        unit and active and plugin,
                        "Game mode tray applet, recovery-capable user unit and active supervisor checked.",
                        partial=unit or plugin,
                    )
                if feature == "game-center":
                    units = all((home / ".config/systemd/user" / name).exists()
                                for name in ("game-mode.service", "shader-watcher.service"))
                    active = all(c.command("systemctl", "--user", "is-active", name)[1] == "active"
                                 for name in ("game-mode.service", "shader-watcher.service"))
                    plugin = (home / ".config/omarchy/plugins/omarchyutils.game-center/Widget.qml").exists()
                    return result(
                        units and active and plugin,
                        "Unified Game Center and both active worker services checked.",
                        partial=units or plugin,
                    )
                if feature == "bluetooth-cache":
                    return result(
                        self.history().receipt(feature).exists(),
                        "Routing-state repair is an on-demand action; its last saved undo record is checked.",
                    )
                rc, version, _ = c.command("omarchy", "version")
                if not rc and not version.startswith("3."):
                    return Status(
                        feature,
                        "unknown",
                        [
                            "Unavailable on Omarchy 4+: the built-in menu already provides these actions."
                        ],
                    )
                return result(
                    any((home / ".local/share/applications").glob("omarchy-*.desktop")),
                    "Legacy favourites launcher files checked.",
                )
            if feature in ["bindings", "remember-geometry", "macos-super-k"]:
                module = {
                    "bindings": "window-cycle",
                    "remember-geometry": "window-geometry",
                    "macos-super-k": "macos-shortcuts",
                }[feature]
                helper = home / f".config/hypr/omarchyutils-{module}.lua"
                actual = c.read(helper)
                source = c.read(REPO / f"floating-desktop/{module}.lua")
                loaded = bool(
                    re.search(
                        r'(?m)^\s*require\(["\']hypr\.omarchyutils-'
                        + re.escape(module)
                        + r'["\']\)\.install\(\)\s*(?:--.*)?$',
                        bindings,
                    )
                )
                current = actual == source
                if feature == "bindings":
                    active_lines = "\n".join(
                        line
                        for line in bindings.splitlines()
                        if not line.lstrip().startswith("--")
                    )
                    loaded = bool(
                        re.search(
                            r'(?m)^\s*local floating_cycle = require\(["\']hypr\.omarchyutils-window-cycle["\']\)',
                            active_lines,
                        )
                    )
                    loaded = loaded and all(
                        call in active_lines
                        for call in [
                            "floating_cycle.next(false)",
                            "floating_cycle.next(true)",
                            'require("hypr.omarchyutils-titlebar-fit").prepare_buttons()',
                        ]
                    )
                    loaded = loaded and bool(
                        re.search(
                            r'(?m)^\s*require\(["\']hypr\.omarchyutils-titlebar-fit["\']\)\.install\(\)',
                            main,
                        )
                    )
                    current = current and c.read(
                        home / ".config/hypr/omarchyutils-titlebar-fit.lua"
                    ) == c.read(REPO / "floating-desktop/titlebar-fit.lua")
                return result(
                    loaded and current,
                    "Loaded user module matches current implementation."
                    if loaded and current
                    else "Requires the loaded bindings entry and current helper.",
                    partial=loaded,
                )
            if feature == "dock":
                text = c.read(home / ".config/omarchy/shell.json")
                shell = json.loads(text or "{}")
                enabled = any(
                    p.get("id") == "omarchyutils.dock" for p in shell.get("plugins", [])
                ) and "omarchyutils.dock" not in shell.get("disabledPlugins", [])
                target = home / ".config/omarchy/plugins/omarchyutils.dock"
                current = all(
                    c.read(target / p.name) == p.read_text()
                    for p in (REPO / "floating-desktop/dock").iterdir()
                    if p.is_file()
                )
                return result(
                    enabled and current,
                    "Refined dock enabled and current."
                    if enabled and current
                    else "User dock plugin/configuration needs installation or refresh.",
                    partial=enabled,
                )
            if feature == "rounding":
                rc, out, _ = c.command(
                    "hyprctl", "-j", "getoption", "decoration:rounding"
                )
                wanted = int(config.get("pixels", 5))
                if rc:
                    return Status(
                        feature,
                        "unknown",
                        [
                            "Hyprland IPC is unavailable; runtime rounding cannot be verified."
                        ],
                    )
                actual = json.loads(out).get("int")
                return result(
                    actual == wanted,
                    f"Runtime radius: {actual}px; requested: {wanted}px.",
                )
            if feature == "natural-scroll":
                values = []
                for key in ["input:natural_scroll", "input:touchpad:natural_scroll"]:
                    rc, out, _ = c.command("hyprctl", "-j", "getoption", key)
                    if rc:
                        return Status(
                            feature, "unknown", ["Hyprland IPC is unavailable."]
                        )
                    values.append(bool(json.loads(out).get("int")))
                return result(
                    all(values),
                    f"Mouse: {'natural' if values[0] else 'standard'}; touchpad: {'natural' if values[1] else 'standard'}.",
                    partial=any(values),
                )
            if feature == "nvim":
                options = c.read(home / ".config/nvim/lua/config/options.lua")
                maps = c.read(home / ".config/nvim/lua/config/keymaps.lua")
                opt = 'vim.opt.whichwrap:append("<,>,[,]")' in options
                key = "Move down or to end of final line" in maps
                return result(
                    opt and key,
                    "Arrow wrapping and final-line Down mapping checked in Neovim config.",
                    partial=opt or key,
                )
            if feature in ["dock-cycle", "display-scale"]:
                marker = "DOCK CYCLE" if feature == "dock-cycle" else "DISPLAY SCALE"
                found = "OMARCHYUTILS FLOATING DESKTOP " + marker in bindings
                return result(
                    found,
                    "Managed shortcut block "
                    + ("present." if found else "not installed."),
                )
            if feature == "capture-session":
                state = c.state / "omarchyutils/startup-apps.json"
                launch = home / ".local/bin/omarchyutils-restore-session"
                auto = c.read(home / ".config/hypr/autostart.lua")
                record = json.loads(c.read(state) or "{}")
                apps = record.get("applications", [])
                valid = (
                    bool(apps)
                    and launch.is_file()
                    and "omarchyutils-restore-session" in auto
                )
                return result(
                    valid,
                    f"{len(apps)} app/workspace entries; autostart "
                    + ("enabled." if valid else "not fully installed."),
                    partial=bool(apps),
                )
            if feature == "swap-alt-super":
                text = c.read(c.path("/etc/keyd/default.conf"))
                from importlib.util import module_from_spec, spec_from_file_location

                spec = spec_from_file_location(
                    "omarchy_keyd", REPO / "floating-desktop/macos_keys.py"
                )
                module = module_from_spec(spec)
                spec.loader.exec_module(module)
                configured = (
                    bool(text)
                    and module.swapped_config(text, preserve_legacy=True) == text
                )
                active = c.active("keyd")
                enabled = c.command("systemctl", "is-enabled", "keyd")[1] == "enabled"
                return result(
                    configured and active and enabled,
                    f"Key map: {'swapped' if configured else 'not configured'}; keyd: {'active' if active else 'inactive'}, {'enabled' if enabled else 'not enabled'}.",
                    partial=configured or active,
                )
            if feature in [
                "btop",
                "vesktop",
                "developer-tools",
                "remote-tools",
                "packages",
            ]:
                rc, installed, err = c.command("pacman", "-Qq")
                if rc:
                    return Status(
                        feature,
                        "unknown",
                        ["Package database unavailable: " + err[:150]],
                    )
                names = set(installed.splitlines())
                if feature == "developer-tools":
                    wanted = list(DEVELOPER_PACKAGES)
                elif feature == "remote-tools":
                    wanted = ["rsync", "mosh"]
                elif feature == "packages":
                    wanted = config.get("packages", [])
                    if isinstance(wanted, str):
                        wanted = wanted.split()
                else:
                    wanted = [feature]
                if feature == "vesktop":
                    wanted = ["vesktop-bin"] if "vesktop-bin" in names else ["vesktop"]
                if not wanted:
                    return Status(
                        feature,
                        "unknown",
                        ["Choose package names to check their installation."],
                    )
                missing = [p for p in wanted if p not in names]
                if feature in ["btop"]:
                    menu = c.read(
                        home / ".config/omarchy/extensions/omarchy-menu.jsonc"
                    )
                    entry = ('"' + feature + '"') in menu
                    return result(
                        not missing and entry,
                        "Package "
                        + ("installed" if not missing else "missing")
                        + "; menu entry "
                        + ("present." if entry else "missing."),
                        partial=not missing or entry,
                    )
                if feature == "vesktop":
                    overrides = list(
                        (home / ".local/share/applications").glob("*iscord*.desktop")
                    )
                    rewired = any("vesktop" in c.read(p) for p in overrides)
                    return result(
                        not missing and rewired,
                        "Vesktop package and redirected Discord launcher checked.",
                        partial=not missing,
                    )
                return result(
                    not missing,
                    ("All " + str(len(wanted)) + " packages installed.")
                    if not missing
                    else "Missing: " + ", ".join(missing),
                    partial=len(missing) < len(wanted),
                )
            if feature == "persistent-journal":
                rc, out, err = c.command(
                    "systemd-analyze", "cat-config", "systemd/journald.conf"
                )
                if rc:
                    return Status(
                        feature,
                        "unknown",
                        ["Effective journald config unavailable: " + err[:140]],
                    )
                values = {}
                for line in out.splitlines():
                    if "=" in line and not line.lstrip().startswith("#"):
                        k, v = line.split("=", 1)
                        values[k.strip()] = v.strip()
                wanted = {
                    "Storage": "persistent",
                    "SystemMaxUse": "2G",
                    "SystemKeepFree": "2G",
                    "SystemMaxFileSize": "128M",
                    "MaxRetentionSec": "1month",
                }
                ok = (
                    all(values.get(k) == v for k, v in wanted.items())
                    and c.path("/var/log/journal").is_dir()
                )
                return result(
                    ok,
                    "Effective journal settings: "
                    + ", ".join(k + "=" + values.get(k, "default") for k in wanted),
                    partial=values.get("Storage") == "persistent",
                )
            if feature == "ssh":
                active = c.active("sshd")
                enabled = c.command("systemctl", "is-enabled", "sshd")[1] == "enabled"
                fw = c.active("ufw")
                port = int(config.get("port", 22))
                rc, listening, _ = c.command(
                    "ss", "-H", "-ltn", "sport", "=", ":" + str(port)
                )
                rc2, rules, _ = c.command("sudo", "-n", "ufw", "status")
                facts = [
                    f"SSH: {'active' if active else 'inactive'}, {'enabled' if enabled else 'not enabled'}; requested port: {port}."
                ]
                if rc or rc2:
                    return Status(
                        feature,
                        "partial" if active or enabled else "unknown",
                        facts
                        + [
                            "Listening port or effective firewall rules could not be verified without additional access."
                        ],
                    )
                allowed = bool(re.search(r"(?m)^" + str(port) + r"/tcp\s+ALLOW", rules))
                return result(
                    active and enabled and fw and bool(listening) and allowed,
                    *facts,
                    f"Listening: {bool(listening)}; firewall allowance: {allowed}.",
                    partial=active or enabled,
                )
            if feature == "network":
                profile = config.get("profile")
                if not profile and config.get("interface"):
                    rc, profile, _ = c.command(
                        "nmcli",
                        "-g",
                        "GENERAL.CON-UUID",
                        "device",
                        "show",
                        config["interface"],
                    )
                    if rc:
                        return Status(
                            feature,
                            "unknown",
                            ["Could not read the selected interface profile."],
                        )
                if profile:
                    profiles = [profile]
                else:
                    rc, out, err = c.command(
                        "nmcli", "-g", "UUID", "connection", "show", "--active"
                    )
                    if rc:
                        return Status(
                            feature,
                            "unknown",
                            ["NetworkManager state unavailable: " + err[:120]],
                        )
                    profiles = out.splitlines()[:8]
                manual = []
                for profile in profiles:
                    rc, out, _ = c.command(
                        "nmcli",
                        "-g",
                        "ipv4.method",
                        "connection",
                        "show",
                        "uuid",
                        profile,
                    )
                    if not rc and out == "manual":
                        matches = True
                        for field in ["address", "gateway", "dns"]:
                            if config.get(field):
                                prop = {
                                    "address": "addresses",
                                    "gateway": "gateway",
                                    "dns": "dns",
                                }[field]
                                code, value, _ = c.command(
                                    "nmcli",
                                    "-g",
                                    "ipv4." + prop,
                                    "connection",
                                    "show",
                                    "uuid",
                                    profile,
                                )
                                matches = (
                                    matches and not code and value == config[field]
                                )
                        if matches:
                            manual.append(profile)
                return result(
                    bool(manual),
                    "Static IPv4 "
                    + (
                        "present on "
                        + str(len(manual))
                        + " active/selected profile(s)."
                        if manual
                        else "not found on active/selected profiles."
                    ),
                )
            if feature == "authorized-key":
                text = c.read(home / ".ssh/authorized_keys")
                keys = [
                    l for l in text.splitlines() if l and not l.lstrip().startswith("#")
                ]
                chosen = config.get("public_key", "").split()[:2]
                present = (
                    any(l.split()[:2] == chosen for l in keys) if chosen else bool(keys)
                )
                return result(
                    present,
                    f"{len(keys)} authorized public key entries; "
                    + (
                        "requested key checked."
                        if chosen
                        else "choose a key for exact matching."
                    ),
                )
            if feature == "passwordless-sudo":
                rc, out, err = c.command("sudo", "-n", "-l")
                if rc:
                    return Status(
                        feature,
                        "unknown",
                        ["Cannot inspect sudo policy without authentication."],
                    )
                found = bool(re.search(r"NOPASSWD:\s*ALL(?:\s|$)", out))
                return result(
                    found,
                    "Unrestricted passwordless sudo "
                    + (
                        "is granted."
                        if found
                        else "was not found in the effective policy."
                    ),
                )
            if feature == "docker-access":
                active = c.active("docker")
                rc, groups, _ = c.command("id", "-nG", c.user)
                member = "docker" in groups.split()
                return result(
                    active and member,
                    f"Docker: {'active' if active else 'inactive'}; user group: {'present' if member else 'missing'}. A new login may be needed.",
                    partial=active or member,
                )
            if feature == "headless-boot":
                rc, target, _ = c.command("systemctl", "get-default")
                rc2, sddm, _ = c.command("systemctl", "is-enabled", "sddm")
                if rc:
                    return Status(
                        feature, "unknown", ["Default boot target could not be read."]
                    )
                launcher = c.path("/usr/local/bin/gui").exists()
                ok = target == "multi-user.target" and sddm != "enabled" and launcher
                return result(
                    ok,
                    f"Default target: {target}; SDDM: {sddm}; gui launcher: {'present' if launcher else 'missing'}.",
                    partial=target == "multi-user.target",
                )
            if feature == "no-suspend":
                states = [
                    c.command("systemctl", "is-enabled", unit + ".target")[1]
                    for unit in ["sleep", "suspend", "hibernate", "hybrid-sleep"]
                ]
                policy = c.read(
                    c.path("/etc/systemd/logind.conf.d/headless-server.conf")
                )
                ok = (
                    all(s == "masked" for s in states)
                    and "HandleLidSwitch=ignore" in policy
                )
                return result(
                    ok,
                    f"{states.count('masked')} of 4 sleep targets masked; lid policy "
                    + (
                        "present." if "HandleLidSwitch=ignore" in policy else "missing."
                    ),
                    partial="masked" in states,
                )
            if feature == "login-security":
                text = c.read(c.path("/etc/sddm.conf"))
                match = re.search(r"(?m)^User=(.*)$", text)
                lock = (
                    "hypr_add_autolock" in main
                    or "Auto-lock screen after autologin"
                    in c.read(home / ".config/hypr/autostart.lua")
                )
                if not match:
                    return Status(
                        feature,
                        "unknown",
                        [
                            "SDDM policy may be in another drop-in; choose a policy to configure it explicitly."
                        ],
                    )
                actual = (
                    "password"
                    if not match[1].strip()
                    else "lock"
                    if lock
                    else "autologin"
                )
                return result(
                    actual == config.get("mode", "lock"),
                    "Detected login policy: " + actual + ".",
                )
            if feature == "disk-unlock":
                text = c.read(c.path("/etc/default/limine"))
                configs = c.read(c.path("/etc/mkinitcpio.conf")) + c.read(
                    c.path("/etc/mkinitcpio.conf.d/omarchy_hooks.conf")
                )
                if "cryptkey=" in text and (
                    "cryptkey.bin" in configs or "OMARCHYUTILS UNLOCK FILE" in configs
                ):
                    return Status(
                        feature,
                        "partial",
                        [
                            "Boot config references an unlock key. LUKS slot membership requires privileged verification; not claimed as fully applied."
                        ],
                    )
                return result(
                    False,
                    "No matching managed automatic-unlock boot configuration detected.",
                )
            return Status(feature, "unknown", ["No detector available."])
        except Exception as e:  # noqa: BLE001 — isolate unavailable/broken probes
            return Status(feature, "unknown", [str(e)[:250]])

    def plan(self, features, configs=None, interactive=False, undo=False):
        configs = configs or {}
        features = list(dict.fromkeys(GAMING_ALIASES.get(feature, feature) for feature in features))
        configs = {GAMING_ALIASES.get(feature, feature): value for feature, value in configs.items()}
        steps = []
        errors = []
        if not features:
            errors.append("Select at least one option.")
        for feature in dict.fromkeys(features):
            if feature not in BY_ID:
                errors.append("Unknown option: " + feature)
                continue
            o = BY_ID[feature]
            config = {p.name: p.default for p in o.parameters}
            config.update(configs.get(feature, {}))
            unknown = set(config) - {p.name for p in o.parameters}
            if unknown:
                errors.append(
                    feature + ": unknown fields: " + ", ".join(sorted(unknown))
                )
            for p in o.parameters:
                if (
                    p.required
                    and (
                        not undo
                        or (
                            feature in ["packages", "authorized-key"]
                            and not self.has_history(feature)
                        )
                    )
                    and (config[p.name] is None or str(config[p.name]).strip() == "")
                ):
                    errors.append(feature + ": " + p.name + " is required")
                if p.choices and config[p.name] not in p.choices:
                    errors.append(feature + ": invalid " + p.name)
                if p.kind == "int":
                    try:
                        config[p.name] = int(config[p.name])
                    except (ValueError, TypeError):
                        errors.append(feature + ": " + p.name + " must be an integer")
            try:
                if o.system and not undo:
                    validate(feature, config, self.ctx.user, interactive)
                elif feature == "rounding" and not 0 <= int(config["pixels"]) <= 999:
                    raise ValueError("Radius must be 0–999 pixels")
            except (ValueError, TypeError, KeyError) as e:
                errors.append(feature + ": " + str(e))
            if undo:
                available, reason = self.undo_info(feature)
                if not available:
                    errors.append(feature + ": " + reason)
            if feature == "legacy-menu-favs" and not undo:
                rc, version, _ = self.ctx.command("omarchy", "version")
                if not rc and not version.startswith("3."):
                    errors.append(
                        "Legacy launcher favourites are unavailable on Omarchy 4+; use its built-in menu."
                    )
            if o.system:
                argv = [
                    "/usr/bin/python3",
                    str(REPO / "wizard/scripts/system-options.py"),
                    feature,
                    "--config-json",
                    json.dumps(config),
                    "--user",
                    self.ctx.user,
                    "--yes",
                ]
                if undo:
                    argv.append("--undo")
                if interactive:
                    argv.append("--interactive")
                if os.geteuid() != 0:
                    argv = ["sudo", *([] if interactive else ["-n"]), *argv]
            elif undo:
                argv = [
                    "/usr/bin/python3",
                    str(REPO / "wizard/scripts/user-options.py"),
                    feature,
                    "--config-json",
                    json.dumps(config),
                    "--yes",
                ]
                if interactive:
                    argv.append("--interactive")
            elif o.installer:
                argv = install_command(o)
            else:
                argv = [
                    "/bin/bash",
                    str(REPO / "wizard/scripts/quattro-refinements.sh"),
                    o.flag,
                ]
                if feature == "rounding":
                    argv.append(str(config["pixels"]))
                argv += ["--yes", "--no-launch"]
            steps.append(
                {
                    "id": feature,
                    "title": o.title,
                    "administrator": o.system or feature == "swap-alt-super",
                    "config": config,
                    "command": argv,
                    "effect": self.undo_info(feature)[1] if undo else o.effect,
                    "action": "undo" if undo else "apply",
                    "before": self.describe(feature, config).json(),
                }
            )
        return {
            "ok": not errors,
            "schema": 1,
            "user": self.ctx.user,
            "action": "undo" if undo else "apply",
            "steps": steps,
            "errors": errors,
        }

    def apply(
        self,
        features,
        configs=None,
        *,
        yes=False,
        interactive=False,
        execute=None,
        undo=False,
    ):
        if not yes:
            raise ValueError(
                "Applying changes requires --yes or confirmation in the TUI"
            )
        if execute is None and self.ctx.home.resolve() != Path.home().resolve():
            raise ValueError(
                "An alternate --home is read-only; run as the target desktop user to apply"
            )
        plan = self.plan(features, configs, interactive, undo=undo)
        if not plan["ok"]:
            return {"ok": False, "errors": plan["errors"], "results": []}
        results = []
        # Every input is validated before the first command. Execute sequentially;
        # File edits are backed up; packages/services may remain after a failure.
        # Stop on the first failed option, keeping earlier successful options.
        for step in plan["steps"]:
            argv = step["command"]
            history = self.history(interactive)
            before = (
                history.capture(step["id"], step["config"])
                if not execute and not undo and not BY_ID[step["id"]].system
                else None
            )
            try:
                if execute:
                    p = execute(argv)
                elif interactive:
                    p = subprocess.run(argv, check=False)
                else:
                    p = run_headless(argv)
                    if p.stdout:
                        print(p.stdout, file=sys.stderr, end="")
            except OSError as e:
                return {
                    "ok": False,
                    "results": results,
                    "errors": [step["id"] + ": " + str(e)],
                }
            if before is not None:
                history.finish(
                    step["id"],
                    step["config"],
                    before,
                    history.capture(step["id"], step["config"]),
                )
            self.ctx.cache.clear()
            results.append(
                {
                    "id": step["id"],
                    "exit_code": p.returncode,
                    "status": self.describe(step["id"], step["config"]).json(),
                }
            )
            if p.returncode:
                return {
                    "ok": False,
                    "results": results,
                    "errors": [
                        "Stopped after "
                        + step["id"]
                        + " failed; inspect its backend output and backup."
                    ],
                }
        return {"ok": True, "results": results, "errors": []}

    def undo(self, features, configs=None, **kwargs):
        return self.apply(features, configs, undo=True, **kwargs)
