"""One option catalog for the dashboard, configuration forms and headless CLI."""

from dataclasses import asdict, dataclass


@dataclass(frozen=True)
class Parameter:
    name: str
    label: str
    default: object = ""
    required: bool = False
    choices: tuple = ()
    help: str = ""
    kind: str = "text"


@dataclass(frozen=True)
class Option:
    id: str
    title: str
    group: str
    summary: str
    explanation: str
    flag: str = ""
    installer: str = ""
    system: bool = False
    parameters: tuple = ()
    effect: str = "Changes are backed up before application."

    @property
    def section(self):
        return (
            "Unattended Server"
            if self.group in {"Workstation", "Access", "Boot"}
            else "UX Refinements"
        )

    def json(self):
        return {**asdict(self), "section": self.section}


OPTIONS = (
    Option(
        "dock",
        "Refined dock",
        "Desktop",
        "Theme-aware dock with running-app indicators.",
        "A user-owned Omarchy dock with theme-accent fallback icons, Themify artwork, 95% background and flush-bottom placement. Installs Themify and its theme-change confirmation hook.",
        "--dock",
    ),
    Option(
        "bindings",
        "Window focus & title bars",
        "Desktop",
        "Stable window cycling and double-click fit.",
        "SUPER+TAB cycles this workspace. SUPER+grave cycles the same app across workspaces. Double-click the title bar to fit the usable display, then restore.",
        "--bindings",
    ),
    Option(
        "remember-geometry",
        "Remember floating geometry",
        "Desktop",
        "Keep window positions through toggles and reopening.",
        "Remembers per-app/workspace slots across tiled/floating changes, reopening and reloads. Handles multiple windows and clamps to changed monitor layouts.",
        "--remember-geometry",
    ),
    Option(
        "rounding",
        "Window corner radius",
        "Desktop",
        "Choose the desktop window rounding.",
        "Overrides the effective Hyprland corner radius without editing packaged theme files.",
        "--rounding",
        parameters=(Parameter("pixels", "Corner radius", 5, kind="int"),),
    ),
    Option(
        "dock-cycle",
        "Dock visibility shortcut",
        "Desktop",
        "CTRL+SHIFT+D cycles three dock modes.",
        "Cycle hidden, visible and auto-hidden dock states.",
        "--dock-cycle",
    ),
    Option(
        "display-scale",
        "Display scaling shortcuts",
        "Desktop",
        "ALT+CTRL+SHIFT with −/+ changes display scale.",
        "Uses Omarchy monitor scaling commands for the focused display.",
        "--display-scale",
    ),
    Option(
        "capture-session",
        "Reopen current apps at login",
        "Desktop",
        "Capture and restore apps on their workspaces.",
        "Snapshots launchers and workspace placement, including scratchpad. Does not save terminal commands, documents or browser tabs. Unmapped launchers are reported instead of silently skipped.",
        "--capture-session",
    ),
    Option(
        "natural-scroll",
        "Natural scrolling",
        "Input",
        "Reverse mouse and touchpad scroll direction.",
        "Explicitly enables natural scrolling for both mouse wheel and touchpad. This desktop preference has moved out of unattended setup.",
        "--natural-scroll",
    ),
    Option(
        "swap-alt-super",
        "Mac-style modifier keys",
        "Input",
        "Swap left/right ALT and SUPER with keyd.",
        "System-wide modifier swap, including outside Hyprland. Existing keyd customizations are retained; sudo is used only when setup is needed.",
        "--swap-alt-super",
        system=True,
        effect="May require administrator authentication; system keyd backups are printed separately.",
    ),
    Option(
        "macos-super-k",
        "Mac-style SUPER+K",
        "Input",
        "Send CTRL+K; relocate shortcut help.",
        "SUPER+K sends balanced Ctrl+K events. Keybindings Help moves to ALT+SUPER+K, Tmux Help to CTRL+ALT+SUPER+K. Herdr Help is preserved.",
        "--macos-super-k",
    ),
    Option(
        "nvim",
        "Neovim arrow-key wrapping",
        "Input",
        "Arrow keys cross lines; Down reaches the final line end.",
        "Appends missing options.lua/keymaps.lua settings. Other Neovim configuration is preserved. New editor sessions pick up the changes.",
        "--nvim",
    ),
    Option(
        "vesktop",
        "Discord through Vesktop",
        "Applications",
        "Install Vesktop and preserve the Discord launcher.",
        "Installs vesktop-bin through the AUR, reuses Discord artwork and redirects Discord shortcuts. Hides the duplicate Vesktop launcher.",
        "--vesktop",
    ),
    Option(
        "btop",
        "Btop menu shortcut",
        "Applications",
        "Open the system monitor from Omarchy.",
        "Adds a Btop menu entry without overwriting menu comments or custom entries.",
        "--btop",
    ),
    Option(
        "developer-tools",
        "Developer tooling",
        "Workstation",
        "Python environments, build tools and diagnostics.",
        "Installs python-pip, python-virtualenv, python-pipx, base-devel, nvtop, iotop, lm_sensors and smartmontools. Available in both setup flows. Does not change Docker access.",
        system=True,
        effect="Installs missing packages. Package installations are not automatically uninstalled by file rollback.",
    ),
    Option(
        "persistent-journal",
        "Persistent system logs",
        "Workstation",
        "Keep bounded logs across reboots.",
        "Shared by both setup flows: persistent journald storage, 2GB cap, 2GB kept free, 128MB files and one-month retention. Flushes the journal after activation.",
        system=True,
    ),
    Option(
        "packages",
        "Additional packages",
        "Workstation",
        "Install an explicit list of Arch packages.",
        "Uses existing package databases without refreshing them or bypassing Omarchy updates.",
        system=True,
        parameters=(
            Parameter(
                "packages",
                "Package names",
                "",
                True,
                help="Space-separated official repository package names.",
            ),
        ),
    ),
    Option(
        "remote-tools",
        "Remote shell utilities",
        "Access",
        "Install rsync and mosh.",
        "Adds file synchronization and resilient SSH sessions for unattended work.",
        system=True,
    ),
    Option(
        "network",
        "Static network profile",
        "Access",
        "Configure a saved NetworkManager profile.",
        "Updates one connection UUID. An inactive Wi-Fi profile remains inactive; an active profile is reapplied and may briefly interrupt networking.",
        system=True,
        parameters=(
            Parameter("interface", "Network interface", "", True),
            Parameter(
                "address",
                "Static address / prefix",
                "",
                True,
                help="Example: 192.168.1.40/24",
            ),
            Parameter("gateway", "Gateway", "", True),
            Parameter(
                "profile",
                "Saved profile UUID",
                "",
                help="Required for inactive profiles; otherwise uses the interface’s active profile.",
            ),
            Parameter("dns", "DNS servers", "", help="Defaults to the gateway."),
        ),
    ),
    Option(
        "ssh",
        "SSH service & firewall",
        "Access",
        "Enable SSH on a chosen port.",
        "Installs OpenSSH/UFW, validates sshd config, opens the selected port before restarting SSH and enables the firewall. Existing allow rules and listening ports are retained.",
        system=True,
        parameters=(Parameter("port", "SSH port", 22, kind="int"),),
    ),
    Option(
        "authorized-key",
        "SSH authorized key",
        "Access",
        "Append one public key to your authorized keys.",
        "Keeps existing keys and enforces private SSH directory/file permissions. Never accepts a private key.",
        system=True,
        parameters=(Parameter("public_key", "SSH public key", "", True),),
    ),
    Option(
        "passwordless-sudo",
        "Passwordless sudo",
        "Access",
        "Explicitly grant unrestricted sudo to this user.",
        "Creates a dedicated sudoers entry and checks it with visudo. This grants passwordless root access; it is never included in a preset.",
        system=True,
        effect="Grants unrestricted NOPASSWD: ALL to the selected desktop user.",
    ),
    Option(
        "docker-access",
        "Docker service & access",
        "Access",
        "Enable Docker and grant Docker-group membership.",
        "Separate from developer packages. Docker-group membership is root-equivalent and takes effect after login.",
        system=True,
        effect="Enables Docker and changes group membership; requires a new login.",
    ),
    Option(
        "headless-boot",
        "Boot to a text console",
        "Boot",
        "Start the desktop on demand with gui.",
        "Selects multi-user.target, disables SDDM at boot and installs a guarded gui launcher for local TTY sessions. GPU drivers remain available.",
        system=True,
        effect="Changes the next boot. It does not stop your current desktop.",
    ),
    Option(
        "no-suspend",
        "Unattended power policy",
        "Boot",
        "Disable sleep and ignore lid/power-button events.",
        "Masks suspend/hibernate targets and configures logind for an unattended server. Logind changes take effect on reboot; the current session is not restarted.",
        system=True,
        effect="System-wide server power policy; laptop lid close will no longer suspend.",
    ),
    Option(
        "login-security",
        "Login security",
        "Boot",
        "Choose a login prompt or lock after autologin.",
        "Keeps boot/login policy with unattended setup. Choose password login, autologin followed by locking, or explicitly unprotected autologin.",
        system=True,
        parameters=(
            Parameter(
                "mode",
                "Login policy",
                "lock",
                choices=("lock", "password", "autologin"),
            ),
        ),
        effect="Changes SDDM login policy for the next login; no display-manager restart.",
    ),
    Option(
        "disk-unlock",
        "Automatic disk unlock",
        "Boot",
        "Enroll a key and configure encrypted-root boot.",
        "Creates a private random key, enrolls it in the specified LUKS device, preserves initramfs FILES entries, updates Limine and rebuilds boot images. Keeps the existing passphrase. Enrollment requires a terminal passphrase or an existing unlock key file.",
        system=True,
        parameters=(
            Parameter(
                "device",
                "LUKS block device",
                "",
                True,
                help="Encrypted device, for example /dev/nvme0n1p2.",
            ),
            Parameter("keyfile", "New boot key path", "/root/cryptkey.bin", True),
            Parameter(
                "existing_keyfile",
                "Existing unlock key file",
                "",
                help="Required for headless enrollment; a path only, never the key contents.",
            ),
            Parameter(
                "security",
                "After unlocking",
                "lock",
                choices=("lock", "password", "autologin"),
            ),
        ),
        effect="Boot/security change. The initramfs will contain an unlock key; review physical-access implications.",
    ),
    Option(
        "themify",
        "Themify icon workshop",
        "Applications",
        "Install theme-aware AI icon libraries.",
        "Builds the native icon workshop, imports bundled theme libraries and adds its launcher and theme hook. Artwork and backups are retained when disabling the integration.",
        installer="install-themify.sh",
    ),
    Option(
        "confirm-close",
        "Confirm window close",
        "Desktop",
        "Ask before SUPER+W closes a window.",
        "Adds the existing GTK confirmation dialog and managed Hyprland bindings. Undo restores immediate close behavior.",
        installer="install-confirm-close-window.sh",
    ),
    Option(
        "zen-app",
        "Zen web app launchers",
        "Applications",
        "Create minimal Zen windows using existing profiles.",
        "Installs the Zen App launcher and native messaging helper. Browser add-on setup remains a separate user step. Undo keeps browser profiles and app definitions.",
        installer="install-zen-app.sh",
    ),
    Option(
        "steam-shaders",
        "Steam Vulkan shader workshop",
        "Applications",
        "Budget background shader compilation and show progress.",
        "Installs the theme-aware tray applet and supervisor for Steam's fossilize_replay workers. One shared CPU budget defaults to one logical CPU. Steam must have shader pre-caching and background Vulkan processing enabled; the watcher does not launch games or force shader jobs.",
        installer="install-shader-watcher.sh",
    ),
    Option(
        "game-mode",
        "Game mode for background workloads",
        "Applications",
        "Reserve CPU headroom for Steam games without stopping your work.",
        "Installs an Omarchy tray control and a reversible user supervisor. Automatic mode limits background applications and CI build containers while a Steam game runs; Steam, games, desktop, audio and voice chat stay outside the limits. The shared background budget defaults to four logical CPUs. Existing limits are restored when the game exits or mode is turned off.",
        installer="install-game-mode.sh",
    ),
    Option(
        "bluetooth-cache",
        "Repair audio/Bluetooth routing",
        "Maintenance",
        "Back up and clear WirePlumber's saved routing state.",
        "Stops WirePlumber, backs up its state, clears the saved routes and starts it again. Audio may briefly stop. Undo restores the saved state; later changes must be resolved first.",
        installer="clear-bluetooth-cache.sh",
    ),
    Option(
        "legacy-menu-favs",
        "Legacy launcher favourites",
        "Applications",
        "Walker/Elephant shortcuts for Omarchy 3 only.",
        "The old favourites installer is included for legacy hosts. Omarchy 4 has these actions built in, so installation is unavailable there.",
        installer="elephantize-omarchy-menu-favs.sh",
    ),
)
# Keep old IDs available to scripts while presenting one gaming feature.
LEGACY_GAMING_OPTIONS = {o.id: o for o in OPTIONS if o.id in ("game-mode", "steam-shaders")}
OPTIONS = tuple(o for o in OPTIONS if o.id not in LEGACY_GAMING_OPTIONS) + (
    Option(
        "game-center", "Game Center", "Applications",
        "One tray control for game optimization and shader workers.",
        "Combines Optimizer and Shader Workshop in a theme-aware Game Center. Existing optimizer and shader services retain their settings. Automatic optimization follows games, and each section shows its own CPU budget and activity. Removing the combined UI restores the prior tray placement and retains both services.",
        installer="install-game-center.sh",
    ),
)
BY_ID = {o.id: o for o in OPTIONS}
BY_ID.update(LEGACY_GAMING_OPTIONS)
GAMING_ALIASES = {"game-mode": "game-center", "steam-shaders": "game-center"}
PRESETS = {
    "server": ("developer-tools", "persistent-journal", "remote-tools"),
    "desktop": ("bindings", "remember-geometry", "natural-scroll", "nvim"),
    "workstation": ("developer-tools", "persistent-journal", "btop"),
}
