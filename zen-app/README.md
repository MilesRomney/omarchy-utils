# Zen App

Create app launchers that open sites in minimal Zen windows **using your existing
Zen profiles**. Logins, cookies, passwords and extensions remain shared with that
profile. There is no new browser profile, copied cookie database, Chromium runtime,
or profile-wide interface customization.

The utility discovers both `~/.zen/profiles.ini` and `$XDG_CONFIG_HOME/zen/profiles.ini`.
With one registered profile it launches automatically. With multiple profiles it
asks which one to use each time. An app can optionally be pinned to a profile.
Native Linux Zen is supported; Flatpak is not supported by this installer.

## Install

From the OmarchyUtils checkout, as your desktop user:

```bash
./installers/install-zen-app.sh
zen-app setup
```

Requires native Zen Browser, Python 3 and `xdg-utils`. Install `zenity` for a
graphical profile picker when there are multiple profiles; a terminal picker is
also available. Installation is user scoped and needs no sudo. It adds **Create
Zen App** to the app launcher, and installs `zen-app` in `~/.local/bin`.

### One-time helper extension setup

The small extension creates popup windows using the browser's window API and
routes links only for windows launched by Zen App. Install it once in each profile
you use. `zen-app setup` opens a local setup page in the selected profile and checks
the extension/native-helper connection. The page remains available for three minutes;
re-run setup if it expires.

**The bundled XPI is an unsigned development build.** The installer never disables
signature verification and never edits Zen preferences, profiles, or policies.
The normal **Install Add-on From File** flow rejects this build with “has not been
verified”. Use the temporary loader below for a trial, or a signed build for
persistent installation.

For a trial that lasts until Zen exits:

1. Open `about:debugging#/runtime/this-firefox` in the selected profile.
2. Choose **Load Temporary Add-on**, and select
   `~/.local/share/zen-app/lib/extension/manifest.json` (the installed XPI also works).
3. Reload the setup page, or launch a Zen App.

For persistent use, either:

- Sign `zen-app/extension/` as an **unlisted extension** through Mozilla Add-ons
  (for example with Mozilla's `web-ext sign --channel=unlisted` and your own AMO
  credentials). Preserve the add-on ID `zen-app@omarchyutils.local`. Install the
  result with `./installers/install-zen-app.sh --signed-xpi /path/to/signed.xpi`, then in Zen
  `about:addons` → gear menu → **Install Add-on From File** → select the installed
  XPI. Zen verifies the signature. Normal reinstalls preserve the signed XPI;
  changes to extension source need a new signed build and a version bump.
- For a local unsigned installation, explicitly set
  `xpinstall.signatures.required` to `false` in that profile's `about:config`,
  then install the bundled XPI through `about:addons`. **This relaxes signature
  checks for every extension in that profile**, so a signed build is preferable.
  Temporary loading avoids changing this preference.

The permission prompt includes access to websites, tabs, native messaging and
navigation requests. These are needed to distinguish app navigation from external
links and create app windows. There is no telemetry, update server or remote
configuration. The native helper accepts only launch tokens, status reports and
validated HTTP(S) URLs; it cannot execute commands supplied by web pages.

## Create and launch apps

Use **Create Zen App** in the launcher, run `zen-app create` interactively, or:

```bash
zen-app create "Notion Mail" https://mail.notion.so --icon /path/to/icon.png
zen-app create "GitHub" https://github.com --icon github
zen-app list
zen-app profiles
```

Each app appears as **Name (Zen App)** alongside your existing applications.
Icons can be local image files or icon theme names; the default is Zen's icon.
Local images are copied so moving the source does not break the launcher.
Existing Omarchy Web Apps are not replaced.

`create` prints an app ID. Use it for launching, choosing a specific profile, or
removing the app:

```bash
zen-app launch github-APPID
zen-app launch github-APPID --profile "Work"
zen-app remove github-APPID
```

Replace `github-APPID` with the ID printed by `create` or `list`. To always use
one profile for a particular app:

```bash
zen-app create "Work Mail" https://mail.example.com --profile "Work"
```

An explicit profile must already be registered with Zen. Missing or ambiguous
profiles are reported; the utility does not silently open the default profile.
Cancelling the picker cancels the launch.

## External links and sign-in

Navigation on the app's exact origin stays in the app. Ordinary external links,
links opening new tabs/popups, and programmatic HTTP(S) GET navigations go to the
system default browser. When that browser is Zen, links open explicitly in a
regular window **in the selected profile**, keeping them out of app windows.
You can force that behavior even if your system default is another browser:

```bash
zen-app create "Example" https://app.example.com --external-browser zen
```

Apps that use several domains may need additional allowed origins:

```bash
zen-app create "Example" https://app.example.com \
  --allow-origin https://login.example.com \
  --allow-origin https://accounts.example.net
```

The app's start hostname and its `www` counterpart both stay in the app, so a
redirect such as `netflix.com` → `www.netflix.com` does not escape into regular
browsing. The scheme and port must still match; other subdomains and additional
allowed origins are exact. IP addresses and local hostnames do not get a `www`
alias. This also applies automatically to apps created before the fix.
A new origin reached during sign-in is external unless it is included above.
Add the relevant sign-in origins if an OAuth popup needs to
remain associated with the app. Embedded frames, downloads, assets, and POST form
submissions are not redirected. Non-HTTP(S) protocols use Zen's normal handling.

**Alt+Shift+B** opens the current app page in regular browsing. This is also
available through the extension's toolbar button. If the helper fails during link
handoff, navigation is allowed to proceed so the link is not discarded.

## Behavior and limits

- App windows are browser popup windows, not native PWAs. Zen may retain its
  security/address controls. The utility does not hide these with global CSS.
- Apps share the profile's Zen process, extensions and window class. They have
  distinct launcher entries and window title prefixes; they do not have isolated
  processes or independent Wayland app IDs. Quitting the whole browser also quits
  its apps. Closing one app window leaves other windows open.
- App launchers reopen their start URL. Do not rely on popup tabs being restored
  across browser restarts. Launches do not duplicate your pinned tabs/workspaces.
- Profile sharing does not imply every Zen container has the same login. The
  initial app window uses the profile's default cookie container; selecting a
  particular workspace/container is not implemented.
- The launch bridge briefly opens a local tab and closes it after the app opens.
  It listens only on a random loopback port and uses an expiring, single-use
  256-bit token. It is not a background daemon or publicly exposed web server.
- Normal browser windows and existing Chromium Web Apps are not assigned app
  routing. App-window metadata is saved with the browser session so restarting
  the extension does not turn every popup into an app.

## Diagnose, update and remove

```bash
zen-app doctor
zen-app setup --profile "Work"
./installers/install-zen-app.sh                         # update utility files
./installers/install-zen-app.sh --signed-xpi signed.xpi  # update signed extension package
./installers/install-zen-app.sh --uninstall
```

After updating the packaged extension, update/reload it in each Zen profile too.
Uninstallation removes the command, native host and managed launcher entries.
App definitions and copied icons remain in `$XDG_DATA_HOME/zen-app` (normally
`~/.local/share/zen-app`) for reinstallation. Browser profiles remain untouched.
Remove **Zen App — Omarchy Utils** from `about:addons` yourself. If you manually
disabled signature checks, restore `xpinstall.signatures.required=true`.

## Checks

```bash
python -m unittest discover -s zen-app/tests -v
node --test zen-app/tests/*.test.cjs
bash -n installers/install-zen-app.sh zen-app/zen-app zen-app/zen-app-native
```

The optional real-browser smoke test uses Selenium, geckodriver, Xvfb and
`dbus-run-session`. It creates a disposable HOME/profile, private virtual display
and private session bus, installs the helper temporarily, and serves its test
pages on loopback. It never opens a personal profile:

```bash
ZEN_APP_GECKODRIVER=/path/to/geckodriver python zen-app/tests/browser_smoke.py
```

References: [Mozilla's popup window API](https://developer.mozilla.org/en-US/docs/Mozilla/Add-ons/WebExtensions/API/windows/create),
[native messaging](https://developer.mozilla.org/en-US/docs/Mozilla/Add-ons/WebExtensions/Native_messaging),
[extension signing](https://extensionworkshop.com/documentation/publish/signing-and-distribution-overview/).
