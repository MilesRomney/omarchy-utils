// The synchronous half of Themify: where things live, what is installed, what
// is cached per theme, and how icons are activated and restored. Nothing here
// talks to an AI or needs an event loop, so tests and worker threads call it
// directly with temp directories.
#pragma once

#include <QByteArray>
#include <QHash>
#include <QImage>
#include <QJsonObject>
#include <QList>
#include <QLockFile>
#include <QString>
#include <QStringList>
#include <memory>
#include <optional>

namespace themify {

// Bumped when the house style in the prompt changes, so artwork drawn to an
// older brief is not mixed with new artwork under one cache key.
inline constexpr int StyleVersion = 1;
inline constexpr int IconSize = 256;
inline constexpr int ReferenceSize = 128;
inline constexpr int MaxSvgBytes = 200 * 1024;

struct Paths {
    QString home;
    QString omarchyConfig;   // ~/.config/omarchy
    QString currentTheme;    // ~/.local/state/omarchy/current
    QString state;           // ~/.local/state/themify: lock, manifest, backups, jobs, active.json
    QString data;            // ~/.local/share/themify: per-theme artwork and original snapshots
    QStringList desktopDirs; // applications directories by precedence; the first is the user's
    QStringList iconDirs;    // icon theme roots (…/icons)
    QStringList pixmapDirs;
    QStringList desktops;    // XDG_CURRENT_DESKTOP, for OnlyShowIn and NotShowIn
    QString config;          // Themify preferences, separate from Omarchy defaults
    QString bootstrap;       // portable bundled artwork root
    QStringList themeRoots;
    QString agy;
    QString codex;
    QString providerOverride; // per-command choice; never persisted
    QString claude;          // overrides the claude executable
    QString launcherHides;   // Omarchy's visible-app exclusions; empty in isolated fixtures

    static Paths fromEnvironment();

    QString userApplications() const { return desktopDirs.value(0); }
    QString themesDir() const { return data + "/themes"; }
    QString originalsDir() const { return data + "/originals"; }
    QString manifestFile() const { return state + "/manifest.json"; }
    QString activeFile() const { return state + "/active.json"; }
    QString backupsDir() const { return state + "/backups"; }
    QString jobsDir() const { return state + "/jobs"; }
    QString jobFile() const { return state + "/job.json"; }
    QString lockFile() const { return state + "/themify.lock"; }
    QString socketFile() const { return state + "/ui.sock"; }
};

struct ThemeInfo {
    QString slug;
    QByteArray colors;   // colors.toml, verbatim
    QString iconTheme;
    QString wallpaper;
    QString cacheKey;
    bool valid = false;  // false when Omarchy has no current theme to read

    QString cacheDir(const Paths &paths) const { return paths.themesDir() + "/" + slug + "-" + cacheKey; }
};
ThemeInfo readTheme(const Paths &paths);

struct Provider {
    QString name;        // resolved Themify choice or Omarchy default agent
    bool supported = false;
    QString executable;
    QString error;       // why generation cannot run; empty when it can
};
Provider readProvider(const Paths &paths);
QString providerChoice(const Paths &paths);
bool setProviderChoice(const Paths &paths, const QString &choice, QString *error);

// Desktop entry helpers. Only the main [Desktop Entry] group is read or edited.
QString desktopValue(const QByteArray &content, const QByteArray &key);
QByteArray withDesktopIcon(const QByteArray &content, const QString &icon);

struct App {
    QString id;           // desktop file ID without ".desktop" (nested directories joined by "-")
    QString name;
    QString comment;
    QString categories;
    QString path;         // the desktop file that wins by precedence
    QString sourcePath;   // the highest-precedence file outside the user's directory, if any
    QString overridePath; // where a user override for this app lives or would live
    QString iconValue;    // the original Icon value, never one Themify wrote
    QString iconFile;     // the original icon resolved to a file; empty when it cannot be found
    QString fingerprint;  // changes when the original icon or its Icon value does
    bool userFile = false;
};

struct Inventory {
    QList<App> apps;
    QStringList warnings;
};
Inventory inventory(const Paths &paths, const ThemeInfo &theme);
QString artworkId(const QString &desktopId);

// Per-theme artwork. An icon counts as cached once its .json sidecar exists and
// matches the app's fingerprint; the sidecar is written last, so a crash
// mid-write leaves an icon that is simply generated again.
class ThemeCache {
public:
    ThemeCache(const Paths &paths, const ThemeInfo &theme);

    QString directory() const { return m_directory; }
    QString artworkKey(const QString &id) const;
    QString iconPath(const QString &id) const;
    bool has(const App &app) const;
    bool store(const App &app, const QByteArray &svg, const QImage &image, QString *error) const;

private:
    QString iconPathForKey(const QString &key) const;
    QString m_directory;
    QJsonObject m_themeRecord;
};

// Rejects anything that is not plain, self-contained vector artwork and
// renders what is left to a transparent square image.
bool validateSvg(const QByteArray &svg, QString *error);
QImage renderSvg(const QByteArray &svg, int size, QString *error);

// A 128px PNG of the app's original icon under originalsDir(), refreshed when
// the fingerprint changes. A placeholder is drawn when the icon has no file.
QImage originalImage(const App &app, int size);
QString snapshotOriginal(const Paths &paths, const App &app, QString *error);

// One file's part in an all-or-nothing change. "after" unset removes the file.
struct FileChange {
    QString path;
    std::optional<QByteArray> after;
};
bool writeAtomic(const QString &path, const QByteArray &bytes, QString *error);
bool commitChanges(const QList<FileChange> &changes, QString *error);

std::unique_ptr<QLockFile> acquireLock(const Paths &paths, QString *error);

struct ActivationResult {
    bool ok = false;
    QString error;
    QStringList warnings;
    QString theme;
    QString cacheKey;
    int applied = 0;   // apps now showing generated icons
    int restored = 0;  // overrides put back or removed
    int kept = 0;      // files left alone because the user changed them
    int missing = 0;   // visible apps with no cached icon for the theme
};

// Points every app with cached artwork for the current theme at it, through
// user overrides in desktopDirs[0]. expectedCacheKey guards against the theme
// having moved on since the caller looked; allowPartial permits activating
// when some apps have no artwork yet.
ActivationResult applyIcons(const Paths &paths, const QString &expectedCacheKey, bool allowPartial,
                            const QString &desktopId = {});
ActivationResult restoreOriginals(const Paths &paths);

struct Status {
    ThemeInfo theme;
    Provider provider;
    Inventory inventory;
    QList<App> pending;      // apps without valid cached artwork for the theme
    QString activeTheme;     // from active.json
    QString activeCacheKey;
    int activeCount = 0;
    int managed = 0;         // overrides recorded in the manifest
    bool interruptedJob = false;

    int total() const { return inventory.apps.size(); }
    int cached() const { return total() - pending.size(); }
    bool applied() const { return activeCount > 0 && activeCacheKey == theme.cacheKey; }
};
Status readStatus(const Paths &paths);

QString sha256(const QByteArray &bytes);
std::optional<QByteArray> readFile(const QString &path);

} // namespace themify
