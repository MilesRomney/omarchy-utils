#include "library.h"
#include <QCoreApplication>
#include <QDir>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QRegularExpression>
#include <QUrl>
#include <QSet>
#include <algorithm>

namespace themify {
namespace {
QJsonObject object(const QString &file) { return QJsonDocument::fromJson(readFile(file).value_or(QByteArray())).object(); }
bool safe(const QString &id) {
    if (id.isEmpty() || id.size() > 220 || id == "." || id == ".." || id.contains('/') || id.contains('\\')) return false;
    for (const QChar c : id) if (c.unicode() < 32) return false;
    return true;
}
ThemeInfo themeRecord(const QString &slug, const QByteArray &colors) {
    ThemeInfo t;
    t.slug = slug; t.colors = colors; t.valid = safe(slug) && !colors.isEmpty();
    t.cacheKey = sha256(slug.toUtf8() + '\0' + colors + '\0' + QByteArray::number(StyleVersion)).left(16);
    return t;
}
QString bundleDir(const Paths &p, const ThemeInfo &t) { return p.bootstrap.isEmpty() ? QString() : p.bootstrap + "/" + t.slug; }
QByteArray bootstrapPalette(const QByteArray &colors) {
    QByteArray palette;
    for (const QByteArray &raw : colors.split('\n')) {
        const QByteArray line = raw.trimmed();
        // Omarchy can add shell icon-set and splash colors independently of
        // the app palette used when the bootstrap drawings were generated.
        if (line.isEmpty() || line.startsWith('#') || line.startsWith("icon_") || line.startsWith("splash_"))
            continue;
        palette += line + '\n';
    }
    return palette;
}
QJsonObject bundle(const Paths &p, const ThemeInfo &t) {
    if (p.bootstrap.isEmpty()) return {};
    const QJsonObject b = object(bundleDir(p, t) + "/theme.json");
    return b.value("theme").toString() == t.slug && b.value("styleVersion").toInt() == StyleVersion
        && bootstrapPalette(b.value("colors").toString().toUtf8()) == bootstrapPalette(t.colors) ? b : QJsonObject();
}
App portableApp(const QJsonObject &record) {
    App app;
    app.id = record.value("id").toString(); app.name = record.value("name").toString(app.id);
    app.iconValue = record.value("originalIcon").toString();
    app.fingerprint = sha256(("portable:" + app.id).toUtf8()).left(32);
    return app;
}
}
QString themeTitle(const QString &slug) {
    QStringList words = slug.split('-');
    for (QString &word : words) if (!word.isEmpty()) word[0] = word[0].toUpper();
    return words.join(' ');
}
QString paletteColor(const ThemeInfo &theme, const QString &key, const QString &fallback) {
    QRegularExpression expression("(?:^|\\n)\\s*" + QRegularExpression::escape(key) + "\\s*=\\s*[\"'](#[A-Fa-f0-9]{6})[\"']");
    const auto match = expression.match(QString::fromUtf8(theme.colors));
    return match.hasMatch() ? match.captured(1) : fallback;
}
ThemeInfo namedTheme(const Paths &paths, const QString &slug) {
    if (!safe(slug)) return {};
    const ThemeInfo current = readTheme(paths);
    if (current.slug == slug) return current;
    for (const QString &root : paths.themeRoots) {
        const QString dir = root + "/" + slug;
        const auto colors = readFile(dir + "/colors.toml");
        if (colors && !colors->isEmpty()) {
            ThemeInfo t = themeRecord(slug, *colors);
            t.iconTheme = QString::fromUtf8(readFile(dir + "/icons.theme").value_or(QByteArray())).trimmed();
            const QDir backgrounds(dir + "/backgrounds");
            const QStringList images = backgrounds.entryList({"*.png", "*.jpg", "*.jpeg", "*.webp"}, QDir::Files, QDir::Name);
            if (!images.isEmpty()) t.wallpaper = backgrounds.filePath(images.first());
            return t;
        }
    }
    if (!paths.bootstrap.isEmpty()) {
        const QJsonObject b = object(paths.bootstrap + "/" + slug + "/theme.json");
        if (b.value("theme").toString() == slug && b.value("styleVersion").toInt() == StyleVersion)
            return themeRecord(slug, b.value("colors").toString().toUtf8());
    }
    for (const QString &dir : QDir(paths.themesDir()).entryList(QDir::Dirs | QDir::NoDotAndDotDot, QDir::Name)) {
        const QJsonObject b = object(paths.themesDir() + "/" + dir + "/theme.json");
        if (b.value("theme").toString() == slug && b.value("styleVersion").toInt() == StyleVersion)
            return themeRecord(slug, b.value("colors").toString().toUtf8());
    }
    return {};
}
QList<ThemeInfo> availableThemes(const Paths &paths) {
    QStringList slugs{readTheme(paths).slug};
    for (const QString &root : paths.themeRoots) slugs += QDir(root).entryList(QDir::Dirs | QDir::NoDotAndDotDot);
    if (!paths.bootstrap.isEmpty()) slugs += QDir(paths.bootstrap).entryList(QDir::Dirs | QDir::NoDotAndDotDot);
    for (const QString &dir : QDir(paths.themesDir()).entryList(QDir::Dirs | QDir::NoDotAndDotDot))
        slugs << object(paths.themesDir() + "/" + dir + "/theme.json").value("theme").toString();
    slugs.removeDuplicates(); slugs.sort(Qt::CaseInsensitive);
    QList<ThemeInfo> result;
    for (const QString &slug : slugs) { ThemeInfo t = namedTheme(paths, slug); if (t.valid) result << t; }
    return result;
}
QList<App> libraryApps(const Paths &paths, const ThemeInfo &theme) {
    QList<App> apps = inventory(paths, theme).apps;
    QSet<QString> known;
    for (const App &app : apps) known.insert(artworkId(app.id));
    const ThemeCache cache(paths, theme);
    for (const QString &file : QDir(cache.directory()).entryList({"*.json"}, QDir::Files, QDir::Name)) {
        if (file == "theme.json") continue;
        const QJsonObject record = object(cache.directory() + "/" + file);
        App app = portableApp(record);
        app.fingerprint = record.value("fingerprint").toString();
        if (!safe(app.id) || file != app.id + ".json" || known.contains(artworkId(app.id))
            || cache.artworkKey(app.id) != app.id || !cache.has(app)) continue;
        // A cached drawing is a useful reference if the application is absent.
        app.iconFile = cache.iconPath(app.id);
        app.id = artworkId(app.id);
        if (app.id == "discord") app.name = "Discord";
        apps << app; known.insert(app.id);
    }
    std::sort(apps.begin(), apps.end(), [](const App &a, const App &b) {
        const int order = a.name.compare(b.name, Qt::CaseInsensitive);
        return order != 0 ? order < 0 : a.id < b.id;
    });
    return apps;
}
QList<App> missingApps(const Paths &paths, const ThemeInfo &theme, const QList<App> &apps, bool onePerArtwork) {
    QList<App> missing;
    const ThemeCache cache(paths, theme);
    QSet<QString> requested;
    for (const App &app : apps) {
        const QString key = artworkId(app.id);
        if ((onePerArtwork && requested.contains(key)) || cache.has(app)) continue;
        requested.insert(key);
        missing << app;
    }
    return missing;
}
bool importBootstrap(const Paths &paths, const ThemeInfo &theme, int *imported, QString *error) {
    *imported = 0;
    const QJsonObject b = bundle(paths, theme);
    if (b.isEmpty()) return true;
    auto lock = acquireLock(paths, error);
    if (!lock) return false;
    QHash<QString, App> installed;
    for (const App &app : inventory(paths, theme).apps) installed.insert(app.id, app);
    const ThemeCache cache(paths, theme);
    const auto entries = b.value("icons").toArray();
    const bool hasDiscord = std::any_of(entries.begin(), entries.end(), [](const QJsonValue &entry) {
        return entry.toObject().value("id").toString() == "discord";
    });
    for (const auto &entry : entries) {
        const QJsonObject record = entry.toObject();
        App app = portableApp(record);
        if (!safe(app.id)) { *error = "Invalid bundled icon ID."; return false; }
        if (artworkId(app.id) == "discord") {
            if ((hasDiscord && app.id != "discord") || cache.has(app)) continue;
            const QByteArray svg = readFile(bundleDir(paths, theme) + "/icons/" + app.id + ".svg").value_or(QByteArray());
            const QImage image = renderSvg(svg, IconSize, error);
            if (image.isNull() || !cache.store(app, svg, image, error)) return false;
            ++*imported;
            continue;
        }
        if (installed.contains(app.id)) app = installed.value(app.id);
        // Never replace the user's own drawing, including an older revision.
        const QString sidecar = cache.directory() + "/" + app.id + ".json";
        if (QFileInfo::exists(sidecar)) {
            const auto existing = object(sidecar);
            const QString portable = sha256(("portable:" + app.id).toUtf8()).left(32);
            if (installed.contains(app.id) && existing.value("fingerprint").toString() == portable) {
                // Bind a newly installed app to the existing drawing. It may
                // have been regenerated while absent, so keep its SVG exactly.
                const QByteArray svg = readFile(cache.directory() + "/" + app.id + ".svg").value_or(QByteArray());
                const QImage image = renderSvg(svg, IconSize, error);
                if (image.isNull() || !cache.store(app, svg, image, error)) return false;
                ++*imported;
            }
            continue;
        }
        const QByteArray svg = readFile(bundleDir(paths, theme) + "/icons/" + app.id + ".svg").value_or(QByteArray());
        const QImage image = renderSvg(svg, IconSize, error);
        if (image.isNull() || !cache.store(app, svg, image, error)) return false;
        ++*imported;
    }
    return true;
}
bool exportBootstrap(const Paths &paths, const ThemeInfo &theme, const QString &destination, QString *error) {
    if (!theme.valid) { *error = "Unknown theme."; return false; }
    auto lock = acquireLock(paths, error);
    if (!lock) return false;
    const ThemeCache cache(paths, theme);
    QJsonArray icons;
    for (const QString &file : QDir(cache.directory()).entryList({"*.json"}, QDir::Files, QDir::Name)) {
        if (file == "theme.json") continue;
        const QJsonObject record = object(cache.directory() + "/" + file);
        App app = portableApp(record);
        app.fingerprint = record.value("fingerprint").toString();
        if (!safe(app.id) || file != app.id + ".json" || cache.artworkKey(app.id) != app.id || !cache.has(app)) continue;
        const QByteArray svg = readFile(cache.directory() + "/" + app.id + ".svg").value_or(QByteArray());
        const QImage image = renderSvg(svg, IconSize, error);
        if (image.isNull()) return false;
        const auto png = readFile(cache.iconPath(app.id));
        app.id = artworkId(app.id);
        if (app.id == "discord") app.name = "Discord";
        if (!png || !writeAtomic(destination + "/icons/" + app.id + ".svg", svg, error)
            || !writeAtomic(destination + "/icons/" + app.id + ".png", *png, error)) return false;
        // No absolute paths or host-specific original fingerprints are shipped.
        icons << QJsonObject{{"id", app.id}, {"name", app.name}, {"originalIcon", QFileInfo(app.iconValue).fileName()}};
    }
    return writeAtomic(destination + "/theme.json", QJsonDocument(QJsonObject{
        {"format", 1}, {"styleVersion", StyleVersion}, {"theme", theme.slug},
        {"colors", QString::fromUtf8(theme.colors)}, {"icons", icons}}).toJson(), error);
}
LibraryScan scanLibrary(const Paths &paths, const QString &selectedSlug) {
    LibraryScan scan;
    const ThemeInfo current = readTheme(paths);
    scan.selected = namedTheme(paths, selectedSlug.isEmpty() ? current.slug : selectedSlug);
    if (!scan.selected.valid) scan.selected = current;
    // Import only here (or explicitly via CLI); status/inventory stay read-only.
    int imported; QString ignored;
    importBootstrap(paths, scan.selected, &imported, &ignored);
    scan.status = readStatus(paths);
    scan.apps = libraryApps(paths, scan.selected);
    const ThemeCache cache(paths, scan.selected);
    for (const App &app : scan.apps) {
        const bool has = cache.has(app);
        if (has) ++scan.cached;
        scan.icons << QVariantMap{{"id", app.id}, {"name", app.name}, {"installed", !app.path.isEmpty()},
            {"original", app.path.isEmpty() || app.iconFile.isEmpty() ? QUrl() : QUrl::fromLocalFile(app.iconFile)},
            {"generated", has ? QUrl::fromLocalFile(cache.iconPath(app.id)) : QUrl()}, {"cached", has}};
    }
    for (const ThemeInfo &t : availableThemes(paths)) {
        const ThemeCache tc(paths, t);
        const auto files = QDir(tc.directory()).entryList({"*.json"}, QDir::Files);
        int count = qMax(0, int(files.size()) - (files.contains("theme.json") ? 1 : 0));
        const QJsonObject b = bundle(paths, t);
        count = qMax(count, int(b.value("icons").toArray().size()));
        scan.themes << QVariantMap{{"slug", t.slug}, {"name", themeTitle(t.slug)}, {"count", count},
            {"current", t.cacheKey == current.cacheKey}, {"bundled", !b.isEmpty()},
            {"background", paletteColor(t, "background", "#202020")}, {"accent", paletteColor(t, "accent", "#aaaaaa")}};
    }
    return scan;
}
}
