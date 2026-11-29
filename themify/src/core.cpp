#include "core.h"

#include <QBuffer>
#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDir>
#include <QDirIterator>
#include <QFile>
#include <QFileInfo>
#include <QImageReader>
#include <QJsonArray>
#include <QJsonDocument>
#include <QPainter>
#include <QProcess>
#include <QRegularExpression>
#include <QSaveFile>
#include <QSet>
#include <QStandardPaths>
#include <QSvgRenderer>
#include <QXmlStreamReader>
#include <algorithm>

namespace themify {

namespace {

QString tr(const char *text) { return QCoreApplication::translate("Themify", text); }

QString envOr(const char *name, const QString &fallback) {
    const QString value = qEnvironmentVariable(name);
    return value.isEmpty() ? fallback : value;
}

QJsonObject readJson(const QString &path) {
    const auto bytes = readFile(path);
    return bytes ? QJsonDocument::fromJson(*bytes).object() : QJsonObject();
}

bool isTrue(const QString &value) { return value.compare("true", Qt::CaseInsensitive) == 0; }

} // namespace

QString sha256(const QByteArray &bytes) {
    return QString::fromLatin1(QCryptographicHash::hash(bytes, QCryptographicHash::Sha256).toHex());
}

std::optional<QByteArray> readFile(const QString &path) {
    if (path.isEmpty()) return std::nullopt;
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly))
        return std::nullopt;
    return file.readAll();
}

// --- Paths ------------------------------------------------------------------

Paths Paths::fromEnvironment() {
    Paths p;
    p.home = QDir::homePath();
    const QString config = envOr("XDG_CONFIG_HOME", p.home + "/.config");
    const QString state = envOr("XDG_STATE_HOME", p.home + "/.local/state");
    const QString data = envOr("XDG_DATA_HOME", p.home + "/.local/share");
    p.omarchyConfig = config + "/omarchy";
    p.config = config + "/themify";
    p.bootstrap = qEnvironmentVariable("THEMIFY_BOOTSTRAP_DIR");
    if (p.bootstrap.isEmpty()) {
        const QString relative = QCoreApplication::applicationDirPath() + "/../bootstraps";
        p.bootstrap = QFileInfo::exists(relative) ? relative : "/usr/share/themify/bootstraps";
    }
    p.themeRoots = {p.omarchyConfig + "/themes", envOr("OMARCHY_PATH", "/usr/share/omarchy") + "/themes"};
    p.agy = qEnvironmentVariable("THEMIFY_AGY");
    p.codex = qEnvironmentVariable("THEMIFY_CODEX");
    p.currentTheme = envOr("THEMIFY_THEME_DIR", state + "/omarchy/current");
    p.state = state + "/themify";
    p.data = data + "/themify";

    QStringList roots{data};
    roots += envOr("XDG_DATA_DIRS", "/usr/local/share:/usr/share").split(':', Qt::SkipEmptyParts);
    roots.removeDuplicates();
    for (const QString &root : roots) {
        p.desktopDirs << root + "/applications";
        p.iconDirs << root + "/icons";
        p.pixmapDirs << root + "/pixmaps";
    }
    p.iconDirs.prepend(p.home + "/.icons");
    p.desktops = qEnvironmentVariable("XDG_CURRENT_DESKTOP").split(':', Qt::SkipEmptyParts);
    p.claude = qEnvironmentVariable("THEMIFY_CLAUDE");
    p.launcherHides = envOr("OMARCHY_PATH", "/usr/share/omarchy") + "/default/omarchy/launcher.hides";
    return p;
}

// --- Theme and provider -----------------------------------------------------

ThemeInfo readTheme(const Paths &paths) {
    ThemeInfo theme;
    const QString dir = paths.currentTheme;
    theme.slug = QString::fromUtf8(readFile(dir + "/theme.name").value_or({})).trimmed();
    // The slug becomes a directory name, so anything unexpected is flattened.
    static const QRegularExpression unsafe("[^A-Za-z0-9._-]");
    theme.slug.replace(unsafe, "-");
    const auto colors = readFile(dir + "/theme/colors.toml");
    theme.valid = !theme.slug.isEmpty() && colors.has_value();
    theme.colors = colors.value_or({});
    theme.iconTheme = QString::fromUtf8(readFile(dir + "/theme/icons.theme").value_or({})).trimmed();
    if (QFileInfo::exists(dir + "/background"))
        theme.wallpaper = QFileInfo(dir + "/background").canonicalFilePath();
    theme.cacheKey = sha256(theme.slug.toUtf8() + '\0' + theme.colors + '\0' + QByteArray::number(StyleVersion))
                         .left(16);
    return theme;
}

QString providerChoice(const Paths &paths) {
    if (!paths.providerOverride.isEmpty()) return paths.providerOverride;
    return paths.config.isEmpty() ? QStringLiteral("default")
        : readJson(paths.config + "/settings.json").value("provider").toString("default");
}

bool setProviderChoice(const Paths &paths, const QString &choice, QString *error) {
    if (paths.config.isEmpty() || !QStringList{"default", "claude", "agy", "codex"}.contains(choice)) {
        *error = tr("Choose Omarchy default, Claude, Antigravity, or Codex.");
        return false;
    }
    QJsonObject settings = readJson(paths.config + "/settings.json");
    settings.insert("provider", choice);
    return writeAtomic(paths.config + "/settings.json", QJsonDocument(settings).toJson(), error);
}

Provider readProvider(const Paths &paths) {
    Provider provider;
    provider.name = providerChoice(paths);
    if (provider.name == "default")
        provider.name = QString::fromUtf8(readFile(paths.omarchyConfig + "/defaults/agent").value_or({}))
                            .section('\n', 0, 0).trimmed();
    if (provider.name.isEmpty()) {
        provider.error = tr("Omarchy has no default AI set. Choose an AI in Themify.");
        return provider;
    }
    if (!QStringList{"claude", "agy", "codex"}.contains(provider.name)) {
        provider.error = tr("The AI \"%1\" is not supported. Choose Claude, Antigravity, or Codex in Themify.").arg(provider.name);
        return provider;
    }
    provider.supported = true;
    if (provider.name == "agy") provider.executable = paths.agy;
    else if (provider.name == "codex") provider.executable = paths.codex;
    else provider.executable = paths.claude;
    if (provider.executable.isEmpty()) provider.executable = QStandardPaths::findExecutable(provider.name);
    if (provider.executable.isEmpty())
        provider.executable = QStandardPaths::findExecutable(provider.name,
            {paths.home + "/.local/bin", paths.home + "/.local/share/mise/command-wrappers/bin",
             paths.home + "/.local/share/mise/shims", "/usr/local/bin",
             paths.home + "/.local/share/mise/installs/antigravity-cli/latest"});
    if (provider.executable.isEmpty() || !QFileInfo(provider.executable).isExecutable()) {
        provider.executable.clear();
        provider.error = tr("The %1 command was not found. Install it and sign in, then try again.").arg(provider.name);
    }
    return provider;
}

// --- Desktop entries --------------------------------------------------------

namespace {

// Calls visit(lineIndex, key, value) for each key line of [Desktop Entry].
// Returns the index after the group's last non-blank line, or -1 without the group.
template <typename Visit> int walkMainGroup(const QList<QByteArray> &lines, Visit visit) {
    bool inGroup = false, found = false;
    int end = -1;
    for (int i = 0; i < lines.size(); ++i) {
        const QByteArray line = lines[i].trimmed();
        if (line.startsWith('[')) {
            if (inGroup)
                break;
            inGroup = found = line == "[Desktop Entry]";
            if (inGroup)
                end = i + 1;
            continue;
        }
        if (!inGroup || line.isEmpty())
            continue;
        end = i + 1;
        if (line.startsWith('#'))
            continue;
        const int equals = line.indexOf('=');
        if (equals > 0)
            visit(i, line.left(equals).trimmed(), line.mid(equals + 1).trimmed());
    }
    return found ? end : -1;
}

} // namespace

QString desktopValue(const QByteArray &content, const QByteArray &key) {
    QByteArray result;
    bool seen = false;
    walkMainGroup(content.split('\n'), [&](int, const QByteArray &k, const QByteArray &v) {
        if (!seen && k == key) {
            result = v;
            seen = true;
        }
    });
    return QString::fromUtf8(result);
}

// Replaces the value of Icon= in the main group and touches nothing else, so
// Exec, translations, actions, comments, and line order survive byte for byte.
// An empty icon removes the line. Returns nothing for a file with no main group.
QByteArray withDesktopIcon(const QByteArray &content, const QString &icon) {
    QList<QByteArray> lines = content.split('\n');
    int iconLine = -1;
    const int end = walkMainGroup(lines, [&](int i, const QByteArray &k, const QByteArray &) {
        if (iconLine < 0 && k == "Icon")
            iconLine = i;
    });
    if (end < 0)
        return {};
    const QByteArray line = "Icon=" + icon.toUtf8();
    if (iconLine >= 0 && icon.isEmpty())
        lines.removeAt(iconLine);
    else if (iconLine >= 0)
        lines[iconLine] = lines[iconLine].endsWith('\r') ? line + '\r' : line;
    else if (!icon.isEmpty())
        lines.insert(end, line);
    return lines.join('\n');
}

// --- Manifest ---------------------------------------------------------------

namespace {

// What Themify knows about one override it wrote. Restoring relies on this, so
// it is saved in the same transaction as the files it describes.
struct Entry {
    QString path;
    bool hadUserFile = false; // the user already had a file there before Themify
    QString originalIcon;
    QString backup;           // the user's own file as it was, when hadUserFile
    QString source;           // the packaged file the override was copied from
    QString managedHash;      // sha256 of what Themify last wrote
};

QHash<QString, Entry> readManifest(const Paths &paths) {
    QHash<QString, Entry> entries;
    const QJsonObject object = readJson(paths.manifestFile()).value("entries").toObject();
    for (auto it = object.begin(); it != object.end(); ++it) {
        const QJsonObject o = it.value().toObject();
        entries.insert(it.key(), {o.value("path").toString(), o.value("hadUserFile").toBool(),
                                  o.value("originalIcon").toString(), o.value("backup").toString(),
                                  o.value("source").toString(), o.value("managedHash").toString()});
    }
    return entries;
}

QByteArray manifestBytes(const QHash<QString, Entry> &entries) {
    QJsonObject object;
    for (auto it = entries.begin(); it != entries.end(); ++it)
        object.insert(it.key(), QJsonObject{{"path", it->path}, {"hadUserFile", it->hadUserFile},
                                            {"originalIcon", it->originalIcon}, {"backup", it->backup},
                                            {"source", it->source}, {"managedHash", it->managedHash}});
    return QJsonDocument(QJsonObject{{"version", 1}, {"entries", object}}).toJson();
}

bool isThemifyIcon(const Paths &paths, const QString &icon) {
    return icon.startsWith(paths.data + "/");
}

// --- Icon lookup ------------------------------------------------------------

// Finds the file behind an icon name the way a launcher would: the theme, the
// themes it inherits, hicolor, then pixmaps. Only the best size is wanted, so
// directories are scored by the size in their name instead of matched to one.
class IconResolver {
public:
    IconResolver(const Paths &paths, const QString &themeName) : m_paths(paths) {
        QStringList queue{themeName.isEmpty() ? "hicolor" : themeName};
        while (!queue.isEmpty()) {
            const QString theme = queue.takeFirst();
            if (theme.isEmpty() || theme.contains('/') || m_themes.contains(theme))
                continue;
            m_themes << theme;
            for (const QString &root : paths.iconDirs) {
                const auto index = readFile(root + "/" + theme + "/index.theme");
                if (!index)
                    continue;
                static const QRegularExpression inherits("^Inherits\\s*=\\s*(.*)$",
                                                         QRegularExpression::MultilineOption);
                const auto match = inherits.match(QString::fromUtf8(*index));
                for (const QString &parent : match.captured(1).split(',', Qt::SkipEmptyParts))
                    queue << parent.trimmed();
                break;
            }
        }
        if (!m_themes.contains("hicolor"))
            m_themes << "hicolor";
    }

    QString resolve(const QString &icon) {
        if (icon.isEmpty())
            return {};
        if (QDir::isAbsolutePath(icon))
            return QFileInfo(icon).isFile() ? icon : QString();
        if (icon.contains('/'))
            return {};
        // Icon names should have no extension, but some launchers ship one.
        QString name = icon;
        static const QRegularExpression extension("\\.(png|svg|xpm)$", QRegularExpression::CaseInsensitiveOption);
        name.remove(extension);
        for (const QString &theme : std::as_const(m_themes)) {
            QString best;
            int bestScore = -1;
            for (const Dir &dir : directories(theme)) {
                if (dir.score <= bestScore)
                    continue;
                for (const char *ext : {".svg", ".png", ".xpm"}) {
                    if (dir.files.contains(name + ext)) {
                        best = dir.path + "/" + name + ext;
                        bestScore = dir.score;
                        break;
                    }
                }
            }
            if (!best.isEmpty())
                return best;
        }
        for (const QString &dir : m_paths.pixmapDirs)
            for (const QString &candidate : {icon, name + ".png", name + ".svg", name + ".xpm"})
                if (QFileInfo(dir + "/" + candidate).isFile())
                    return dir + "/" + candidate;
        return {};
    }

private:
    struct Dir {
        QString path;
        int score;
        QSet<QString> files;
    };

    static int score(const QString &component) {
        if (component.startsWith("scalable"))
            return 100000;
        static const QRegularExpression size("^(\\d+)(?:x\\d+)?(?:@(\\d+)x?)?$");
        const auto match = size.match(component);
        if (!match.hasMatch())
            return -1;
        return match.captured(1).toInt() * qMax(1, match.captured(2).toInt());
    }

    const QList<Dir> &directories(const QString &theme) {
        auto it = m_directories.find(theme);
        if (it != m_directories.end())
            return *it;
        QList<Dir> dirs;
        for (const QString &root : m_paths.iconDirs) {
            const QDir base(root + "/" + theme);
            for (const QString &first : base.entryList(QDir::Dirs | QDir::NoDotAndDotDot)) {
                const QDir firstDir(base.filePath(first));
                // Themes nest as size/context or context/size; take either.
                for (const QString &second : firstDir.entryList(QDir::Dirs | QDir::NoDotAndDotDot)) {
                    const int s = qMax(score(first), score(second));
                    const QStringList files = QDir(firstDir.filePath(second)).entryList(QDir::Files);
                    if (s > 0 && !files.isEmpty())
                        dirs.append({firstDir.filePath(second), s, QSet<QString>(files.begin(), files.end())});
                }
            }
        }
        return *m_directories.insert(theme, dirs);
    }

    const Paths &m_paths;
    QStringList m_themes;
    QHash<QString, QList<Dir>> m_directories;
};

bool shownOnDesktop(const QByteArray &content, const QStringList &desktops) {
    const QStringList only = desktopValue(content, "OnlyShowIn").split(';', Qt::SkipEmptyParts);
    const QStringList never = desktopValue(content, "NotShowIn").split(';', Qt::SkipEmptyParts);
    auto matches = [&](const QStringList &list) {
        return std::any_of(desktops.begin(), desktops.end(), [&](const QString &d) { return list.contains(d); });
    };
    return (only.isEmpty() || matches(only)) && !matches(never);
}

} // namespace

// --- Inventory --------------------------------------------------------------

Inventory inventory(const Paths &paths, const ThemeInfo &theme) {
    Inventory result;
    const QHash<QString, Entry> manifest = readManifest(paths);
    IconResolver resolver(paths, theme.iconTheme);
    QSet<QString> hiddenIds;
    for (const QByteArray &line : readFile(paths.launcherHides).value_or({}).split('\n')) {
        QString id = QString::fromUtf8(line).trimmed();
        if (id.endsWith(".desktop")) id.chop(8);
        if (!id.isEmpty() && !id.startsWith('#')) hiddenIds.insert(id);
    }

    struct Found {
        QString path;
        QString source;
        bool user = false;
    };
    QHash<QString, Found> found;
    QStringList order;
    for (int d = 0; d < paths.desktopDirs.size(); ++d) {
        const QDir dir(paths.desktopDirs[d]);
        QStringList files;
        QDirIterator it(dir.path(), {"*.desktop"}, QDir::Files, QDirIterator::Subdirectories | QDirIterator::FollowSymlinks);
        while (it.hasNext())
            files << it.next();
        files.sort();
        for (const QString &file : std::as_const(files)) {
            // "kde/foo.desktop" has the ID "kde-foo.desktop"; the first directory to have an ID wins.
            const QString id = dir.relativeFilePath(file).replace('/', '-').chopped(8);
            auto existing = found.find(id);
            if (existing == found.end()) {
                found.insert(id, {file, d == 0 ? QString() : file, d == 0});
                order << id;
            } else if (existing->user && existing->source.isEmpty() && d > 0) {
                existing->source = file;
            }
        }
    }

    for (const QString &id : std::as_const(order)) {
        // Omarchy hides the stock Btop launcher because it launches the TUI
        // itself. Keep it eligible for Themify's bundled and targeted artwork.
        if (hiddenIds.contains(id) && id != "btop") continue;
        const Found &f = found[id];
        const auto content = readFile(f.path);
        if (!content) {
            result.warnings << tr("Could not read %1").arg(f.path);
            continue;
        }
        if (desktopValue(*content, "Type") != "Application" || isTrue(desktopValue(*content, "NoDisplay"))
            || isTrue(desktopValue(*content, "Hidden")) || !shownOnDesktop(*content, paths.desktops))
            continue;
        const QString tryExec = desktopValue(*content, "TryExec");
        // Some installed launchers put an env command in TryExec. Preserve
        // those visible apps while still omitting missing executables.
        const QString tryProgram = QFileInfo(tryExec).isExecutable()
            ? tryExec : QProcess::splitCommand(tryExec).value(0);
        if (!tryExec.isEmpty() && (QDir::isAbsolutePath(tryProgram)
                ? !QFileInfo(tryProgram).isExecutable() : QStandardPaths::findExecutable(tryProgram).isEmpty()))
            continue;

        App app;
        app.id = id;
        app.path = f.path;
        app.sourcePath = f.source;
        app.userFile = f.user;
        app.overridePath = f.user ? f.path : paths.userApplications() + "/" + id + ".desktop";
        app.name = desktopValue(*content, "Name");
        app.comment = desktopValue(*content, "Comment");
        if (app.comment.isEmpty())
            app.comment = desktopValue(*content, "GenericName");
        app.categories = desktopValue(*content, "Categories");
        app.iconValue = desktopValue(*content, "Icon");

        // An override Themify wrote must not be mistaken for the original: the
        // packaged file, or failing that the manifest, says what the icon was.
        if (f.user && isThemifyIcon(paths, app.iconValue)) {
            const auto entry = manifest.constFind(id);
            const auto source = f.source.isEmpty() ? std::nullopt : readFile(f.source);
            const bool known = entry != manifest.constEnd();
            if (known && !entry->hadUserFile && !source) {
                // Themify's copy is all that is left of an app that was removed.
                result.warnings << tr("%1 is no longer installed; its override is removed on the next apply or restore.")
                                       .arg(app.name);
                continue;
            }
            if (known && entry->hadUserFile)
                app.iconValue = entry->originalIcon;
            else if (source)
                app.iconValue = desktopValue(*source, "Icon");
            else {
                result.warnings << tr("%1 points at a Themify icon but its original is unknown; it is left alone.")
                                       .arg(app.name);
                continue;
            }
        }
        app.iconFile = resolver.resolve(app.iconValue);
        const QByteArray iconBytes = app.iconFile.isEmpty() ? QByteArray() : readFile(app.iconFile).value_or({});
        app.fingerprint = sha256(app.iconValue.toUtf8() + '\0' + sha256(iconBytes).toLatin1()).left(32);
        result.apps << app;
    }
    std::sort(result.apps.begin(), result.apps.end(), [](const App &a, const App &b) {
        const int byName = a.name.compare(b.name, Qt::CaseInsensitive);
        return byName != 0 ? byName < 0 : a.id < b.id;
    });
    return result;
}

// --- Cache ------------------------------------------------------------------

namespace {
const QStringList DiscordIds{"discord", "vesktop", "webcord", "dev.vencord.vesktop",
                             "io.github.spacingbat3.webcord", "com.discordapp.discord"};
}

QString artworkId(const QString &desktopId) {
    return DiscordIds.contains(desktopId, Qt::CaseInsensitive) ? QStringLiteral("discord") : desktopId;
}

ThemeCache::ThemeCache(const Paths &paths, const ThemeInfo &theme)
    : m_directory(theme.cacheDir(paths)),
      m_themeRecord{{"theme", theme.slug}, {"cacheKey", theme.cacheKey}, {"styleVersion", StyleVersion},
                    {"colors", QString::fromUtf8(theme.colors)}} {}

QString ThemeCache::iconPathForKey(const QString &key) const {
    const QString base = m_directory + "/" + key;
    const QString revision = readJson(base + ".json").value("renderHash").toString();
    static const QRegularExpression digest("^[a-f0-9]{16}$");
    return digest.match(revision).hasMatch() ? base + "-" + revision + ".png" : base + ".png";
}

QString ThemeCache::artworkKey(const QString &id) const {
    if (artworkId(id) != "discord") return id;
    const QDir directory(m_directory);
    // New shared drawings take priority. For older per-client caches, take
    // the last valid drawing so a recent regeneration still wins.
    const QString canonical = QStringLiteral("discord");
    const QString base = directory.filePath(canonical);
    if (readJson(base + ".json").value("shared").toBool()
        && !QImageReader(iconPathForKey(canonical)).read().isNull())
        return canonical;
    for (const QFileInfo &file : directory.entryInfoList({"*.json"}, QDir::Files, QDir::Time)) {
        const QString key = file.completeBaseName();
        if (artworkId(key) == canonical && !QImageReader(iconPathForKey(key)).read().isNull())
            return key;
    }
    return canonical;
}

QString ThemeCache::iconPath(const QString &id) const {
    return iconPathForKey(artworkKey(id));
}

bool ThemeCache::has(const App &app) const {
    const QString key = artworkKey(app.id);
    const QJsonObject record = readJson(m_directory + "/" + key + ".json");
    return !record.isEmpty() && (artworkId(app.id) == "discord" || record.value("fingerprint").toString() == app.fingerprint)
        && !QImageReader(iconPathForKey(key)).read().isNull();
}

bool ThemeCache::store(const App &app, const QByteArray &svg, const QImage &image, QString *error) const {
    QByteArray png;
    QBuffer buffer(&png);
    buffer.open(QIODevice::WriteOnly);
    if (!image.save(&buffer, "PNG")) {
        *error = tr("Could not encode the icon for %1").arg(app.name);
        return false;
    }
    const QString key = artworkId(app.id);
    const QString base = m_directory + "/" + key;
    const QString revision = sha256(png).left(16);
    QJsonObject metadata{{"id", key}, {"name", app.name}, {"fingerprint", app.fingerprint},
                         {"renderHash", revision}, {"originalIcon", app.iconValue}};
    if (key == "discord") {
        metadata.insert("name", "Discord");
        metadata.insert("shared", true);
    }
    const QByteArray record = QJsonDocument(metadata).toJson();
    if (!QFileInfo::exists(m_directory + "/theme.json")
        && !writeAtomic(m_directory + "/theme.json", QJsonDocument(m_themeRecord).toJson(), error))
        return false;
    // Immutable PNG revisions keep active launchers valid. Roll back the SVG
    // and sidecar too if any write fails during a regeneration.
    return commitChanges({{base + ".svg", svg}, {base + "-" + revision + ".png", png},
                          {base + ".json", record}}, error);
}

// --- SVG --------------------------------------------------------------------

bool validateSvg(const QByteArray &svg, QString *error) {
    static const QSet<QString> elements{"svg", "g", "defs", "path", "rect", "circle", "ellipse", "line", "polyline",
                                        "polygon", "linearGradient", "radialGradient", "stop", "clipPath", "mask",
                                        "title", "desc"};
    static const QSet<QString> attributes{
        "id", "viewBox", "width", "height", "version", "preserveAspectRatio", "x", "y", "x1", "y1", "x2", "y2",
        "cx", "cy", "r", "rx", "ry", "fx", "fy", "d", "points", "transform", "opacity", "color", "fill",
        "fill-opacity", "fill-rule", "stroke", "stroke-width", "stroke-linecap", "stroke-linejoin",
        "stroke-miterlimit", "stroke-dasharray", "stroke-dashoffset", "stroke-opacity", "paint-order",
        "gradientUnits", "gradientTransform", "spreadMethod", "offset", "stop-color", "stop-opacity", "clip-path",
        "clip-rule", "clipPathUnits", "mask", "maskUnits", "maskContentUnits"};
    static const QString svgNamespace = "http://www.w3.org/2000/svg";
    static const QRegularExpression localUrl(R"(url\(\s*['"]?#[A-Za-z_][A-Za-z0-9_.:-]*['"]?\s*\))");
    static const QRegularExpression anyUrl("url\\s*\\(", QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression scheme("[a-z][a-z0-9+.-]*:", QRegularExpression::CaseInsensitiveOption);

    auto fail = [&](const QString &why) {
        *error = why;
        return false;
    };
    if (svg.size() > MaxSvgBytes)
        return fail(tr("the SVG is larger than %1 KB").arg(MaxSvgBytes / 1024));
    // Checked on the raw bytes as well, so no parser quirk can let these through.
    const QByteArray lower = svg.toLower();
    for (const char *banned : {"<!doctype", "<!entity", "<?xml-stylesheet", "<script", "<foreignobject"})
        if (lower.contains(banned))
            return fail(tr("the SVG contains %1").arg(QString::fromLatin1(banned)));

    QXmlStreamReader xml(svg);
    int count = 0, depth = 0;
    QStringList stack;
    while (!xml.atEnd()) {
        switch (xml.readNext()) {
        case QXmlStreamReader::DTD:
        case QXmlStreamReader::EntityReference:
        case QXmlStreamReader::ProcessingInstruction:
            return fail(tr("the SVG contains a DOCTYPE, entity, or processing instruction"));
        case QXmlStreamReader::StartElement: {
            const QString name = xml.name().toString();
            if (xml.namespaceUri() != svgNamespace || !elements.contains(name))
                return fail(tr("the SVG uses the element <%1>, which is not allowed").arg(xml.qualifiedName()));
            if (stack.isEmpty() && name != "svg")
                return fail(tr("the document is not an SVG"));
            if (++count > 3000 || ++depth > 24)
                return fail(tr("the SVG is too complex"));
            for (const auto &declaration : xml.namespaceDeclarations())
                // Declaring xlink is a harmless habit; using it is caught below.
                if (declaration.namespaceUri() != svgNamespace
                    && declaration.namespaceUri() != QLatin1String("http://www.w3.org/1999/xlink"))
                    return fail(tr("the SVG declares a foreign namespace"));
            for (const auto &attribute : xml.attributes()) {
                const QString attributeName = attribute.qualifiedName().toString();
                if (!attribute.namespaceUri().isEmpty() || !attributes.contains(attributeName))
                    return fail(tr("the SVG uses the attribute \"%1\", which is not allowed").arg(attributeName));
                // After the local url(#id) references are taken out, nothing
                // that could name another resource may be left in a value.
                QString value = attribute.value().toString();
                value.remove(localUrl);
                if (value.contains(anyUrl) || value.contains(scheme) || value.contains("//")
                    || value.contains('\\') || value.contains('<') || value.contains("@"))
                    return fail(tr("the SVG refers to something outside itself in \"%1\"").arg(attributeName));
            }
            if (stack.isEmpty() && !xml.attributes().hasAttribute("viewBox"))
                return fail(tr("the SVG has no viewBox"));
            stack << name;
            break;
        }
        case QXmlStreamReader::EndElement:
            stack.removeLast();
            --depth;
            break;
        case QXmlStreamReader::Characters:
            if (!xml.isWhitespace() && (xml.isCDATA() || (stack.value(stack.size() - 1) != "title"
                                                          && stack.value(stack.size() - 1) != "desc")))
                return fail(tr("the SVG contains text outside a title"));
            break;
        default:
            break;
        }
    }
    if (xml.hasError())
        return fail(tr("the SVG is not well-formed XML (%1)").arg(xml.errorString()));
    if (count == 0)
        return fail(tr("the document is not an SVG"));
    return true;
}

QImage renderSvg(const QByteArray &svg, int size, QString *error) {
    if (!validateSvg(svg, error))
        return {};
    QSvgRenderer renderer(svg);
    if (!renderer.isValid() || renderer.viewBoxF().isEmpty()) {
        *error = tr("the SVG could not be rendered");
        return {};
    }
    QImage image(size, size, QImage::Format_ARGB32_Premultiplied);
    image.fill(Qt::transparent);
    QPainter painter(&image);
    painter.setRenderHint(QPainter::Antialiasing);
    renderer.setAspectRatioMode(Qt::KeepAspectRatio);
    renderer.render(&painter, QRectF(0, 0, size, size));
    painter.end();

    // A drawing with nothing visible would replace an icon with a blank square.
    bool visible = false;
    for (int y = 0; y < size && !visible; y += 4)
        for (int x = 0; x < size && !visible; x += 4)
            visible = qAlpha(image.pixel(x, y)) > 16;
    if (!visible) {
        *error = tr("the SVG renders as an empty image");
        return {};
    }
    return image;
}

// --- Originals --------------------------------------------------------------

QImage originalImage(const App &app, int size) {
    QImage image(size, size, QImage::Format_ARGB32_Premultiplied);
    image.fill(Qt::transparent);
    QPainter painter(&image);
    painter.setRenderHints(QPainter::Antialiasing | QPainter::SmoothPixmapTransform);
    bool drawn = false;
    if (app.iconFile.endsWith(".svg", Qt::CaseInsensitive) || app.iconFile.endsWith(".svgz", Qt::CaseInsensitive)) {
        QSvgRenderer renderer(app.iconFile);
        if (renderer.isValid()) {
            renderer.setAspectRatioMode(Qt::KeepAspectRatio);
            renderer.render(&painter, QRectF(0, 0, size, size));
            drawn = true;
        }
    } else if (!app.iconFile.isEmpty()) {
        const QImage source = QImageReader(app.iconFile).read();
        if (!source.isNull()) {
            const QImage scaled = source.scaled(size, size, Qt::KeepAspectRatio, Qt::SmoothTransformation);
            painter.drawImage((size - scaled.width()) / 2, (size - scaled.height()) / 2, scaled);
            drawn = true;
        }
    }
    if (!drawn) {
        // No usable original: a neutral tile with the initial keeps the app's
        // place on the reference sheet, and its name still carries the identity.
        painter.setPen(Qt::NoPen);
        painter.setBrush(QColor("#5b6070"));
        painter.drawRoundedRect(QRectF(size * .08, size * .08, size * .84, size * .84), size * .2, size * .2);
        QFont font = painter.font();
        font.setPixelSize(size / 2);
        font.setBold(true);
        painter.setFont(font);
        painter.setPen(Qt::white);
        painter.drawText(image.rect(), Qt::AlignCenter, app.name.left(1).toUpper());
    }
    return image;
}

QString snapshotOriginal(const Paths &paths, const App &app, QString *error) {
    const QString base = paths.originalsDir() + "/" + app.id;
    if (QFileInfo::exists(base + ".png") && readJson(base + ".json").value("fingerprint").toString() == app.fingerprint)
        return base + ".png";
    QByteArray png;
    QBuffer buffer(&png);
    buffer.open(QIODevice::WriteOnly);
    originalImage(app, ReferenceSize).save(&buffer, "PNG");
    const QByteArray record = QJsonDocument(QJsonObject{{"id", app.id}, {"fingerprint", app.fingerprint},
                                                        {"icon", app.iconValue}, {"file", app.iconFile}}).toJson();
    if (!writeAtomic(base + ".png", png, error) || !writeAtomic(base + ".json", record, error))
        return {};
    return base + ".png";
}

// --- Files, locking ---------------------------------------------------------

bool writeAtomic(const QString &path, const QByteArray &bytes, QString *error) {
    const QFileInfo info(path);
    if (!QDir().mkpath(info.absolutePath())) {
        *error = tr("Could not create %1").arg(info.absolutePath());
        return false;
    }
    if (info.isDir()) {
        *error = tr("Could not write %1: it is a directory").arg(path);
        return false;
    }
    QSaveFile file(path);
    if (!file.open(QIODevice::WriteOnly) || file.write(bytes) != bytes.size() || !file.commit()) {
        *error = tr("Could not write %1: %2").arg(path, file.errorString());
        return false;
    }
    return true;
}

// Applies every change or none: on the first failure the files already changed
// are put back as they were, so an activation never stops halfway.
bool commitChanges(const QList<FileChange> &changes, QString *error) {
    QList<std::optional<QByteArray>> before;
    for (const FileChange &change : changes) {
        if (QFileInfo(change.path).isDir()) {
            *error = tr("Could not write %1: it is a directory").arg(change.path);
            return false;
        }
        before << readFile(change.path);
    }
    for (int i = 0; i < changes.size(); ++i) {
        const FileChange &change = changes[i];
        bool ok = true;
        if (change.after)
            ok = writeAtomic(change.path, *change.after, error);
        else if (QFileInfo::exists(change.path) && !QFile::remove(change.path)) {
            *error = tr("Could not remove %1").arg(change.path);
            ok = false;
        }
        if (ok)
            continue;
        for (int j = i - 1; j >= 0; --j) {
            QString ignored;
            if (before[j])
                writeAtomic(changes[j].path, *before[j], &ignored);
            else
                QFile::remove(changes[j].path);
        }
        return false;
    }
    return true;
}

std::unique_ptr<QLockFile> acquireLock(const Paths &paths, QString *error) {
    QDir().mkpath(paths.state);
    auto lock = std::make_unique<QLockFile>(paths.lockFile());
    // Never stale by age: a generation can run for an hour. A lock whose
    // process has died is still taken over, since QLockFile checks the PID.
    lock->setStaleLockTime(0);
    if (!lock->tryLock(0)) {
        *error = tr("Another Themify job is already running.");
        return nullptr;
    }
    return lock;
}

// --- Activation -------------------------------------------------------------

namespace {

// Keeps a copy of a file about to be replaced. Backups are named by content
// and never rewritten or deleted, so every version the user had stays around.
QString backUp(const Paths &paths, const QString &id, const QByteArray &content, QString *error) {
    const QString path = paths.backupsDir() + "/" + id + "/" + sha256(content).left(16) + ".desktop";
    if (QFileInfo::exists(path) || writeAtomic(path, content, error))
        return path;
    return {};
}

// Works out how to undo one override. Sets change when the file must be
// rewritten or removed; a file the user took over is left exactly as it is.
bool planRestore(const Paths &paths, const QString &id, const Entry &entry, std::optional<FileChange> *change,
                 ActivationResult *result) {
    const auto current = readFile(entry.path);
    if (!current)
        return true;
    if (sha256(*current) == entry.managedHash) {
        if (!entry.hadUserFile) {
            *change = FileChange{entry.path, std::nullopt};
        } else {
            const auto original = readFile(entry.backup);
            *change = FileChange{entry.path, original ? *original : withDesktopIcon(*current, entry.originalIcon)};
        }
        ++result->restored;
        return true;
    }
    if (!isThemifyIcon(paths, desktopValue(*current, "Icon"))) {
        // The user set their own icon since; the file is theirs again.
        ++result->kept;
        return true;
    }
    // Edited since Themify wrote it: keep the edits, put back only the icon.
    if (backUp(paths, id, *current, &result->error).isEmpty())
        return false;
    *change = FileChange{entry.path, withDesktopIcon(*current, entry.originalIcon)};
    result->warnings << tr("%1 was edited after Themify changed it; its other changes were kept.").arg(entry.path);
    ++result->restored;
    return true;
}

QByteArray activeBytes(const ThemeInfo &theme, const QJsonObject &icons) {
    return QJsonDocument(QJsonObject{{"theme", theme.slug}, {"cacheKey", theme.cacheKey}, {"icons", icons}})
        .toJson();
}

} // namespace

ActivationResult applyIcons(const Paths &paths, const QString &expectedCacheKey, bool allowPartial,
                            const QString &desktopId) {
    ActivationResult result;
    const auto lock = acquireLock(paths, &result.error);
    if (!lock)
        return result;

    const ThemeInfo theme = readTheme(paths);
    result.theme = theme.slug;
    result.cacheKey = theme.cacheKey;
    if (!theme.valid) {
        result.error = tr("No current Omarchy theme was found.");
        return result;
    }
    if (!expectedCacheKey.isEmpty() && expectedCacheKey != theme.cacheKey) {
        result.error = tr("The theme changed to %1 in the meantime, so nothing was applied.").arg(theme.slug);
        return result;
    }

    const Inventory found = inventory(paths, theme);
    result.warnings = found.warnings;
    if (!desktopId.isEmpty() && std::none_of(found.apps.begin(), found.apps.end(),
            [&](const App &app) { return app.id == desktopId; })) {
        result.error = tr("No installed launcher has the ID %1.").arg(desktopId);
        return result;
    }
    const ThemeCache cache(paths, theme);
    QHash<QString, Entry> manifest = readManifest(paths);
    const QHash<QString, Entry> previous = manifest;
    QList<FileChange> changes;
    QJsonObject icons;
    if (!desktopId.isEmpty()) {
        const auto active = readJson(paths.activeFile());
        if (active.value("cacheKey").toString() == theme.cacheKey)
            icons = active.value("icons").toObject();
    }
    QSet<QString> handled;

    // Everything is read, checked, and backed up first; no launcher changes
    // until the whole plan is known to be writable.
    for (const App &app : found.apps) {
        if (!desktopId.isEmpty() && app.id != desktopId) continue;
        if (!cache.has(app)) {
            ++result.missing;
            continue;
        }
        const QString icon = cache.iconPath(app.id);
        if (QImageReader(icon).read().isNull()) {
            result.error = tr("The cached icon for %1 is damaged: %2").arg(app.name, icon);
            return result;
        }
        const auto current = readFile(app.overridePath);
        const auto known = previous.constFind(app.id);
        Entry entry;
        QByteArray base;
        if (!current) {
            const auto source = readFile(app.path);
            if (!source) {
                result.error = tr("Could not read %1").arg(app.path);
                return result;
            }
            base = *source;
            entry = {app.overridePath, false, app.iconValue, {}, app.path, {}};
        } else if (known != previous.constEnd() && known->path == app.overridePath
                   && sha256(*current) == known->managedHash) {
            // Still exactly what Themify wrote. A copy of a packaged launcher is
            // rebuilt from the package's file, so its updates are not shadowed.
            entry = *known;
            const auto source = entry.hadUserFile || app.sourcePath.isEmpty() ? std::nullopt : readFile(app.sourcePath);
            base = source ? *source : *current;
            if (source) {
                entry.source = app.sourcePath;
                entry.originalIcon = app.iconValue;
            }
        } else {
            // The user's own file: seen for the first time, taken back, or
            // edited since Themify wrote it. What they have now, with its
            // original icon, becomes the version a restore returns to.
            entry = {app.overridePath, true, app.iconValue, {}, app.sourcePath, {}};
            base = isThemifyIcon(paths, desktopValue(*current, "Icon")) ? withDesktopIcon(*current, app.iconValue)
                                                                        : *current;
            entry.backup = base.isEmpty() ? QString() : backUp(paths, app.id, base, &result.error);
            if (entry.backup.isEmpty() && !result.error.isEmpty())
                return result;
        }
        const QByteArray updated = withDesktopIcon(base, icon);
        if (updated.isEmpty()) {
            result.error = tr("%1 has no [Desktop Entry] section, so its icon cannot be set.").arg(app.overridePath);
            return result;
        }
        entry.managedHash = sha256(updated);
        manifest.insert(app.id, entry);
        handled << app.id;
        if (!current || *current != updated)
            changes << FileChange{app.overridePath, updated};
        icons.insert(app.id, icon);
        ++result.applied;
    }
    if (result.applied == 0) {
        result.error = desktopId.isEmpty() ? tr("No icons are cached for %1 yet. Generate them first.").arg(theme.slug)
            : tr("No icon for %1 is cached in %2 yet.").arg(desktopId, theme.slug);
        return result;
    }
    if (result.missing > 0 && !allowPartial) {
        result.applied = 0;
        result.error = tr("%1 of %2 apps have no icon for %3 yet. Generate the rest, or apply the partial set on purpose.")
                           .arg(result.missing).arg(found.apps.size()).arg(theme.slug);
        return result;
    }

    // Overrides for apps that have no artwork in this theme, or are gone, go
    // back to their originals rather than keep another theme's icon.
    for (auto it = previous.begin(); it != previous.end(); ++it) {
        if (!desktopId.isEmpty() || handled.contains(it.key()))
            continue;
        std::optional<FileChange> change;
        if (!planRestore(paths, it.key(), *it, &change, &result))
            return result;
        if (change)
            changes << *change;
        manifest.remove(it.key());
    }

    // The manifest leads, so a crash can leave an entry without its file but
    // never an override Themify has no record of.
    changes.prepend({paths.manifestFile(), manifestBytes(manifest)});
    changes.append({paths.activeFile(), activeBytes(theme, icons)});
    // Each original icon is kept as a picture too, before its launcher changes.
    for (const App &app : found.apps) {
        QString why;
        if (handled.contains(app.id) && snapshotOriginal(paths, app, &why).isEmpty())
            result.warnings << why;
    }
    if (!commitChanges(changes, &result.error)) {
        result.applied = result.restored = 0;
        return result;
    }
    result.ok = true;
    return result;
}

ActivationResult restoreOriginals(const Paths &paths) {
    ActivationResult result;
    const auto lock = acquireLock(paths, &result.error);
    if (!lock)
        return result;
    const ThemeInfo theme = readTheme(paths);
    result.theme = theme.slug;
    result.cacheKey = theme.cacheKey;

    const QHash<QString, Entry> manifest = readManifest(paths);
    QList<FileChange> changes;
    for (auto it = manifest.begin(); it != manifest.end(); ++it) {
        std::optional<FileChange> change;
        if (!planRestore(paths, it.key(), *it, &change, &result))
            return result;
        if (change)
            changes << *change;
    }
    // The emptied manifest goes last here: if anything fails it still
    // describes the overrides that are in place.
    changes.append({paths.activeFile(), activeBytes(theme, {})});
    changes.append({paths.manifestFile(), manifestBytes({})});
    if (!commitChanges(changes, &result.error)) {
        result.restored = 0;
        return result;
    }
    result.ok = true;
    return result;
}

// --- Status -----------------------------------------------------------------

Status readStatus(const Paths &paths) {
    Status status;
    status.theme = readTheme(paths);
    status.provider = readProvider(paths);
    status.inventory = inventory(paths, status.theme);
    const ThemeCache cache(paths, status.theme);
    for (const App &app : std::as_const(status.inventory.apps))
        if (!cache.has(app))
            status.pending << app;
    const QJsonObject active = readJson(paths.activeFile());
    status.activeTheme = active.value("theme").toString();
    status.activeCacheKey = active.value("cacheKey").toString();
    status.activeCount = active.value("icons").toObject().size();
    status.managed = readManifest(paths).size();
    // A job file still marked running with nobody holding the lock means the
    // last generation was cut short; what it finished is already in the cache.
    if (readJson(paths.jobFile()).value("status").toString() == "running") {
        QLockFile probe(paths.lockFile());
        probe.setStaleLockTime(0);
        if (QFileInfo::exists(paths.state) && probe.tryLock(0)) {
            status.interruptedJob = true;
            probe.unlock();
        }
    }
    return status;
}

} // namespace themify
