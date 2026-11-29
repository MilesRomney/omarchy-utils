// Headless commands, for agents and scripts: JSON on stdout, progress and
// errors on stderr, exit status 0 only when the command did all it was asked.
#include "cli.h"

#include <QCoreApplication>
#include <QEventLoop>
#include <QTimer>
#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QTextStream>
#include <cstdio>

#include "generator.h"
#include "library.h"

using namespace themify;

namespace {

QString tr(const char *text) { return QCoreApplication::translate("Themify", text); }

void printJson(FILE *stream, const QJsonObject &object, bool compact) {
    const QByteArray bytes = QJsonDocument(object).toJson(compact ? QJsonDocument::Compact : QJsonDocument::Indented);
    std::fputs(bytes.constData(), stream);
    if (compact)
        std::fputc('\n', stream);
    std::fflush(stream);
}

int fail(const QString &message, bool json, QJsonObject result = {}) {
    std::fprintf(stderr, "themify: %s\n", qPrintable(message));
    if (json) {
        result.insert("ok", false);
        result.insert("error", message);
        printJson(stdout, result, false);
    }
    return 1;
}

QJsonObject statusJson(const Paths &paths, const Status &status) {
    return {{"theme", status.theme.slug},
            {"cacheKey", status.theme.cacheKey},
            {"cacheDir", status.theme.cacheDir(paths)},
            {"wallpaper", status.theme.wallpaper},
            {"provider", QJsonObject{{"name", status.provider.name},
                                     {"supported", status.provider.supported},
                                     {"executable", status.provider.executable},
                                     {"error", status.provider.error}}},
            {"total", status.total()},
            {"cached", status.cached()},
            {"missing", int(status.pending.size())},
            {"applied", status.applied()},
            {"active", QJsonObject{{"theme", status.activeTheme}, {"cacheKey", status.activeCacheKey},
                                   {"icons", status.activeCount}}},
            {"managedOverrides", status.managed},
            {"interruptedJob", status.interruptedJob},
            {"warnings", QJsonArray::fromStringList(status.inventory.warnings)}};
}

QJsonObject activationJson(const ActivationResult &result) {
    return {{"ok", result.ok}, {"error", result.error}, {"theme", result.theme}, {"cacheKey", result.cacheKey},
            {"applied", result.applied}, {"restored", result.restored}, {"keptUserFiles", result.kept},
            {"missing", result.missing}, {"warnings", QJsonArray::fromStringList(result.warnings)}};
}

int finishActivation(const ActivationResult &result, bool json, const QString &done) {
    if (!result.ok)
        return fail(result.error, json, activationJson(result));
    if (json)
        printJson(stdout, activationJson(result), false);
    else
        std::printf("%s\n", qPrintable(done));
    for (const QString &warning : result.warnings)
        std::fprintf(stderr, "themify: %s\n", qPrintable(warning));
    return 0;
}

Status themeStatus(const Paths &paths, const QString &slug) {
    Status status = readStatus(paths);
    if (!slug.isEmpty()) {
        status.theme = namedTheme(paths, slug);
        status.inventory = inventory(paths, status.theme);
        status.pending = missingApps(paths, status.theme, status.inventory.apps);
    }
    return status;
}

int generate(const Paths &paths, bool json, int limit, bool apply, const QString &slug, const QString &id) {
    const ThemeInfo target = slug.isEmpty() ? readTheme(paths) : namedTheme(paths, slug);
    if (apply && target.cacheKey != readTheme(paths).cacheKey)
        return fail("Only the current desktop theme can be applied.", json);
    int imported = 0; QString importError;
    if (!importBootstrap(paths, target, &imported, &importError)) return fail(importError, json);
    const Status status = themeStatus(paths, slug);
    if (!status.theme.valid)
        return fail(tr("No current Omarchy theme was found."), json);
    QList<App> pending = missingApps(paths, status.theme, libraryApps(paths, status.theme), true);
    if (!id.isEmpty()) {
        pending.clear();
        for (const App &app : libraryApps(paths, status.theme)) if (app.id == id) pending << app;
        if (pending.isEmpty()) return fail("The requested icon is not in this library.", json);
    }
    if (limit > 0)
        pending = pending.mid(0, limit);

    QJsonObject result = statusJson(paths, status);
    Generator::Summary summary;
    summary.theme = status.theme.slug;
    summary.cacheKey = status.theme.cacheKey;
    if (!pending.isEmpty()) {
        Generator generator(paths);
        QObject::connect(&generator, &Generator::progress, [](int done, int total, const QStringList &names) {
            printJson(stderr, {{"event", "progress"}, {"done", done}, {"total", total},
                               {"batch", QJsonArray::fromStringList(names)}}, true);
        });
        QObject::connect(&generator, &Generator::finished, [&](const Generator::Summary &s) {
            summary = s;
            QCoreApplication::exit(0);
        });
        // SIGINT and SIGTERM arrive as quit(): stop claude and say so.
        QObject::connect(qApp, &QCoreApplication::aboutToQuit, &generator, &Generator::cancel);
        QString error;
        if (!generator.start(pending, status.theme, &error, slug.isEmpty() || apply))
            return fail(error, json, result);
        QCoreApplication::exec();
        if (generator.running()) {
            // Interrupted: give claude a moment to stop cleanly before leaving.
            QEventLoop loop;
            QObject::connect(&generator, &Generator::finished, &loop, &QEventLoop::quit);
            QTimer::singleShot(4000, &loop, &QEventLoop::quit);
            generator.cancel();
            loop.exec();
            summary.outcome = Generator::Outcome::Cancelled;
        }
    }

    const Status after = themeStatus(paths, slug);
    result = statusJson(paths, after);
    result.insert("outcome", summary.outcomeName());
    result.insert("requested", summary.requested);
    result.insert("generated", summary.generated);
    result.insert("rejected", QJsonArray::fromStringList(summary.rejected));
    result.insert("jobDir", summary.jobDir);
    if (!summary.ok())
        return fail(summary.error.isEmpty() ? tr("Generation was stopped.") : summary.error, json, result);

    if (apply) {
        // Only with --apply, and after a clean run: a --limit smoke run
        // activates its handful of icons because that was asked for.
        const ActivationResult activation = applyIcons(paths, summary.cacheKey, true);
        result.insert("activation", activationJson(activation));
        if (!activation.ok)
            return fail(activation.error, json, result);
    }
    result.insert("ok", true);
    if (json)
        printJson(stdout, result, false);
    else
        std::printf("%s\n", qPrintable(tr("%1 of %2 icons are cached for %3.")
                                           .arg(after.cached()).arg(after.total()).arg(after.theme.slug)));
    return 0;
}

int installSkill(const Paths &paths, bool json) {
    const auto skill = readFile(":/skill/SKILL.md");
    if (!skill)
        return fail("The bundled skill is missing from this build.", json);
    // Claude Code always gets it; Codex too when it is set up on this machine.
    QStringList targets{paths.home + "/.claude/skills/themify/SKILL.md"};
    if (QFile::exists(paths.home + "/.codex/skills"))
        targets << paths.home + "/.codex/skills/themify/SKILL.md";
    for (const QString &target : std::as_const(targets)) {
        QString error;
        if (!writeAtomic(target, *skill, &error))
            return fail(error, json);
    }
    if (json)
        printJson(stdout, {{"ok", true}, {"installed", QJsonArray::fromStringList(targets)}}, false);
    else
        std::printf("%s\n", qPrintable(targets.join('\n')));
    return 0;
}

} // namespace

bool isHeadlessCommand(const QStringList &arguments) {
    static const QStringList commands{"inventory", "status", "generate", "apply", "restore", "skill", "bootstrap", "library"};
    return commands.contains(arguments.value(0));
}

int runCli(const QStringList &arguments, const Paths &initialPaths) {
    Paths paths = initialPaths;
    const QString command = arguments.value(0);
    QStringList options = arguments.mid(1);
    const bool json = options.removeAll("--json") > 0;
    const bool yes = options.removeAll("--yes") > 0;
    const bool apply = options.removeAll("--apply") > 0;
    const bool partial = options.removeAll("--partial") > 0;
    auto takeOption = [&](const QString &key) -> QString {
        const int at = options.indexOf(key);
        if (at < 0) return {};
        const QString value = options.value(at + 1);
        if (value.isEmpty() || value.startsWith("--")) return {};
        options.remove(at, 2); return value;
    };
    const QString slug = takeOption("--theme");
    const QString id = takeOption("--id");
    const QString directory = takeOption("--directory");
    const QString choice = takeOption("--provider");
    if (!choice.isEmpty()) {
        if (!QStringList{"default", "claude", "agy", "codex"}.contains(choice)) return fail("Unknown AI provider.", json), 2;
        paths.providerOverride = choice;
    }
    if (command == "bootstrap") {
        const QString action = options.value(0);
        if (options.size() != 1 || (action != "import" && action != "export") || !yes)
            return fail("Use bootstrap import|export --yes [--theme SLUG] [--directory PATH] --json", json), 2;
        const ThemeInfo target = slug.isEmpty() ? readTheme(paths) : namedTheme(paths, slug);
        if (!target.valid) return fail("Unknown theme.", json);
        QString error; int count = 0;
        const bool ok = action == "import" ? importBootstrap(paths, target, &count, &error)
            : !directory.isEmpty() && exportBootstrap(paths, target, directory, &error);
        if (!ok) return fail(error.isEmpty() ? "Export needs --directory PATH." : error, json);
        printJson(stdout, {{"ok", true}, {"theme", target.slug}, {"imported", count}}, false);
        return 0;
    }
    if (command == "library") {
        if (!options.isEmpty()) return fail("Unknown library option.", json), 2;
        QJsonArray themes;
        for (const ThemeInfo &t : availableThemes(paths)) themes << QJsonObject{{"theme", t.slug}, {"cacheKey", t.cacheKey}};
        printJson(stdout, {{"themes", themes}}, false); return 0;
    }
    int limit = 0;
    const int limitAt = options.indexOf("--limit");
    if (limitAt >= 0) {
        bool ok = false;
        limit = options.value(limitAt + 1).toInt(&ok);
        if (!ok || limit < 1)
            return fail("--limit needs a number of icons, 1 or more.", json), 2;
        options.remove(limitAt, 2);
    }
    if (command == "skill" && options == QStringList{"install"})
        return installSkill(paths, json);
    if (!options.isEmpty() || command == "skill")
        return fail(QStringLiteral("Unknown option for %1: %2").arg(command, options.join(' ')), json), 2;

    if (command == "status") {
        QJsonObject result = statusJson(paths, themeStatus(paths, slug));
        if (json) {
            printJson(stdout, result, false);
        } else {
            std::printf("%s\n", qPrintable(tr("%1 of %2 icons are cached for %3.")
                                               .arg(result["cached"].toInt()).arg(result["total"].toInt())
                                               .arg(result["theme"].toString())));
        }
        return 0;
    }
    if (command == "inventory") {
        const ThemeInfo theme = slug.isEmpty() ? readTheme(paths) : namedTheme(paths, slug);
        const Inventory found = inventory(paths, theme);
        const ThemeCache cache(paths, theme);
        QJsonArray apps;
        for (const App &app : found.apps) {
            if (json)
                apps << QJsonObject{{"id", app.id}, {"name", app.name}, {"desktopFile", app.path},
                                    {"userFile", app.userFile}, {"icon", app.iconValue},
                                    {"iconFile", app.iconFile}, {"cached", cache.has(app)},
                                    {"generated", cache.has(app) ? cache.iconPath(app.id) : QString()}};
            else
                std::printf("%s\t%s\n", qPrintable(app.id), qPrintable(app.name));
        }
        if (json)
            printJson(stdout, {{"theme", theme.slug}, {"cacheKey", theme.cacheKey}, {"count", int(apps.size())},
                               {"apps", apps}, {"warnings", QJsonArray::fromStringList(found.warnings)}}, false);
        return 0;
    }

    // Everything below spends from the user's AI account or changes their
    // launchers, so it must be asked for outright.
    if (!yes)
        return fail(QStringLiteral("`themify %1` changes things; pass --yes to confirm.").arg(command), json), 2;
    if (command == "generate")
        return generate(paths, json, limit, apply, slug, id);
    if (command == "apply") {
        const ActivationResult result = applyIcons(paths, {}, partial, id);
        return finishActivation(result, json, tr("%1 apps now use %2 icons.").arg(result.applied).arg(result.theme));
    }
    return finishActivation(restoreOriginals(paths), json,
                            tr("Original icons are back. Generated icons stay cached for next time."));
}
