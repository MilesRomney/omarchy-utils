#include <QDir>
#include <QElapsedTimer>
#include <QFile>
#include <QImage>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QQmlApplicationEngine>
#include <QQmlContext>
#include <QQuickStyle>
#include <QQuickWindow>
#include <QTemporaryDir>
#include <QtTest>

#include "backend.h"
#include "core.h"
#include "generator.h"
#include "library.h"
#include "theme.h"
#include "translator.h"

using namespace themify;

namespace {

const char *GoodSvg = "<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 256 256'>"
                      "<rect x='16' y='16' width='224' height='224' rx='52' fill='#112233'/></svg>";

// tests/fake-claude stands in for the claude command. It records how it was
// called, and answers with a canned reply when the test left one, or else
// with a valid icon for every app ID it finds in the prompt.

void write(const QString &path, const QByteArray &contents) {
    QDir().mkpath(QFileInfo(path).absolutePath());
    QFile file(path);
    QVERIFY2(file.open(QIODevice::WriteOnly), qPrintable(path));
    file.write(contents);
}

QByteArray read(const QString &path) { return readFile(path).value_or(QByteArray()); }

// A whole fake machine in a temp directory: Omarchy's config and current
// theme, packaged and user launchers, icons, and a fake claude.
struct Sandbox {
    QTemporaryDir dir;
    Paths paths;
    QString fake;

    Sandbox() {
        const QString root = dir.path();
        paths.home = root + "/home";
        paths.omarchyConfig = root + "/config/omarchy";
        paths.currentTheme = root + "/current";
        paths.state = root + "/state/themify";
        paths.data = root + "/data/themify";
        paths.desktopDirs = {root + "/home/applications", root + "/local/applications", root + "/usr/applications"};
        paths.iconDirs = {root + "/usr/icons"};
        paths.pixmapDirs = {root + "/usr/pixmaps"};
        paths.desktops = {"Hyprland"};
        fake = root + "/fake";
        paths.claude = fake + "/claude";
        QDir().mkpath(fake);
        QVERIFY(QFile::copy(FAKE_CLAUDE, paths.claude));
        QFile::setPermissions(paths.claude, QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner);
        write(paths.omarchyConfig + "/defaults/agent", "claude\n");
        setTheme("tokyo", "#7aa2f7");
    }

    void setTheme(const QString &slug, const QString &accent) const {
        write(paths.currentTheme + "/theme.name", slug.toUtf8() + "\n");
        write(paths.currentTheme + "/theme/colors.toml",
              "accent = \"" + accent.toUtf8() + "\"\nbackground = \"#1a1b26\"\nforeground = \"#a9b1d6\"\n");
    }

    QString user(const QString &id) const { return paths.desktopDirs[0] + "/" + id + ".desktop"; }
    QString packaged(const QString &id) const { return paths.desktopDirs[2] + "/" + id + ".desktop"; }

    static QByteArray entry(const QString &name, const QString &icon, const QByteArray &extra = {}) {
        return "[Desktop Entry]\nType=Application\nName=" + name.toUtf8() + "\nName[da]=" + name.toUtf8()
             + " (da)\nExec=" + name.toLower().toUtf8() + " --flag %U\nIcon=" + icon.toUtf8() + "\n" + extra;
    }

    // A packaged app with its own pixmap icon, in a color derived from the name.
    void addApp(const QString &id) const {
        QImage image(64, 64, QImage::Format_ARGB32);
        image.fill(QColor::fromHsv(qHash(id) % 360, 200, 200));
        QDir().mkpath(paths.pixmapDirs[0]);
        QVERIFY(image.save(paths.pixmapDirs[0] + "/" + id + ".png"));
        write(packaged(id), entry(id, id));
    }

    int calls() const { return read(fake + "/calls").trimmed().toInt(); }

    Generator::Summary generate(int batchSize = 6, int timeoutMs = 0) const {
        const Status status = readStatus(paths);
        Generator generator(paths);
        generator.setBatchSize(batchSize);
        if (timeoutMs > 0)
            generator.setTimeoutMs(timeoutMs);
        Generator::Summary summary;
        bool done = false;
        QObject::connect(&generator, &Generator::finished, [&](const Generator::Summary &s) {
            summary = s;
            done = true;
        });
        QString error;
        if (!generator.start(status.pending, status.theme, &error)) {
            summary.outcome = Generator::Outcome::Failed;
            summary.error = error;
            return summary;
        }
        [&] { QTRY_VERIFY_WITH_TIMEOUT(done, 20000); }();
        return summary;
    }

    QJsonObject active() const { return QJsonDocument::fromJson(read(paths.activeFile())).object(); }
};

QByteArray reply(const QJsonArray &icons) {
    return QJsonDocument(QJsonObject{{"type", "result"}, {"is_error", false}, {"result", ""},
                                     {"structured_output", QJsonObject{{"icons", icons}}}}).toJson();
}

QJsonObject icon(const QString &id, const QString &svg = GoodSvg) { return {{"id", id}, {"svg", svg}}; }

} // namespace

class ThemifyTests : public QObject {
    Q_OBJECT

private slots:
    void initTestCase() { QQuickStyle::setStyle("Material"); }

    // --- Inventory ---

    void inventoryFollowsPrecedenceAndVisibility() {
        Sandbox box;
        write(box.packaged("editor"), Sandbox::entry("Packaged Editor", "editor"));
        write(box.paths.desktopDirs[1] + "/editor.desktop", Sandbox::entry("Local Editor", "editor"));
        write(box.user("editor"), Sandbox::entry("My Editor", "editor"));
        write(box.paths.desktopDirs[2] + "/kde/tool.desktop", Sandbox::entry("Nested", "tool"));
        write(box.packaged("hidden"), Sandbox::entry("Hidden", "x", "NoDisplay=true\n"));
        write(box.packaged("removed"), Sandbox::entry("Removed", "x"));
        write(box.user("removed"), Sandbox::entry("Removed", "x", "Hidden=true\n"));
        write(box.packaged("gnome"), Sandbox::entry("GnomeOnly", "x", "OnlyShowIn=GNOME;\n"));
        write(box.packaged("nothere"), Sandbox::entry("NotHere", "x", "NotShowIn=Hyprland;\n"));
        write(box.packaged("ours"), Sandbox::entry("Ours", "x", "OnlyShowIn=Hyprland;KDE;\n"));
        write(box.packaged("link"), "[Desktop Entry]\nType=Link\nName=Link\nURL=https://example.com\n");

        const Inventory found = inventory(box.paths, readTheme(box.paths));
        QStringList ids;
        for (const App &app : found.apps)
            ids << app.id;
        ids.sort();
        QCOMPARE(ids, QStringList({"editor", "kde-tool", "ours"}));

        const App editor = *std::find_if(found.apps.begin(), found.apps.end(), [](const App &a) { return a.id == "editor"; });
        QCOMPARE(editor.name, QString("My Editor"));
        QVERIFY(editor.userFile);
        QCOMPARE(editor.path, box.user("editor"));
        // The packaged file behind a user override is the nearest one, not the last.
        QCOMPARE(editor.sourcePath, box.paths.desktopDirs[1] + "/editor.desktop");
    }

    void iconsResolveThroughThemeHicolorPixmapsAndPaths() {
        Sandbox box;
        const QString icons = box.paths.iconDirs[0];
        write(icons + "/Fancy/index.theme", "[Icon Theme]\nName=Fancy\nInherits=Base\n");
        write(icons + "/Base/index.theme", "[Icon Theme]\nName=Base\n");
        write(box.paths.currentTheme + "/theme/icons.theme", "Fancy\n");
        write(icons + "/hicolor/48x48/apps/sized.png", "small");
        write(icons + "/hicolor/256x256/apps/sized.png", "large");
        write(icons + "/hicolor/64x64@2x/apps/sized.png", "medium");
        write(icons + "/Base/apps/scalable/inherited.svg", "<svg/>");
        write(icons + "/hicolor/48x48/apps/inherited.png", "fallback");
        write(box.paths.pixmapDirs[0] + "/legacy.xpm", "xpm");
        write(box.dir.path() + "/abs.png", "abs");
        const QStringList wanted{"sized", "inherited", "legacy.xpm", box.dir.path() + "/abs.png", "nowhere"};
        for (int i = 0; i < wanted.size(); ++i)
            write(box.packaged(QString("app%1").arg(i)), Sandbox::entry(QString("App%1").arg(i), wanted[i]));

        const QList<App> apps = inventory(box.paths, readTheme(box.paths)).apps;
        QCOMPARE(apps.size(), 5);
        QCOMPARE(apps[0].iconFile, icons + "/hicolor/256x256/apps/sized.png");
        QCOMPARE(apps[1].iconFile, icons + "/Base/apps/scalable/inherited.svg");
        QCOMPARE(apps[2].iconFile, box.paths.pixmapDirs[0] + "/legacy.xpm");
        QCOMPARE(apps[3].iconFile, box.dir.path() + "/abs.png");
        QVERIFY(apps[4].iconFile.isEmpty());

        // The fingerprint follows the icon's content, so a changed original is noticed.
        const QString before = apps[0].fingerprint;
        write(icons + "/hicolor/256x256/apps/sized.png", "redrawn");
        QVERIFY(inventory(box.paths, readTheme(box.paths)).apps[0].fingerprint != before);
    }

    void inventoryHonorsOmarchyHiddenAppsAndTryExec() {
        Sandbox box;
        box.addApp("visible");
        box.addApp("hidden-by-omarchy");
        box.addApp("btop");
        write(box.packaged("with-args"), Sandbox::entry("Launchable", "x",
            "TryExec=" + QCoreApplication::applicationFilePath().toUtf8() + " --some-argument\n"));
        write(box.packaged("missing-program"), Sandbox::entry("Missing", "x", "TryExec=themify-nonexistent-fixture-program\n"));
        box.paths.launcherHides = box.dir.path() + "/launcher.hides";
        write(box.paths.launcherHides, "# Fixture exclusions\nhidden-by-omarchy.desktop\nbtop\n");
        const auto found = inventory(box.paths, readTheme(box.paths));
        QStringList ids;
        for (const auto &app : found.apps) ids << app.id;
        ids.sort();
        QCOMPARE(ids, QStringList({"btop", "visible", "with-args"}));
    }

    void desktopIconEditTouchesOnlyTheMainIconLine() {
        const QByteArray original = "# comment\n[Desktop Entry]\nName=App\nIcon=old\nExec=app %U\nName[da]=Æble\n\n"
                                    "[Desktop Action new]\nName=New\nIcon=action-icon\nExec=app --new\n";
        QByteArray expected = original;
        expected.replace("Icon=old", "Icon=/x/new.png");
        QCOMPARE(withDesktopIcon(original, "/x/new.png"), expected);
        QCOMPARE(withDesktopIcon(expected, "old"), original);

        // Without an Icon line one is added inside the main group, not at the end.
        const QByteArray added = withDesktopIcon("[Desktop Entry]\nName=App\n\n[Desktop Action a]\nIcon=a\n", "new");
        QCOMPARE(added, QByteArray("[Desktop Entry]\nName=App\nIcon=new\n\n[Desktop Action a]\nIcon=a\n"));
        QCOMPARE(withDesktopIcon("[Desktop Entry]\r\nIcon=old\r\nExec=a\r\n", "new"),
                 QByteArray("[Desktop Entry]\r\nIcon=new\r\nExec=a\r\n"));
        QVERIFY(withDesktopIcon("[Other]\nIcon=x\n", "new").isEmpty());
    }

    // --- Activation and restore ---

    void applyAndRestoreRoundTrip() {
        Sandbox box;
        box.addApp("alpha");
        box.addApp("beta");
        const QByteArray mine = Sandbox::entry("Beta", "beta", "X-My-Setting=kept\n\n[Desktop Action a]\nIcon=beta\n");
        write(box.user("beta"), mine);
        const QByteArray packagedAlpha = read(box.packaged("alpha"));
        const QByteArray packagedBeta = read(box.packaged("beta"));

        QVERIFY(box.generate().ok());
        const ActivationResult applied = applyIcons(box.paths, {}, false);
        QVERIFY2(applied.ok, qPrintable(applied.error));
        QCOMPARE(applied.applied, 2);

        const ThemeInfo theme = readTheme(box.paths);
        const ThemeCache cache(box.paths, theme);
        QCOMPARE(QImage(cache.iconPath("alpha")).size(), QSize(IconSize, IconSize));

        // A packaged app gets a user override that differs only in its icon.
        QByteArray expectedAlpha = packagedAlpha;
        expectedAlpha.replace("Icon=alpha", "Icon=" + cache.iconPath("alpha").toUtf8());
        QCOMPARE(read(box.user("alpha")), expectedAlpha);
        // The user's own launcher keeps everything else it had.
        QByteArray expectedBeta = mine;
        expectedBeta.replace("Exec=beta --flag %U\nIcon=beta", "Exec=beta --flag %U\nIcon=" + cache.iconPath("beta").toUtf8());
        QCOMPARE(read(box.user("beta")), expectedBeta);
        // Packaged files are never written.
        QCOMPARE(read(box.packaged("alpha")), packagedAlpha);
        QCOMPARE(read(box.packaged("beta")), packagedBeta);

        QCOMPARE(box.active().value("theme").toString(), QString("tokyo"));
        QCOMPARE(box.active().value("cacheKey").toString(), theme.cacheKey);
        QCOMPARE(box.active().value("icons").toObject().value("alpha").toString(), cache.iconPath("alpha"));
        QCOMPARE(box.active().value("icons").toObject().size(), 2);
        // The originals are kept as pictures and as the launcher file itself.
        QVERIFY(QFile::exists(box.paths.originalsDir() + "/alpha.png"));
        QCOMPARE(QDir(box.paths.backupsDir() + "/beta").entryList(QDir::Files).size(), 1);
        QCOMPARE(read(QDir(box.paths.backupsDir() + "/beta").entryInfoList(QDir::Files)[0].filePath()), mine);

        const ActivationResult restored = restoreOriginals(box.paths);
        QVERIFY2(restored.ok, qPrintable(restored.error));
        QCOMPARE(restored.restored, 2);
        QVERIFY(!QFile::exists(box.user("alpha")));
        QCOMPARE(read(box.user("beta")), mine);
        QVERIFY(box.active().contains("icons"));
        QVERIFY(box.active().value("icons").toObject().isEmpty());
        // Restoring keeps the artwork: applying again costs nothing.
        const Status status = readStatus(box.paths);
        QCOMPARE(status.cached(), 2);
        QCOMPARE(status.managed, 0);
        QCOMPARE(box.calls(), 1);
    }

    void appliedOverridesAreNotMistakenForOriginals() {
        Sandbox box;
        box.addApp("alpha");
        box.addApp("beta");
        write(box.user("beta"), Sandbox::entry("Beta", "beta"));
        const QList<App> before = inventory(box.paths, readTheme(box.paths)).apps;
        QVERIFY(box.generate().ok());
        QVERIFY(applyIcons(box.paths, {}, false).ok);

        const Status status = readStatus(box.paths);
        QCOMPARE(status.pending.size(), 0);
        for (int i = 0; i < 2; ++i) {
            QCOMPARE(status.inventory.apps[i].iconValue, before[i].iconValue);
            QCOMPARE(status.inventory.apps[i].fingerprint, before[i].fingerprint);
            QCOMPARE(status.inventory.apps[i].iconFile, before[i].iconFile);
        }
        // A second apply is a no-op, and a restore after it still finds the true originals.
        QVERIFY(applyIcons(box.paths, {}, false).ok);
        QVERIFY(restoreOriginals(box.paths).ok);
        QVERIFY(!QFile::exists(box.user("alpha")));
        QCOMPARE(read(box.user("beta")), Sandbox::entry("Beta", "beta"));
    }

    void userEditsAfterApplyAreKept() {
        Sandbox box;
        box.addApp("alpha");
        box.addApp("beta");
        box.addApp("gamma");
        write(box.user("gamma"), Sandbox::entry("gamma", "gamma"));
        QVERIFY(box.generate().ok());
        QVERIFY(applyIcons(box.paths, {}, false).ok);

        // alpha: the user changes Exec in the override Themify created.
        QByteArray alpha = read(box.user("alpha"));
        alpha.replace("Exec=alpha --flag %U", "Exec=alpha --mine");
        write(box.user("alpha"), alpha);
        // beta: the user picks an icon of their own.
        write(box.user("beta"), Sandbox::entry("beta", "my-own-icon"));
        // gamma: the user edits their own launcher, leaving the Themify icon.
        QByteArray gamma = read(box.user("gamma"));
        gamma.replace("Name=gamma", "Name=Gamma Renamed");
        write(box.user("gamma"), gamma);

        // A theme switch re-applies over those edits without losing them.
        box.setTheme("gruvbox", "#d79921");
        QVERIFY(box.generate().ok());
        const ActivationResult again = applyIcons(box.paths, {}, false);
        QVERIFY2(again.ok, qPrintable(again.error));
        const ThemeCache cache(box.paths, readTheme(box.paths));
        QVERIFY(read(box.user("alpha")).contains("Exec=alpha --mine"));
        QVERIFY(read(box.user("alpha")).contains("Icon=" + cache.iconPath("alpha").toUtf8()));
        QVERIFY(read(box.user("gamma")).contains("Name=Gamma Renamed"));
        // Every version the user had is in the backups.
        QVERIFY(QDir(box.paths.backupsDir() + "/gamma").entryList(QDir::Files).size() >= 2);

        // Now the user edits once more, between apply and restore.
        QByteArray alphaAgain = read(box.user("alpha"));
        alphaAgain.replace("Name=alpha", "Name=Alpha Mine");
        write(box.user("alpha"), alphaAgain);

        const ActivationResult restored = restoreOriginals(box.paths);
        QVERIFY2(restored.ok, qPrintable(restored.error));
        // The edited override stays, with its edits, back on the original icon.
        const QByteArray alphaRestored = read(box.user("alpha"));
        QVERIFY(alphaRestored.contains("Exec=alpha --mine"));
        QVERIFY(alphaRestored.contains("Name=Alpha Mine"));
        QVERIFY(alphaRestored.contains("\nIcon=alpha\n"));
        QVERIFY(!restored.warnings.isEmpty());
        QByteArray gammaExpected = Sandbox::entry("gamma", "gamma");
        gammaExpected.replace("Name=gamma", "Name=Gamma Renamed");
        QCOMPARE(read(box.user("gamma")), gammaExpected);
        // beta was themed again on the second apply, from the user's own file.
        QCOMPARE(read(box.user("beta")), Sandbox::entry("beta", "my-own-icon"));
    }

    void restoreLeavesAFileTheUserTookOver() {
        Sandbox box;
        box.addApp("alpha");
        QVERIFY(box.generate().ok());
        QVERIFY(applyIcons(box.paths, {}, false).ok);
        const QByteArray own = Sandbox::entry("alpha", "my-own-icon", "X-Mine=1\n");
        write(box.user("alpha"), own);

        const ActivationResult restored = restoreOriginals(box.paths);
        QVERIFY(restored.ok);
        QCOMPARE(restored.kept, 1);
        QCOMPARE(restored.restored, 0);
        QCOMPARE(read(box.user("alpha")), own);
    }

    void packagedLauncherUpdatesReachTheOverride() {
        Sandbox box;
        box.addApp("alpha");
        QVERIFY(box.generate().ok());
        QVERIFY(applyIcons(box.paths, {}, false).ok);
        // The package updates its launcher; the untouched override must follow on the next apply.
        write(box.packaged("alpha"), Sandbox::entry("alpha", "alpha", "StartupWMClass=alpha2\n"));
        QVERIFY(applyIcons(box.paths, {}, false).ok);
        QVERIFY(read(box.user("alpha")).contains("StartupWMClass=alpha2"));
        QVERIFY(restoreOriginals(box.paths).ok);
        QVERIFY(!QFile::exists(box.user("alpha")));
    }

    void removedAppDoesNotLeaveAGhostLauncher() {
        Sandbox box;
        box.addApp("alpha");
        box.addApp("beta");
        QVERIFY(box.generate().ok());
        QVERIFY(applyIcons(box.paths, {}, false).ok);
        QFile::remove(box.packaged("beta"));

        const Inventory found = inventory(box.paths, readTheme(box.paths));
        QCOMPARE(found.apps.size(), 1);
        QCOMPARE(found.warnings.size(), 1);
        const ActivationResult applied = applyIcons(box.paths, {}, false);
        QVERIFY2(applied.ok, qPrintable(applied.error));
        QVERIFY(!QFile::exists(box.user("beta")));
        QVERIFY(!box.active().value("icons").toObject().contains("beta"));
    }

    void applyRefusesAPartialSetUnlessAsked() {
        Sandbox box;
        box.addApp("alpha");
        QVERIFY(box.generate().ok());
        box.addApp("beta");

        const ActivationResult refused = applyIcons(box.paths, {}, false);
        QVERIFY(!refused.ok);
        QCOMPARE(refused.missing, 1);
        QVERIFY(!QFile::exists(box.user("alpha")));
        QVERIFY(!QFile::exists(box.paths.activeFile()));

        const ActivationResult partial = applyIcons(box.paths, {}, true);
        QVERIFY2(partial.ok, qPrintable(partial.error));
        QCOMPARE(partial.applied, 1);
        QVERIFY(!QFile::exists(box.user("beta")));
    }

    void applyWithNothingCachedFailsClearly() {
        Sandbox box;
        box.addApp("alpha");
        const ActivationResult result = applyIcons(box.paths, {}, true);
        QVERIFY(!result.ok);
        QVERIFY(!result.error.isEmpty());
        QVERIFY(!QFile::exists(box.paths.manifestFile()));
    }

    void failedCommitRollsEveryFileBack() {
        QTemporaryDir dir;
        const QString existing = dir.filePath("existing"), created = dir.filePath("new/created");
        const QString removed = dir.filePath("removed"), blocked = dir.filePath("locked/file");
        write(existing, "before");
        write(removed, "still here");
        QDir().mkpath(dir.filePath("locked"));
        QVERIFY(QFile::setPermissions(dir.filePath("locked"), QFile::ReadOwner | QFile::ExeOwner));

        QString error;
        const bool ok = commitChanges({{existing, QByteArray("after")}, {created, QByteArray("x")},
                                       {removed, std::nullopt}, {blocked, QByteArray("x")}}, &error);
        QFile::setPermissions(dir.filePath("locked"), QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner);
        if (ok)
            QSKIP("Running with privileges that ignore directory permissions.");
        QVERIFY(!error.isEmpty());
        QCOMPARE(read(existing), QByteArray("before"));
        QVERIFY(!QFile::exists(created));
        QCOMPARE(read(removed), QByteArray("still here"));
    }

    void failedActivationChangesNothing() {
        Sandbox box;
        box.addApp("alpha");
        box.addApp("beta");
        write(box.user("alpha"), Sandbox::entry("alpha", "alpha"));
        QVERIFY(box.generate().ok());
        // beta's override cannot be written: a directory sits where it would go.
        QDir().mkpath(box.user("beta"));

        const ActivationResult result = applyIcons(box.paths, {}, false);
        QVERIFY(!result.ok);
        QVERIFY(!result.error.isEmpty());
        QCOMPARE(read(box.user("alpha")), Sandbox::entry("alpha", "alpha"));
        QVERIFY(!QFile::exists(box.paths.manifestFile()));
        QVERIFY(!QFile::exists(box.paths.activeFile()));
    }

    void damagedCachedPngIsRegeneratedAndCanBeApplied() {
        Sandbox box;
        box.addApp("alpha");
        QVERIFY(box.generate().ok());
        const ThemeCache cache(box.paths, readTheme(box.paths));
        write(cache.iconPath("alpha"), "broken image");
        QCOMPARE(readStatus(box.paths).pending.size(), 1);
        QVERIFY(box.generate().ok());
        QCOMPARE(box.calls(), 2);
        QCOMPARE(readStatus(box.paths).pending.size(), 0);
        QVERIFY(applyIcons(box.paths, {}, false).ok);
    }

    void redrawnIconsGetFreshPathsAndKeepPreviousImages() {
        Sandbox box;
        box.addApp("alpha");
        QVERIFY(box.generate().ok());
        const ThemeInfo theme = readTheme(box.paths);
        const App app = readStatus(box.paths).inventory.apps.first();
        const ThemeCache cache(box.paths, theme);
        const QString oldPath = cache.iconPath("alpha");
        const QByteArray oldImage = read(oldPath);
        QString error;
        const QByteArray changed = QByteArray(GoodSvg).replace("112233", "445566");
        const QImage image = renderSvg(changed, IconSize, &error);
        QVERIFY(cache.store(app, changed, image, &error));
        QVERIFY(cache.iconPath("alpha") != oldPath);
        QCOMPARE(read(oldPath), oldImage);
        QVERIFY(applyIcons(box.paths, {}, false).ok);
        QCOMPARE(desktopValue(read(box.user("alpha")), "Icon"), cache.iconPath("alpha"));
    }

    void onlyOneJobAtATime() {
        Sandbox box;
        box.addApp("alpha");
        QVERIFY(box.generate().ok());
        QString error;
        const auto held = acquireLock(box.paths, &error);
        QVERIFY(held);
        QVERIFY(!applyIcons(box.paths, {}, false).ok);
        QVERIFY(!restoreOriginals(box.paths).ok);
        QVERIFY(!QFile::exists(box.user("alpha")));
        const Generator::Summary blocked = box.generate();
        QCOMPARE(blocked.outcome, Generator::Outcome::Failed);
        QCOMPARE(box.calls(), 1);
    }

    void truncatedCachedPngDoesNotReplaceAnyLauncher() {
        Sandbox box;
        box.addApp("alpha");
        QVERIFY(box.generate().ok());
        const ThemeCache cache(box.paths, readTheme(box.paths));
        const QString image = cache.iconPath("alpha");
        write(image, read(image).left(33)); // A valid PNG signature and IHDR, without pixels.
        const auto result = applyIcons(box.paths, {}, false);
        QVERIFY(!result.ok);
        QVERIFY(!QFile::exists(box.user("alpha")));
        QVERIFY(!QFile::exists(box.paths.activeFile()));
    }

    // --- Cache ---

    void switchingThemeAwayAndBackReusesTheCache() {
        Sandbox box;
        box.addApp("alpha");
        box.addApp("beta");
        QVERIFY(box.generate().ok());
        QCOMPARE(box.calls(), 1);
        const ThemeInfo tokyo = readTheme(box.paths);
        const QString tokyoIcon = ThemeCache(box.paths, tokyo).iconPath("alpha");
        const QDateTime written = QFileInfo(tokyoIcon).lastModified();
        QVERIFY(applyIcons(box.paths, {}, false).ok);

        box.setTheme("gruvbox", "#d79921");
        const ThemeInfo gruvbox = readTheme(box.paths);
        QVERIFY(gruvbox.cacheKey != tokyo.cacheKey);
        QCOMPARE(readStatus(box.paths).pending.size(), 2);
        QVERIFY(!readStatus(box.paths).applied());
        QVERIFY(box.generate().ok());
        QCOMPARE(box.calls(), 2);
        QVERIFY(applyIcons(box.paths, {}, false).ok);
        QVERIFY(read(box.user("alpha")).contains(gruvbox.cacheDir(box.paths).toUtf8()));
        // The outgoing theme's artwork is still there.
        QVERIFY(QFile::exists(tokyoIcon));

        box.setTheme("tokyo", "#7aa2f7");
        QCOMPARE(readTheme(box.paths).cacheKey, tokyo.cacheKey);
        QCOMPARE(readStatus(box.paths).pending.size(), 0);
        QVERIFY(applyIcons(box.paths, {}, false).ok);
        QCOMPARE(box.calls(), 2);
        QCOMPARE(QFileInfo(tokyoIcon).lastModified(), written);
        QCOMPARE(box.active().value("icons").toObject().value("alpha").toString(), tokyoIcon);
        QVERIFY(readStatus(box.paths).applied());

        // The same theme name with a different palette is different artwork.
        box.setTheme("tokyo", "#ff0000");
        QVERIFY(readTheme(box.paths).cacheKey != tokyo.cacheKey);
    }

    void aNewAppOnlyAddsItsOwnIcon() {
        Sandbox box;
        box.addApp("alpha");
        box.addApp("beta");
        QVERIFY(box.generate().ok());
        const QString key = readTheme(box.paths).cacheKey;

        box.addApp("gamma");
        QCOMPARE(readTheme(box.paths).cacheKey, key);
        const Status status = readStatus(box.paths);
        QCOMPARE(status.pending.size(), 1);
        QVERIFY(box.generate().ok());
        const QByteArray prompt = read(box.fake + "/prompt-2");
        QVERIFY(prompt.contains("id: gamma |"));
        QVERIFY(!prompt.contains("id: alpha |"));
    }

    void aChangedOriginalIconIsGeneratedAgain() {
        Sandbox box;
        box.addApp("alpha");
        box.addApp("beta");
        QVERIFY(box.generate().ok());
        QImage redrawn(64, 64, QImage::Format_ARGB32);
        redrawn.fill(Qt::white);
        QVERIFY(redrawn.save(box.paths.pixmapDirs[0] + "/alpha.png"));
        const Status status = readStatus(box.paths);
        QCOMPARE(status.pending.size(), 1);
        QCOMPARE(status.pending[0].id, QString("alpha"));
    }

    // --- Generation ---

    void claudeIsRunLockedDownAndGivenTheReferences() {
        Sandbox box;
        box.addApp("alpha");
        const Generator::Summary summary = box.generate();
        QVERIFY2(summary.ok(), qPrintable(summary.error));

        const QStringList args = QString::fromUtf8(read(box.fake + "/args-1")).split('\n', Qt::SkipEmptyParts);
        QCOMPARE(args, providerArguments(summary.jobDir + "/mcp.json"));
        for (const char *required : {"--safe-mode", "--strict-mcp-config", "dontAsk", "json", "--json-schema"})
            QVERIFY2(args.contains(required), required);
        QCOMPARE(args.value(args.indexOf("--tools") + 1), QString("Read"));
        QCOMPARE(args.value(args.indexOf("--allowedTools") + 1), QString("Read"));
        const QJsonObject settings = QJsonDocument::fromJson(args.value(args.indexOf("--settings") + 1).toUtf8()).object();
        QVERIFY(settings["permissions"].toObject()["blockReadsOutsideWorkingDirectories"].toBool());
        for (const QString &arg : args) {
            QVERIFY(!arg.contains("bypass", Qt::CaseInsensitive));
            QVERIFY(!arg.contains("dangerously"));
            QVERIFY(arg != "--model");
        }
        QCOMPARE(read(summary.jobDir + "/mcp.json").trimmed(), QByteArray("{\"mcpServers\":{}}"));

        // The prompt arrived on stdin, and names a sheet that sits in claude's working directory.
        const QByteArray prompt = read(box.fake + "/prompt-1");
        QVERIFY(prompt.contains("1. id: alpha | name: alpha"));
        QVERIFY(prompt.contains("batch-001.png"));
        QVERIFY(prompt.contains("#7aa2f7"));
        QCOMPARE(QString::fromUtf8(read(box.fake + "/cwd-1")).trimmed(), QFileInfo(summary.jobDir).canonicalFilePath());
        QVERIFY(!QImage(summary.jobDir + "/batch-001.png").isNull());
        QVERIFY(QFile::exists(summary.jobDir + "/batch-001.request.txt"));
        QVERIFY(QFile::exists(summary.jobDir + "/batch-001.response.json"));
    }

    void aFailedBatchKeepsEarlierIconsAndResumes() {
        Sandbox box;
        for (const char *id : {"a1", "a2", "a3", "a4", "a5"})
            box.addApp(id);
        write(box.fake + "/response-2", "I could not do that, sorry.");

        const Generator::Summary first = box.generate(2);
        QCOMPARE(first.outcome, Generator::Outcome::Failed);
        QVERIFY(!first.error.isEmpty());
        QCOMPARE(first.generated, 2);
        QCOMPARE(box.calls(), 2);
        Status status = readStatus(box.paths);
        QCOMPARE(status.cached(), 2);
        QCOMPARE(QJsonDocument::fromJson(read(box.paths.jobFile())).object().value("status").toString(),
                 QString("failed"));

        // The next run asks only for what is missing.
        QFile::remove(box.fake + "/response-2");
        const Generator::Summary second = box.generate(2);
        QVERIFY2(second.ok(), qPrintable(second.error));
        QCOMPARE(second.requested, 3);
        QCOMPARE(box.calls(), 4);
        const QByteArray resumed = read(box.fake + "/prompt-3") + read(box.fake + "/prompt-4");
        QVERIFY(!resumed.contains("id: a1 |") && !resumed.contains("id: a2 |"));
        QVERIFY(resumed.contains("id: a3 |") && resumed.contains("id: a5 |"));
        QCOMPARE(readStatus(box.paths).cached(), 5);
    }

    void aKilledJobIsReportedAsInterrupted() {
        Sandbox box;
        box.addApp("alpha");
        write(box.paths.jobFile(), "{\"status\":\"running\"}");
        QVERIFY(readStatus(box.paths).interruptedJob);
        QString error;
        const auto held = acquireLock(box.paths, &error);
        // While a job really is running, it is not "interrupted".
        QVERIFY(!readStatus(box.paths).interruptedJob);
    }

    void providerFailuresAreErrorsNotIcons_data() {
        QTest::addColumn<QByteArray>("response");
        QTest::addColumn<int>("exitCode");
        QTest::addColumn<QString>("expected");
        const QJsonArray good{icon("alpha"), icon("beta")};
        QTest::newRow("exit status") << QByteArray("{}") << 3 << "status 3";
        QTest::newRow("exit status with good body") << reply(good) << 1 << "status 1";
        QTest::newRow("is_error") << QByteArray(R"({"type":"result","is_error":true,"result":"Credit balance is too low"})")
                                  << 0 << "Credit balance is too low";
        QTest::newRow("not json") << QByteArray("Sure! Here are your icons: <svg/>") << 0 << "not the JSON";
        QTest::newRow("empty") << QByteArray() << 0 << "empty";
        QTest::newRow("no structured output") << QByteArray(R"({"type":"result","is_error":false,"result":"Done!"})")
                                              << 0 << "no list of icons";
        QTest::newRow("icons not a list") << QByteArray(R"({"is_error":false,"structured_output":{"icons":"alpha"}})")
                                          << 0 << "no list of icons";
        QTest::newRow("svg not a string") << reply({icon("alpha"), QJsonObject{{"id", "beta"}, {"svg", 5}}})
                                          << 0 << "without an id or SVG";
        QTest::newRow("missing id") << reply({icon("alpha")}) << 0 << "no icon for \"beta\"";
        QTest::newRow("duplicate id") << reply({icon("alpha"), icon("alpha"), icon("beta")}) << 0 << "more than one";
        QTest::newRow("unrequested id") << reply({icon("alpha"), icon("beta"), icon("firefox")}) << 0 << "not asked for";
    }

    void providerFailuresAreErrorsNotIcons() {
        QFETCH(QByteArray, response);
        QFETCH(int, exitCode);
        QFETCH(QString, expected);
        Sandbox box;
        box.addApp("alpha");
        box.addApp("beta");
        write(box.fake + "/response-1", response);
        write(box.fake + "/exit-1", QByteArray::number(exitCode));

        const Generator::Summary summary = box.generate();
        QCOMPARE(summary.outcome, Generator::Outcome::Failed);
        QVERIFY2(summary.error.contains(expected), qPrintable(summary.error));
        QCOMPARE(summary.generated, 0);
        QCOMPARE(readStatus(box.paths).cached(), 0);
        // The lock is released, so the user can try again.
        QString error;
        QVERIFY(acquireLock(box.paths, &error));
    }

    void resultTextIsOnlyAFallbackWhenItIsExactlyTheJson() {
        QHash<QString, QString> svgs;
        QString error;
        const QString inner = QString::fromUtf8(QJsonDocument(QJsonObject{{"icons", QJsonArray{icon("alpha")}}}).toJson());
        const QByteArray fallback = QJsonDocument(QJsonObject{{"is_error", false}, {"result", inner}}).toJson();
        QVERIFY2(parseProviderResponse(fallback, {"alpha"}, &svgs, &error), qPrintable(error));
        QCOMPARE(svgs.value("alpha"), QString(GoodSvg));

        const QByteArray prose = QJsonDocument(QJsonObject{{"is_error", false}, {"result", "Here you go:\n" + inner}}).toJson();
        QVERIFY(!parseProviderResponse(prose, {"alpha"}, &svgs, &error));

        // A stream of messages ends with the result.
        const QByteArray stream = "[{\"type\":\"system\"}," + reply({icon("alpha")}) + "]";
        QVERIFY2(parseProviderResponse(stream, {"alpha"}, &svgs, &error), qPrintable(error));
    }

    void oneBadDrawingDoesNotSinkItsBatch() {
        Sandbox box;
        box.addApp("alpha");
        box.addApp("beta");
        write(box.fake + "/response-1",
              reply({icon("alpha"), icon("beta", "<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 9 9'>"
                                                 "<script>alert(1)</script></svg>")}));
        const Generator::Summary summary = box.generate();
        QCOMPARE(summary.outcome, Generator::Outcome::Completed);
        QVERIFY(!summary.ok());
        QVERIFY(!summary.error.isEmpty());
        QCOMPARE(summary.generated, 1);
        QCOMPARE(summary.rejected.size(), 1);
        QVERIFY(summary.rejected[0].startsWith("beta"));
        const Status status = readStatus(box.paths);
        QCOMPARE(status.pending.size(), 1);
        QCOMPARE(status.pending[0].id, QString("beta"));
    }

    void unsupportedDefaultAiIsReportedAndNothingRuns() {
        Sandbox box;
        box.addApp("alpha");
        write(box.paths.omarchyConfig + "/defaults/agent", "imaginary\n");
        Generator::Summary summary = box.generate();
        QCOMPARE(summary.outcome, Generator::Outcome::Failed);
        QVERIFY2(summary.error.contains("imaginary"), qPrintable(summary.error));
        QVERIFY(!readProvider(box.paths).supported);

        QFile::remove(box.paths.omarchyConfig + "/defaults/agent");
        summary = box.generate();
        QVERIFY(summary.error.contains("no default AI"));

        write(box.paths.omarchyConfig + "/defaults/agent", "claude\n");
        QFile::remove(box.paths.claude);
        summary = box.generate();
        QVERIFY2(summary.error.contains("not found"), qPrintable(summary.error));
        QCOMPARE(box.calls(), 0);
    }

    void aSilentClaudeTimesOut() {
        Sandbox box;
        box.addApp("alpha");
        write(box.fake + "/hook-1", "sleep 20\n");
        QElapsedTimer timer;
        timer.start();
        const Generator::Summary summary = box.generate(6, 300);
        QCOMPARE(summary.outcome, Generator::Outcome::Failed);
        QVERIFY2(summary.error.contains("did not answer"), qPrintable(summary.error));
        QVERIFY(timer.elapsed() < 10000);
        QCOMPARE(readStatus(box.paths).cached(), 0);
    }

    void aRunawayReplyIsCutOff() {
        Sandbox box;
        box.addApp("alpha");
        write(box.fake + "/hook-1", "head -c 6000000 /dev/zero | tr '\\0' 'a'\n");
        const Generator::Summary summary = box.generate();
        QCOMPARE(summary.outcome, Generator::Outcome::Failed);
        QVERIFY2(summary.error.contains("larger than"), qPrintable(summary.error));
        QVERIFY(QFileInfo(summary.jobDir + "/batch-001.response.json").size() <= 4 * 1024 * 1024);
    }

    void stoppingCancelsClaudeAndReleasesTheLock() {
        Sandbox box;
        for (const char *id : {"a1", "a2", "a3"})
            box.addApp(id);
        write(box.fake + "/hook-2", "sleep 20\n");

        const Status status = readStatus(box.paths);
        Generator generator(box.paths);
        generator.setBatchSize(2);
        Generator::Summary summary;
        bool done = false;
        connect(&generator, &Generator::finished, [&](const Generator::Summary &s) { summary = s; done = true; });
        QString error;
        QVERIFY(generator.start(status.pending, status.theme, &error));
        QTRY_COMPARE_WITH_TIMEOUT(box.calls(), 2, 10000);
        QElapsedTimer timer;
        timer.start();
        generator.cancel();
        QTRY_VERIFY_WITH_TIMEOUT(done, 8000);
        QVERIFY(timer.elapsed() < 6000);
        QCOMPARE(summary.outcome, Generator::Outcome::Cancelled);
        QVERIFY(!generator.running());
        // The finished first batch is kept; the lock is free again.
        QCOMPARE(readStatus(box.paths).cached(), 2);
        QVERIFY(acquireLock(box.paths, &error));
    }

    void quickRestartDoesNotInheritThePreviousCancellationTimer() {
        Sandbox box;
        box.addApp("alpha");
        write(box.fake + "/hook-1", "sleep 20\n");
        write(box.fake + "/hook-2", "sleep 2.3\n");
        const Status status = readStatus(box.paths);
        Generator generator(box.paths);
        QList<Generator::Summary> summaries;
        connect(&generator, &Generator::finished, [&](const Generator::Summary &summary) { summaries << summary; });
        QString error;
        QVERIFY(generator.start(status.pending, status.theme, &error));
        QTRY_COMPARE_WITH_TIMEOUT(box.calls(), 1, 5000);
        generator.cancel();
        QTRY_COMPARE_WITH_TIMEOUT(summaries.size(), 1, 5000);
        QVERIFY(generator.start(status.pending, status.theme, &error));
        QTRY_COMPARE_WITH_TIMEOUT(summaries.size(), 2, 7000);
        QVERIFY2(summaries.last().ok(), qPrintable(summaries.last().error));
        QCOMPARE(box.calls(), 2);
    }

    void aThemeChangeMidJobStopsAndNeverAppliesToTheWrongTheme() {
        Sandbox box;
        for (const char *id : {"a1", "a2", "a3", "a4"})
            box.addApp(id);
        const ThemeInfo tokyo = readTheme(box.paths);
        // While claude draws the first batch, the user switches theme.
        write(box.fake + "/hook-1",
              "printf 'gruvbox\\n' > '" + box.paths.currentTheme.toUtf8() + "/theme.name'\n"
              "printf 'accent = \"#d79921\"\\n' > '" + box.paths.currentTheme.toUtf8() + "/theme/colors.toml'\n");

        Backend backend(box.paths);
        backend.generator().setBatchSize(2);
        QTRY_VERIFY(backend.ready());
        backend.generate(tokyo.cacheKey, true);
        QVERIFY(backend.generating());
        QTRY_VERIFY_WITH_TIMEOUT(!backend.busy() && !backend.error().isEmpty(), 20000);
        QTest::qWait(200);

        // One batch ran, for the theme that was confirmed, and went to that theme's cache.
        QCOMPARE(box.calls(), 1);
        QCOMPARE(QDir(tokyo.cacheDir(box.paths)).entryList({"*.png"}).size(), 2);
        const ThemeInfo gruvbox = readTheme(box.paths);
        QVERIFY(!QDir(gruvbox.cacheDir(box.paths)).exists());
        // Nothing was activated: no overrides, no active.json.
        QVERIFY(QDir(box.paths.desktopDirs[0]).entryList(QDir::Files).isEmpty());
        QVERIFY(!QFile::exists(box.paths.activeFile()));
        // And asking outright to apply the old theme's icons is refused too.
        const ActivationResult wrong = applyIcons(box.paths, tokyo.cacheKey, true);
        QVERIFY(!wrong.ok);
        QVERIFY2(wrong.error.contains("gruvbox"), qPrintable(wrong.error));
        QVERIFY(QDir(box.paths.desktopDirs[0]).entryList(QDir::Files).isEmpty());
    }

    void aStaleConfirmationSendsNothing() {
        Sandbox box;
        box.addApp("alpha");
        Backend backend(box.paths);
        QTRY_VERIFY(backend.ready());
        const QString confirmed = backend.cacheKey();
        box.setTheme("gruvbox", "#d79921");

        backend.generate(confirmed, true);
        QVERIFY(!backend.busy());
        QVERIFY2(backend.error().contains("gruvbox"), qPrintable(backend.error()));
        backend.applyCached(confirmed);
        QVERIFY(!backend.busy());
        QCOMPARE(box.calls(), 0);
    }

    void theWindowFlowGeneratesThenApplies() {
        Sandbox box;
        box.addApp("alpha");
        box.addApp("beta");
        Backend backend(box.paths);
        QTRY_VERIFY(backend.ready());
        QCOMPARE(backend.missing(), 2);
        QCOMPARE(backend.previews().size(), 2);
        // Opening the window, and looking, costs nothing and changes nothing.
        QCOMPARE(box.calls(), 0);
        QVERIFY(!QFile::exists(box.paths.manifestFile()));

        backend.generate(backend.cacheKey(), true);
        QTRY_VERIFY_WITH_TIMEOUT(backend.applied() && !backend.busy(), 20000);
        QCOMPARE(backend.error(), QString());
        QCOMPARE(backend.cached(), 2);
        QCOMPARE(backend.managed(), 2);
        QVERIFY(backend.previews()[0].toMap().value("generated").toUrl().isLocalFile());

        backend.restore();
        QTRY_VERIFY_WITH_TIMEOUT(!backend.applied() && !backend.busy() && backend.managed() == 0, 20000);
        QCOMPARE(backend.cached(), 2);
        QCOMPARE(box.calls(), 1);
    }

    // --- SVG ---

    void svgValidation_data() {
        QTest::addColumn<QByteArray>("svg");
        QTest::addColumn<bool>("valid");
        const QByteArray open = "<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 256 256'>";
        const QByteArray rect = "<rect width='200' height='200' fill='#123456'/>";
        QTest::newRow("plain") << open + rect + "</svg>" << true;
        QTest::newRow("local gradient") << open + "<defs><linearGradient id='g' x1='0' y1='0' x2='0' y2='1'>"
            "<stop offset='0' stop-color='#111111'/><stop offset='1' stop-color='#222222'/></linearGradient></defs>"
            "<rect width='200' height='200' fill='url(#g)'/><title>App &amp; Co</title></svg>" << true;
        QTest::newRow("xml declaration") << "<?xml version='1.0' encoding='UTF-8'?>" + open + rect + "</svg>" << true;
        QTest::newRow("id containing url") << open + "<g id='curl'>" + rect + "</g></svg>" << true;
        QTest::newRow("doctype") << "<!DOCTYPE svg PUBLIC '-//W3C//DTD SVG 1.1//EN' 'http://www.w3.org/Graphics/SVG/1.1/DTD/svg11.dtd'>"
            + open + rect + "</svg>" << false;
        QTest::newRow("entity") << "<!DOCTYPE svg [<!ENTITY x SYSTEM 'file:///etc/passwd'>]>" + open + "<title>&x;</title>" + rect + "</svg>" << false;
        QTest::newRow("undeclared entity") << open + "<title>&x;</title>" + rect + "</svg>" << false;
        QTest::newRow("script") << open + rect + "<script>alert(1)</script></svg>" << false;
        QTest::newRow("style element") << open + "<style>rect{fill:url(http://evil.example/x)}</style>" + rect + "</svg>" << false;
        QTest::newRow("style attribute") << open + "<rect width='9' height='9' style='fill:url(http://evil.example/x)'/></svg>" << false;
        QTest::newRow("foreignObject") << open + rect + "<foreignObject><p>hi</p></foreignObject></svg>" << false;
        QTest::newRow("image") << open + "<image href='https://evil.example/a.png' width='9' height='9'/></svg>" << false;
        QTest::newRow("local image") << open + "<image href='file:///etc/passwd' width='9' height='9'/></svg>" << false;
        QTest::newRow("use href") << open + rect + "<use href='#a'/></svg>" << false;
        QTest::newRow("href on allowed element") << open + "<linearGradient id='g' href='https://evil.example/g'/>" + rect + "</svg>" << false;
        QTest::newRow("xlink href") << "<svg xmlns='http://www.w3.org/2000/svg' xmlns:xlink='http://www.w3.org/1999/xlink' viewBox='0 0 9 9'>"
            "<linearGradient id='g' xlink:href='https://evil.example/g'/>" + rect + "</svg>" << false;
        QTest::newRow("external url fill") << open + "<rect width='9' height='9' fill='url(https://evil.example/p.svg#a)'/></svg>" << false;
        QTest::newRow("relative url fill") << open + "<rect width='9' height='9' fill='url(other.svg#a)'/></svg>" << false;
        QTest::newRow("data url") << open + "<rect width='9' height='9' fill='url(data:image/svg+xml;base64,AAAA)'/></svg>" << false;
        QTest::newRow("event handler") << open + "<rect width='9' height='9' onload='x()'/></svg>" << false;
        QTest::newRow("text") << open + rect + "<text x='1' y='9'>hi</text></svg>" << false;
        QTest::newRow("stray text") << open + rect + "hello</svg>" << false;
        QTest::newRow("cdata") << open + rect + "<![CDATA[<script>x</script>]]></svg>" << false;
        QTest::newRow("processing instruction") << "<?xml-stylesheet href='https://evil.example/a.css'?>" + open + rect + "</svg>" << false;
        QTest::newRow("foreign namespace") << "<svg xmlns='http://www.w3.org/2000/svg' xmlns:x='http://example.com/x' viewBox='0 0 9 9'>" + rect + "</svg>" << false;
        QTest::newRow("no namespace") << "<svg viewBox='0 0 9 9'>" + rect + "</svg>" << false;
        QTest::newRow("html") << QByteArray("<html xmlns='http://www.w3.org/1999/xhtml'><body/></html>") << false;
        QTest::newRow("no viewBox") << "<svg xmlns='http://www.w3.org/2000/svg'>" + rect + "</svg>" << false;
        QTest::newRow("not xml") << QByteArray("```svg\n<svg") << false;
        QTest::newRow("truncated") << open + rect << false;
        QTest::newRow("too large") << open + QByteArray(MaxSvgBytes, ' ') + rect + "</svg>" << false;
    }

    void svgValidation() {
        QFETCH(QByteArray, svg);
        QFETCH(bool, valid);
        QString error;
        QCOMPARE(validateSvg(svg, &error), valid);
        QCOMPARE(error.isEmpty(), valid);
        QCOMPARE(!renderSvg(svg, 64, &error).isNull(), valid);
    }

    void svgRendersToATransparentSquareAndBlankIsRejected() {
        QString error;
        const QImage image = renderSvg(GoodSvg, IconSize, &error);
        QCOMPARE(image.size(), QSize(IconSize, IconSize));
        QCOMPARE(qAlpha(image.pixel(2, 2)), 0);
        QCOMPARE(image.pixelColor(128, 128), QColor("#112233"));

        QVERIFY(renderSvg("<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 256 256'><g/></svg>", 64, &error).isNull());
        QVERIFY(error.contains("empty"));
    }

    // --- Window, theme, translator ---

    void themeConfirmationWaitsForRunningJobInsteadOfBeingLost() {
        Sandbox box;
        box.addApp("alpha");
        write(box.fake + "/hook-1", "sleep 0.3\n");
        Translator translator(box.dir.path() + "/language");
        Theme theme(box.paths.currentTheme);
        Backend backend(box.paths);
        QQmlApplicationEngine engine;
        engine.rootContext()->setContextProperty("translator", &translator);
        engine.rootContext()->setContextProperty("theme", &theme);
        engine.rootContext()->setContextProperty("backend", &backend);
        engine.rootContext()->setContextProperty("launchRequest", QString("open"));
        engine.load(QUrl("qrc:/Main.qml"));
        QCOMPARE(engine.rootObjects().size(), 1);
        auto *window = engine.rootObjects().first();
        QTRY_VERIFY(backend.ready());
        backend.generate(readTheme(box.paths).cacheKey, false);
        QVERIFY(backend.busy());
        backend.requestConfirmation("tokyo");
        QVERIFY(!window->property("anyModal").toBool());
        QTRY_VERIFY_WITH_TIMEOUT(!backend.busy(), 5000);
        QTRY_VERIFY(window->property("anyModal").toBool());
        QCOMPARE(box.calls(), 1);
    }

    void providerChoiceIsLocalAndSupportsAntigravity() {
        Sandbox box;
        box.paths.config = box.dir.path() + "/config/themify";
        box.paths.agy = box.paths.claude;
        QString error;
        QVERIFY(setProviderChoice(box.paths, "agy", &error));
        QCOMPARE(readProvider(box.paths).name, QString("agy"));
        QVERIFY(readProvider(box.paths).error.isEmpty());
        QCOMPARE(read(box.paths.omarchyConfig + "/defaults/agent"), QByteArray("claude\n"));
        QVERIFY(!setProviderChoice(box.paths, "imaginary", &error));
        QCOMPARE(providerChoice(box.paths), QString("agy"));
        box.paths.providerOverride = "claude";
        QCOMPARE(readProvider(box.paths).name, QString("claude"));
        box.paths.providerOverride.clear();
        QCOMPARE(providerChoice(box.paths), QString("agy"));
    }

    void antigravityAdapterUsesItsOwnCliAndScopedReferences() {
        Sandbox box; box.addApp("alpha");
        box.paths.providerOverride = "agy";
        box.paths.agy = box.fake + "/agy";
        write(box.paths.agy, R"PY(#!/usr/bin/python3
import json,sys
from pathlib import Path
root=Path(__file__).parent
(root/'agy-args.json').write_text(json.dumps(sys.argv[1:]))
print((root/'agy-response.json').read_text())
)PY");
        QFile::setPermissions(box.paths.agy, QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner);
        write(box.fake + "/agy-response.json", QJsonDocument(QJsonObject{{"status", "SUCCESS"},
            {"structured_output", QJsonObject{{"icons", QJsonArray{icon("alpha")}}}}}).toJson());
        Generator generator(box.paths);
        bool finished = false; Generator::Summary summary;
        connect(&generator, &Generator::finished, [&](const Generator::Summary &value) { summary=value; finished=true; });
        QString error;
        const auto theme = readTheme(box.paths);
        QVERIFY(generator.start(inventory(box.paths, theme).apps, theme, &error));
        QTRY_VERIFY_WITH_TIMEOUT(finished, 10000);
        QVERIFY2(summary.ok(), qPrintable(summary.error));
        QCOMPARE(summary.generated, 1);
        QStringList args;
        for (const auto &v : QJsonDocument::fromJson(read(box.fake + "/agy-args.json")).array()) args << v.toString();
        QVERIFY(args.contains("--print"));
        QVERIFY(args.contains("--json-schema"));
        QVERIFY(!args.contains("--safe-mode"));
        QVERIFY(!args.contains("--model"));
        QVERIFY(args.value(args.indexOf("--print")+1).contains("id: alpha"));
        const auto settings = QJsonDocument::fromJson(args.value(args.indexOf("--settings")+1).toUtf8()).object();
        QVERIFY(!settings.value("allowNonWorkspaceAccess").toBool());
        const auto permissions = settings.value("permissions").toObject();
        QVERIFY(permissions.value("deny").toArray().contains("command(*)"));
        QVERIFY(permissions.value("deny").toArray().contains("mcp(*)"));
        QVERIFY(permissions.value("allow").toArray().contains("read_file("+summary.jobDir+")"));
        QCOMPARE(read(box.paths.omarchyConfig + "/defaults/agent"), QByteArray("claude\n"));
    }

    void codexUsesTheOmarchyDefaultAndAcceptsStructuredSvg() {
        Sandbox box; box.addApp("alpha");
        write(box.paths.omarchyConfig + "/defaults/agent", "codex\n");
        box.paths.codex = box.fake + "/codex";
        write(box.paths.codex, R"PY(#!/usr/bin/python3
import json, sys
from pathlib import Path
args = sys.argv[1:]
assert args[0] == 'exec' and args[-1] == '-'
assert args[args.index('--sandbox') + 1] == 'read-only'
assert json.loads(Path(args[args.index('--output-schema') + 1]).read_text())['required'] == ['icons']
assert Path(args[args.index('--image') + 1]).read_bytes().startswith(b'\x89PNG')
assert 'id: alpha' in sys.stdin.read()
print(Path(__file__).with_name('codex-response.json').read_text())
)PY");
        QFile::setPermissions(box.paths.codex, QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner);
        write(box.fake + "/codex-response.json", QJsonDocument(QJsonObject{{"icons", QJsonArray{icon("alpha")}}}).toJson());
        QCOMPARE(readProvider(box.paths).name, QString("codex"));
        Generator generator(box.paths);
        bool finished = false;
        Generator::Summary summary;
        connect(&generator, &Generator::finished, [&](const Generator::Summary &value) {
            summary = value;
            finished = true;
        });
        QString error;
        const auto theme = readTheme(box.paths);
        QVERIFY(generator.start(inventory(box.paths, theme).apps, theme, &error));
        QTRY_VERIFY_WITH_TIMEOUT(finished, 10000);
        QVERIFY2(summary.ok(), qPrintable(summary.error));
        QCOMPARE(summary.generated, 1);
    }

    void antigravityRepliesRequireSuccessfulCompletion() {
        QHash<QString, QString> svgs; QString error;
        const QJsonObject body{{"icons", QJsonArray{icon("alpha")}}};
        const QByteArray good = QJsonDocument(QJsonObject{{"status", "SUCCESS"}, {"structured_output", body}}).toJson();
        QVERIFY2(parseProviderResponse(good, {"alpha"}, &svgs, &error), qPrintable(error));
        const QByteArray fallback = QJsonDocument(QJsonObject{{"status", "SUCCESS"},
            {"response", QString::fromUtf8(QJsonDocument(body).toJson())}}).toJson();
        QVERIFY(parseProviderResponse(fallback, {"alpha"}, &svgs, &error));
        const QByteArray waiting = QJsonDocument(QJsonObject{{"status", "WAITING"}, {"structured_output", body}}).toJson();
        QVERIFY(!parseProviderResponse(waiting, {"alpha"}, &svgs, &error));
        QVERIFY(error.contains("WAITING"));
    }

    void discordClientsShareArtworkAndKeepTheirOwnLaunchers() {
        Sandbox box;
        const QStringList ids{"Discord", "WebCord", "vesktop", "dev.vencord.Vesktop"};
        for (const QString &id : ids) box.addApp(id);
        const ThemeInfo theme = readTheme(box.paths);
        const ThemeCache cache(box.paths, theme);
        const QString dir = cache.directory();
        QString error;
        const QImage png = renderSvg(GoodSvg, IconSize, &error);
        QVERIFY2(!png.isNull(), qPrintable(error));
        // Older caches can contain only a Vesktop drawing.
        write(dir + "/vesktop.json", R"({"id":"vesktop","name":"Vesktop","fingerprint":"old"})");
        write(dir + "/vesktop.svg", GoodSvg);
        QVERIFY(png.save(dir + "/vesktop.png"));

        QCOMPARE(readStatus(box.paths).cached(), ids.size());
        QCOMPARE(libraryApps(box.paths, theme).size(), ids.size());
        const auto firstApply = applyIcons(box.paths, theme.cacheKey, false);
        QVERIFY2(firstApply.ok, qPrintable(firstApply.error));
        QCOMPARE(firstApply.applied, ids.size());
        for (const QString &id : ids)
            QCOMPARE(desktopValue(read(box.user(id)), "Icon"), dir + "/vesktop.png");

        const auto app = inventory(box.paths, theme).apps.first();
        const QByteArray newSvg = QByteArray(GoodSvg).replace("#112233", "#998877");
        QVERIFY(cache.store(app, newSvg, renderSvg(newSvg, IconSize, &error), &error));
        const QString shared = cache.iconPath("WebCord");
        QVERIFY(shared.startsWith(dir + "/discord-"));
        QVERIFY(applyIcons(box.paths, theme.cacheKey, false).ok);
        for (const QString &id : ids)
            QCOMPARE(desktopValue(read(box.user(id)), "Icon"), shared);

        const QString out = box.dir.path() + "/bundle/tokyo";
        QVERIFY(exportBootstrap(box.paths, theme, out, &error));
        QCOMPARE(read(out + "/icons/discord.svg"), newSvg);
        QVERIFY(!QFileInfo::exists(out + "/icons/vesktop.svg"));
        QVERIFY(restoreOriginals(box.paths).ok);
        for (const QString &id : ids) QVERIFY(!QFileInfo::exists(box.user(id)));

        Sandbox target;
        target.addApp("io.github.spacingbat3.webcord");
        target.paths.bootstrap = box.dir.path() + "/bundle";
        int imported = 0;
        QVERIFY(importBootstrap(target.paths, readTheme(target.paths), &imported, &error));
        QCOMPARE(imported, 1);
        QCOMPARE(readStatus(target.paths).cached(), 1);
    }

    void generatesOnceForSeveralDiscordClients() {
        Sandbox box;
        box.addApp("Discord");
        box.addApp("vesktop");
        box.addApp("WebCord");
        const auto result = box.generate();
        QVERIFY2(result.ok(), qPrintable(result.error));
        QCOMPARE(result.requested, 1);
        QCOMPARE(result.generated, 1);
        QCOMPARE(readStatus(box.paths).cached(), 3);
    }

    void targetedApplyKeepsOtherLauncherIcons() {
        Sandbox box;
        box.addApp("Discord");
        box.addApp("editor");
        box.addApp("vesktop");
        QVERIFY(box.generate().ok());
        const ThemeInfo theme = readTheme(box.paths);
        QVERIFY(applyIcons(box.paths, theme.cacheKey, false, "editor").ok);
        const QByteArray editorLauncher = read(box.user("editor"));
        const auto applied = applyIcons(box.paths, theme.cacheKey, false, "vesktop");
        QVERIFY2(applied.ok, qPrintable(applied.error));
        QCOMPARE(applied.applied, 1);
        QCOMPARE(read(box.user("editor")), editorLauncher);
        QVERIFY(!QFileInfo::exists(box.user("Discord")));
        QVERIFY(QFileInfo::exists(box.user("vesktop")));
        QCOMPARE(box.active().value("icons").toObject().size(), 2);
        QVERIFY(restoreOriginals(box.paths).ok);
        QVERIFY(!QFileInfo::exists(box.user("editor")));
        QVERIFY(!QFileInfo::exists(box.user("vesktop")));
    }

    void portableBootstrapImportsWithoutAiAndPreservesCustomDrawings() {
        Sandbox source;
        source.addApp("alpha"); source.addApp("beta");
        QVERIFY(source.generate().ok());
        const QString bundle = source.dir.path() + "/bundle/tokyo";
        QString error;
        QVERIFY(exportBootstrap(source.paths, readTheme(source.paths), bundle, &error));
        const QByteArray metadata = read(bundle + "/theme.json");
        QVERIFY(!metadata.contains(source.dir.path().toUtf8()));
        QVERIFY(!metadata.contains("fingerprint"));
        // A different host has a different original icon and only one app.
        Sandbox target;
        target.addApp("alpha");
        QImage changed(64,64,QImage::Format_ARGB32); changed.fill(Qt::red);
        QVERIFY(changed.save(target.paths.pixmapDirs[0] + "/alpha.png"));
        target.paths.bootstrap = source.dir.path() + "/bundle";
        const QString targetColors = target.paths.currentTheme + "/theme/colors.toml";
        write(targetColors, read(targetColors) + "\n# Extra Omarchy colors\nicon_mark = \"#aabbcc\"\nsplash_foreground = \"#ffffff\"\n");
        int imported = 0;
        QVERIFY2(importBootstrap(target.paths, readTheme(target.paths), &imported, &error), qPrintable(error));
        QCOMPARE(imported, 2);
        QCOMPARE(readStatus(target.paths).cached(), 1);
        QCOMPARE(libraryApps(target.paths, readTheme(target.paths)).size(), 2);
        QCOMPARE(target.calls(), 0);
        QVERIFY(!QFileInfo::exists(target.paths.activeFile()));
        QVERIFY(!QFileInfo::exists(target.user("alpha")));
        const ThemeCache cache(target.paths, readTheme(target.paths));
        const QString previous = cache.iconPath("alpha");
        const auto app = inventory(target.paths, readTheme(target.paths)).apps.first();
        QByteArray custom = QByteArray(GoodSvg).replace("#112233", "#ff0000");
        QVERIFY(cache.store(app, custom, renderSvg(custom, IconSize, &error), &error));
        QVERIFY(cache.iconPath("alpha") != previous);
        QVERIFY(importBootstrap(target.paths, readTheme(target.paths), &imported, &error));
        QCOMPARE(imported, 0);
        QCOMPARE(read(cache.directory() + "/alpha.svg"), custom);
        QVERIFY(QFileInfo::exists(previous));
        // An absent app can be customized, then installed later. Import binds
        // it locally without replacing the customized drawing with the bundle.
        App absent;
        for (const auto &candidate : libraryApps(target.paths, readTheme(target.paths)))
            if (candidate.id == "beta") absent = candidate;
        QVERIFY(absent.path.isEmpty());
        const QByteArray customBeta = QByteArray(GoodSvg).replace("#112233", "#00ff00");
        QVERIFY(cache.store(absent, customBeta, renderSvg(customBeta, IconSize, &error), &error));
        target.addApp("beta");
        QVERIFY(importBootstrap(target.paths, readTheme(target.paths), &imported, &error));
        QCOMPARE(imported, 1);
        QCOMPARE(readStatus(target.paths).cached(), 2);
        QCOMPARE(read(cache.directory() + "/beta.svg"), customBeta);
        // Changed palettes must not receive artwork drawn to an old palette.
        target.setTheme("tokyo", "#ffffff");
        QVERIFY(importBootstrap(target.paths, readTheme(target.paths), &imported, &error));
        QCOMPARE(imported, 0);
        QCOMPARE(readStatus(target.paths).cached(), 0);
    }

    void exportKeepsDrawingsWhoseOriginalIconHasSinceChanged() {
        Sandbox box; box.addApp("alpha");
        QVERIFY(box.generate().ok());
        QImage changed(64,64,QImage::Format_ARGB32); changed.fill(Qt::red);
        QVERIFY(changed.save(box.paths.pixmapDirs[0] + "/alpha.png"));
        QCOMPARE(readStatus(box.paths).cached(), 0);
        QString error;
        const QString out = box.dir.path() + "/bundle";
        QVERIFY(exportBootstrap(box.paths, readTheme(box.paths), out, &error));
        const auto record = QJsonDocument::fromJson(read(out + "/theme.json")).object();
        QCOMPARE(record.value("icons").toArray().size(), 1);
    }

    void namedThemeGenerationDoesNotSwitchOrFollowTheDesktop() {
        Sandbox box; box.addApp("alpha"); box.addApp("beta");
        box.paths.themeRoots = {box.dir.path() + "/theme-roots"};
        const QString palette = box.paths.themeRoots[0] + "/catppuccin/colors.toml";
        write(palette, "accent = \"#89b4fa\"\nbackground = \"#1e1e2e\"\n");
        const auto named = namedTheme(box.paths, "catppuccin");
        QVERIFY(named.valid);
        QCOMPARE(availableThemes(box.paths).size(), 2);
        Generator generator(box.paths); generator.setBatchSize(1);
        bool done = false; Generator::Summary summary;
        connect(&generator, &Generator::progress, [&](int completed, int, const QStringList &) {
            if (completed == 1) box.setTheme("gruvbox", "#abcdef");
        });
        connect(&generator, &Generator::finished, [&](const Generator::Summary &value) { summary = value; done = true; });
        QString error;
        QVERIFY(generator.start(inventory(box.paths, named).apps, named, &error, false));
        QTRY_VERIFY_WITH_TIMEOUT(done, 10000);
        QVERIFY2(summary.ok(), qPrintable(summary.error));
        QCOMPARE(summary.generated, 2);
        QCOMPARE(readTheme(box.paths).slug, QString("gruvbox"));
        QVERIFY(!QFileInfo::exists(box.paths.activeFile()));
        QVERIFY(ThemeCache(box.paths, named).has(inventory(box.paths, named).apps.first()));
        QVERIFY(!namedTheme(box.paths, "../../escape").valid);
    }

    void librarySelectionAndRegenerationStayWithinTheChosenTheme() {
        Sandbox box; box.addApp("alpha"); box.addApp("beta");
        box.paths.themeRoots = {box.dir.path() + "/theme-roots"};
        write(box.paths.themeRoots[0] + "/catppuccin/colors.toml", "accent = \"#89b4fa\"\n");
        Backend backend(box.paths);
        QTRY_VERIFY(backend.ready());
        backend.selectTheme("catppuccin");
        QTRY_COMPARE(backend.selectedTheme(), QString("catppuccin"));
        QVERIFY(!backend.selectedCurrent());
        backend.generateSelected(backend.selectedCacheKey(), "alpha", true);
        QVERIFY(!backend.busy());
        QVERIFY(!backend.error().isEmpty());
        backend.generateSelected("stale", "alpha", false);
        QVERIFY(!backend.busy());
        backend.generateSelected(backend.selectedCacheKey(), "alpha", false);
        QTRY_VERIFY_WITH_TIMEOUT(!backend.busy() && backend.selectedCached() == 1, 10000);
        QCOMPARE(box.calls(), 1);
        QCOMPARE(backend.selectedMissing(), 1);
        QCOMPARE(backend.cached(), 0);
        QVERIFY(!QFileInfo::exists(box.paths.activeFile()));
        QVERIFY(!read(box.fake + "/prompt-1").contains("id: beta"));
    }

    void theWindowLoadsAndAsksBeforeDoingAnything_data() {
        QTest::addColumn<QString>("request");
        QTest::addColumn<QString>("language");
        QTest::addColumn<bool>("cached");
        // As the hook opens it, for a theme that has since changed again.
        QTest::newRow("hook") << "theme-change catppuccin" << "en" << false;
        QTest::newRow("open") << "open" << "en" << true;
        QTest::newRow("open-danish") << "open" << "da" << true;
    }

    void theWindowLoadsAndAsksBeforeDoingAnything() {
        QFETCH(QString, request);
        QFETCH(QString, language);
        QFETCH(bool, cached);
        Sandbox box;
        for (const char *id : {"alpha", "beta", "gamma", "delta", "epsilon", "zeta", "eta"})
            box.addApp(id);
        if (cached) {
            QVERIFY(box.generate().ok());
            box.addApp("theta");
        }
        const int callsBefore = box.calls();
        write(box.dir.path() + "/language", language.toUtf8() + "\n");
        QStringList warnings;
        Translator translator(box.dir.path() + "/language");
        QCoreApplication::installTranslator(&translator);
        Theme theme(box.paths.currentTheme);
        Backend backend(box.paths);
        QQmlApplicationEngine engine;
        connect(&engine, &QQmlEngine::warnings, [&](const QList<QQmlError> &errors) {
            for (const QQmlError &e : errors)
                warnings << e.toString();
        });
        engine.rootContext()->setContextProperty("translator", &translator);
        engine.rootContext()->setContextProperty("theme", &theme);
        engine.rootContext()->setContextProperty("backend", &backend);
        engine.rootContext()->setContextProperty("launchRequest", request);
        engine.load(QUrl("qrc:/Main.qml"));
        QCOMPARE(engine.rootObjects().size(), 1);
        auto *window = qobject_cast<QQuickWindow *>(engine.rootObjects().first());
        QVERIFY(window);
        QTRY_VERIFY(backend.ready());
        QVERIFY(QTest::qWaitForWindowExposed(window));
        QTest::qWait(400);
        const bool hook = request != "open";
        QTRY_COMPARE(window->property("anyModal").toBool(), hook);
        QCOMPARE(window->property("themeMoved").toBool(), hook);
        QCOMPARE(window->color(), QColor("#1a1b26"));
        const QString shots = qEnvironmentVariable("THEMIFY_SHOTS");
        if (!shots.isEmpty())
            window->grabWindow().save(shots + "/" + QTest::currentDataTag() + ".png");

        // Space opens the confirmation from the plain window. With the dialog
        // up it lands on "Not now", which has the focus, and so only declines.
        QTest::keyClick(window, Qt::Key_Space);
        QTest::qWait(300);
        QCOMPARE(window->property("anyModal").toBool(), !hook);
        if (!shots.isEmpty())
            window->grabWindow().save(shots + "/" + QTest::currentDataTag() + "-space.png");
        QTest::keyClick(window, Qt::Key_Space);
        QTest::qWait(200);
        QVERIFY(!backend.busy());
        QCOMPARE(box.calls(), callsBefore);
        QVERIFY(!QFile::exists(box.paths.manifestFile()));
        QVERIFY2(warnings.isEmpty(), qPrintable(warnings.join('\n')));
        QCoreApplication::removeTranslator(&translator);
    }

    void workshopSearchProviderAndRegenerationConfirmationAreUsableAtMinimumSize() {
        Sandbox box; box.addApp("alpha"); box.addApp("beta");
        box.paths.config = box.dir.path() + "/preferences";
        box.paths.agy = box.paths.claude;
        Translator translator(box.dir.path() + "/language");
        Theme theme(box.paths.currentTheme);
        Backend backend(box.paths);
        QQmlApplicationEngine engine;
        QStringList warnings;
        connect(&engine, &QQmlEngine::warnings, [&](const QList<QQmlError> &errors) {
            for (const auto &error : errors) warnings << error.toString();
        });
        engine.rootContext()->setContextProperty("translator", &translator);
        engine.rootContext()->setContextProperty("theme", &theme);
        engine.rootContext()->setContextProperty("backend", &backend);
        engine.rootContext()->setContextProperty("launchRequest", QString("open"));
        engine.load(QUrl("qrc:/Main.qml"));
        QVERIFY(!engine.rootObjects().isEmpty());
        auto *window = qobject_cast<QQuickWindow *>(engine.rootObjects().first());
        window->resize(QSize(600,540));
        QTRY_VERIFY(backend.ready());
        QVERIFY(QTest::qWaitForWindowExposed(window));
        auto *search = window->findChild<QObject *>("searchField");
        auto *grid = window->findChild<QObject *>("iconGrid");
        auto *provider = window->findChild<QObject *>("providerCombo");
        auto *confirm = window->findChild<QObject *>("confirmation");
        QVERIFY(search && grid && provider && confirm);
        QTest::keyClick(window, Qt::Key_F, Qt::ControlModifier);
        for (const auto key : {Qt::Key_B, Qt::Key_E, Qt::Key_T, Qt::Key_A}) QTest::keyClick(window, key);
        QTRY_COMPARE(search->property("text").toString(), QString("beta"));
        QTRY_COMPARE(grid->property("count").toInt(), 1);
        // The Q shortcut must not close the window while typing a search.
        QTest::keyClick(window, Qt::Key_Q);
        QCOMPARE(search->property("text").toString(), QString("betaq"));
        QVERIFY(window->isVisible());
        search->setProperty("text", "");
        QTRY_COMPARE(grid->property("count").toInt(), 2);
        QVERIFY(QMetaObject::invokeMethod(provider, "activated", Q_ARG(int, 2)));
        QTRY_COMPARE(backend.providerChoice(), QString("agy"));
        QCOMPARE(read(box.paths.omarchyConfig + "/defaults/agent"), QByteArray("claude\n"));
        QVariantMap iconData;
        for (const auto &item : backend.libraryIcons())
            if (item.toMap().value("id").toString() == "beta") iconData=item.toMap();
        QVERIFY(!iconData.isEmpty());
        QVERIFY(QMetaObject::invokeMethod(window, "openConfirm", Q_ARG(QVariant, "regenerate-one"),
            Q_ARG(QVariant, iconData), Q_ARG(QVariant, "")));
        QTRY_VERIFY(window->property("anyModal").toBool());
        QVERIFY(confirm->property("height").toReal() <= 508);
        QCOMPARE(box.calls(), 0);
        QVERIFY(!backend.busy());
        const auto key = backend.selectedCacheKey();
        box.setTheme("tokyo", "#ffffff"); backend.refresh();
        QTRY_VERIFY(backend.selectedCacheKey() != key);
        QTRY_VERIFY(confirm->property("selectedKeyStale").toBool());
        QVERIFY(!confirm->property("canGenerateOne").toBool());
        QTest::keyClick(window, Qt::Key_Escape);
        QTRY_VERIFY(!window->property("anyModal").toBool());
        QCOMPARE(box.calls(), 0);
        QVERIFY2(warnings.isEmpty(), qPrintable(warnings.join('\n')));
    }

    void themeFallsBack() {
        QTemporaryDir dir;
        Theme theme(dir.path());
        QCOMPARE(theme.accent(), QString("#FFD60A"));
        QCOMPARE(theme.accentForeground(), QString("black"));
        QVERIFY(theme.dark());
    }

    void themeFollowsColorsAndNameLive() {
        Sandbox box;
        Theme theme(box.paths.currentTheme);
        QCOMPARE(theme.name(), QString("tokyo"));
        QCOMPARE(theme.accent(), QString("#7aa2f7"));
        QCOMPARE(theme.background(), QString("#1a1b26"));
        QSignalSpy changed(&theme, &Theme::changed);
        box.setTheme("gruvbox", "#d79921");
        QTRY_COMPARE(theme.accent(), QString("#d79921"));
        QCOMPARE(theme.name(), QString("gruvbox"));
        QVERIFY(changed.count() >= 1);
    }

    void themeFollowsHyprlandRounding() {
        QTemporaryDir dir;
        const QString response = dir.filePath("response.json"), command = dir.filePath("hyprctl");
        write(command, "#!/bin/sh\ncat '" + response.toUtf8() + "'\n");
        QVERIFY(QFile::setPermissions(command, QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner));
        write(response, "{\"int\":0}");
        Theme theme(dir.path(), nullptr, command);
        QCOMPARE(theme.radius(), 0);
        write(response, "{\"int\":6}");
        QTRY_COMPARE(theme.radius(), 6);
    }

    void translatorFollowsTheLanguageFile() {
        QTemporaryDir dir;
        write(dir.path() + "/language", "da\n");
        Translator danish(dir.path() + "/language");
        QCOMPARE(danish.language(), QString("da"));
        QCOMPARE(danish.translate("Main", "Not now"), QString("Ikke nu"));
        QCOMPARE(danish.translate("Main", "Use %n cached icon(s)", nullptr, 1), QString("Brug %n gemt ikon"));
        QCOMPARE(danish.translate("Main", "Use %n cached icon(s)", nullptr, 5), QString("Brug %n gemte ikoner"));

        Translator english(dir.path() + "/missing");
        QCOMPARE(english.language(), QString("en"));
        QCOMPARE(english.translate("Main", "Use %n cached icon(s)", nullptr, 1), QString("Use %n cached icon"));
        QVERIFY(english.translate("Main", "Not now").isNull());
    }

    void everyVisibleStringHasADanishTranslation() {
        // Catches a string added to the window or backend without its translation.
        const QJsonObject danish = QJsonDocument::fromJson(read(":/i18n/da.json")).object();
        const QJsonObject english = QJsonDocument::fromJson(read(":/i18n/en.json")).object();
        QVERIFY(!danish.isEmpty());
        const QString qml = QString::fromUtf8(read(":/Main.qml"));
        static const QRegularExpression call("qsTr\\(\"((?:[^\"\\\\]|\\\\.)*)\"");
        auto it = call.globalMatch(qml);
        int count = 0;
        while (it.hasNext()) {
            const QString literal = it.next().captured(1);
            const QString text = QJsonDocument::fromJson(("[\"" + literal + "\"]").toUtf8()).array().first().toString();
            QVERIFY2(danish.contains(text), qPrintable("Missing in da.json: " + text));
            if (text.contains("%n"))
                QVERIFY2(english.value(text).isObject(), qPrintable("Missing plural forms in en.json: " + text));
            ++count;
        }
        QVERIFY(count > 20);
    }
};

QTEST_MAIN(ThemifyTests)
#include "themify_tests.moc"
