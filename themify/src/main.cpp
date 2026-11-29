// Themify — restyles installed apps' icons to match the Omarchy theme.

#include <QGuiApplication>
#include <QDir>
#include <QIcon>
#include <QLockFile>
#include <QLocalServer>
#include <QLocalSocket>
#include <QQmlApplicationEngine>
#include <QQmlContext>
#include <QQuickStyle>
#include <QQuickWindow>
#include <QStandardPaths>
#include <QTimer>
#include <QUrl>
#include <csignal>
#include <cstdio>

#include "backend.h"
#include "cli.h"
#include "theme.h"
#include "translator.h"

namespace {

volatile std::sig_atomic_t stopRequested = 0;

const char *Usage =
    "Usage: themify [command]\n"
    "\n"
    "  open                      Open the window (the default)\n"
    "  theme-change [theme]      Open the window asking whether to theme icons for the new theme\n"
    "  status --json             Theme, default AI, cached and missing icons (read-only)\n"
    "  inventory --json          Every visible app and its original icon (read-only)\n"
    "  generate --yes [--limit N] [--apply] --json\n"
    "                            Generate missing icons with Omarchy's default AI\n"
    "  apply --yes [--partial | --id APP] --json\n"
    "                            Use the cached icons for the current theme\n"
    "  restore --yes --json      Put the original icons back; caches are kept\n"
    "  bootstrap import|export --yes [--theme SLUG] [--directory PATH] --json\n"
    "  library --json            List available themes\n"
    "  generate also accepts --theme SLUG --provider default|claude|agy|codex --id APP\n"
    "  skill install             Install the bundled agent skill\n";

// One window at a time: a second launch, such as the theme hook firing again
// on a quick run of theme changes, hands its request to the open window.
bool handOver(const QString &socket, const QByteArray &message) {
    QLocalSocket client;
    client.connectToServer(socket);
    if (!client.waitForConnected(500))
        return false;
    client.write(message + '\n');
    return client.waitForBytesWritten(1000);
}

} // namespace

int main(int argc, char *argv[]) {
    QStringList arguments;
    for (int i = 1; i < argc; ++i)
        arguments << QString::fromLocal8Bit(argv[i]);
    const QString command = arguments.value(0, "open");
    if (command == "--help" || command == "-h" || command == "help") {
        std::fputs(Usage, stdout);
        return 0;
    }
    const bool headless = isHeadlessCommand(arguments);
    if (!headless && command != "open" && command != "theme-change" && command != "--version") {
        std::fprintf(stderr, "themify: unknown command \"%s\"\n\n%s", qPrintable(command), Usage);
        return 2;
    }
    if (headless)
        qputenv("QT_QPA_PLATFORM", "offscreen");

    QGuiApplication app(argc, argv);
    app.setApplicationName("themify");
    app.setApplicationVersion("0.2.0");
    if (command == "--version") {
        std::printf("themify %s\n", qPrintable(app.applicationVersion()));
        return 0;
    }

    // SIGINT and SIGTERM become an ordinary quit, so a running claude is
    // stopped and the lock released instead of both being left behind.
    std::signal(SIGINT, [](int) { stopRequested = 1; });
    std::signal(SIGTERM, [](int) { stopRequested = 1; });
    QTimer signalPoll;
    signalPoll.setInterval(150);
    QObject::connect(&signalPoll, &QTimer::timeout, &app, [] {
        if (stopRequested)
            QCoreApplication::quit();
    });
    signalPoll.start();

    // Installed before anything is translated, and every qsTr() binding is
    // re-evaluated when the Omarchy language changes.
    Translator translator;
    app.installTranslator(&translator);

    const themify::Paths paths = themify::Paths::fromEnvironment();
    if (headless)
        return runCli(arguments, paths);

    const QByteArray request = command == "theme-change" ? "theme-change " + arguments.value(1).toUtf8() : "open";
    // The lock makes "is a window open, and if not become it" one step, so two
    // hooks firing together cannot both decide to open a window.
    QLocalServer server;
    server.setSocketOptions(QLocalServer::UserAccessOption);
    {
        QDir().mkpath(paths.state);
        QLockFile startup(paths.state + "/ui.lock");
        startup.setStaleLockTime(10000);
        startup.lock();
        if (handOver(paths.socketFile(), request))
            return 0;
        QLocalServer::removeServer(paths.socketFile());
        if (!server.listen(paths.socketFile()))
            std::fprintf(stderr, "themify: %s\n", qPrintable(server.errorString()));
    }

    // Matches the window to themify.desktop, so the compositor (Wayland app_id)
    // and the launcher pick up the installed icon.
    app.setDesktopFileName("themify");
    app.setWindowIcon(QIcon::fromTheme("themify"));
    QQuickStyle::setStyle("Material");

    // A resolved XDG theme path is explicit, so opt into the live compositor
    // query here; fixture directories intentionally leave that query disabled.
    Theme theme(paths.currentTheme, nullptr,
                qEnvironmentVariableIsEmpty("HYPRLAND_INSTANCE_SIGNATURE")
                    ? QString() : QStandardPaths::findExecutable("hyprctl"));
    Backend backend(paths);
    QObject::connect(&theme, &Theme::changed, &backend, &Backend::refresh);

    QQmlApplicationEngine engine;
    QObject::connect(&translator, &Translator::changed, &engine, &QQmlEngine::retranslate);
    engine.rootContext()->setContextProperty("translator", &translator);
    engine.rootContext()->setContextProperty("theme", &theme);
    engine.rootContext()->setContextProperty("backend", &backend);
    engine.rootContext()->setContextProperty("launchRequest", QString::fromUtf8(request));
    engine.load(QUrl("qrc:/Main.qml"));
    if (engine.rootObjects().isEmpty())
        return 1;

    auto receive = [&](QLocalSocket *client) {
        if (!client->canReadLine())
            return;
        const QByteArray line = client->readLine(512).trimmed();
        if (auto *window = qobject_cast<QQuickWindow *>(engine.rootObjects().value(0))) {
            window->show();
            window->raise();
            window->requestActivate();
        }
        if (line.startsWith("theme-change"))
            backend.requestConfirmation(QString::fromUtf8(line.mid(13)));
    };
    auto accept = [&] {
        while (QLocalSocket *client = server.nextPendingConnection()) {
            QObject::connect(client, &QLocalSocket::disconnected, client, &QObject::deleteLater);
            QObject::connect(client, &QLocalSocket::readyRead, client, [&receive, client] { receive(client); });
            receive(client);
        }
    };
    QObject::connect(&server, &QLocalServer::newConnection, &app, accept);
    // A request that arrived while the window was loading is already queued.
    accept();

    return app.exec();
}
