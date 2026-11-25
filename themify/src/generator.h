// Asks Omarchy's default AI for icon artwork, a few apps at a time, and puts
// what passes validation in the theme's cache. Runs on the event loop: the
// claude subprocess is asynchronous, so the window never waits on it.
#pragma once

#include <QHash>
#include <QObject>
#include <QProcess>
#include <QTimer>

#include "core.h"

namespace themify {

// Checks a `claude -p --output-format json` reply and pulls out one SVG per
// expected ID. Any missing, repeated, or unrequested ID fails the whole reply.
bool parseProviderResponse(const QByteArray &output, const QStringList &expectedIds, QHash<QString, QString> *svgs,
                           QString *error);

QStringList providerArguments(const QString &mcpConfigPath);
QString buildPrompt(const ThemeInfo &theme, const QList<App> &batch, const QString &sheetName, bool hasWallpaper);
QImage contactSheet(const QList<App> &batch);

class Generator : public QObject {
    Q_OBJECT

public:
    enum class Outcome { Completed, Failed, Cancelled, ThemeChanged };

    struct Summary {
        Outcome outcome = Outcome::Completed;
        QString error;
        QString theme;
        QString cacheKey;
        QString jobDir;
        int requested = 0;
        int generated = 0;
        QStringList rejected; // "App name: why", for icons that failed validation

        bool ok() const { return outcome == Outcome::Completed && rejected.isEmpty(); }
        QString outcomeName() const;
    };

    explicit Generator(const Paths &paths, QObject *parent = nullptr);
    ~Generator() override;

    // Takes the global lock and starts on the first batch. Returns false, with
    // nothing started and nothing sent, when it cannot.
    bool start(const QList<App> &apps, const ThemeInfo &theme, QString *error, bool followDesktop = true);
    void cancel();
    bool running() const { return m_running; }

    void setBatchSize(int size) { m_batchSize = qMax(1, size); }
    void setTimeoutMs(int ms) { m_customTimeout = true; m_timeout.setInterval(ms); }

signals:
    void progress(int done, int total, const QStringList &batchNames);
    void finished(const themify::Generator::Summary &summary);

private:
    void nextBatch();
    void processExited();
    void failBatch(const QString &error);
    void finish(Outcome outcome, const QString &error = {});
    void saveJob(const QString &status) const;
    QString batchFile(const QString &suffix) const;

    Paths m_paths;
    ThemeInfo m_theme;
    QList<App> m_apps;
    QList<App> m_batch;
    Summary m_summary;
    std::unique_ptr<QLockFile> m_lock;
    QString m_executable;
    QString m_providerName;
    bool m_followDesktop = true;
    QProcess m_process;
    QTimer m_timeout;
    QTimer m_cancelTimeout;
    QByteArray m_stdout, m_stderr;
    QString m_batchError;
    int m_next = 0;
    int m_batchNumber = 0;
    int m_batchSize = 6;
    bool m_customTimeout = false;
    bool m_running = false;
    bool m_hasWallpaper = false;
};

} // namespace themify
