#include "generator.h"
#include "library.h"

#include <QCoreApplication>
#include <QDateTime>
#include <QDir>
#include <QFileInfo>
#include <QFontMetrics>
#include <QImageReader>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QPainter>
#include <QSet>

namespace themify {

namespace {

constexpr int MaxOutputBytes = 4 * 1024 * 1024;
constexpr int MaxErrorBytes = 64 * 1024;
constexpr int KeptJobs = 8;

QString tr(const char *text) { return QCoreApplication::translate("Themify", text); }
QString trn(const char *text, int n) { return QCoreApplication::translate("Themify", text, nullptr, n); }

const char *ResponseSchema =
    R"({"type":"object","properties":{"icons":{"type":"array","items":{"type":"object",)"
    R"("properties":{"id":{"type":"string"},"svg":{"type":"string"}},"required":["id","svg"],)"
    R"("additionalProperties":false}}},"required":["icons"],"additionalProperties":false})";

QString shortened(const QString &text, int limit = 400) {
    const QString flat = text.simplified();
    return flat.size() > limit ? flat.left(limit) + "…" : flat;
}

} // namespace

// No shell is involved: this is the argument vector itself. Safe mode with an
// empty, strict MCP config and only the Read tool let the model inspect its
// references. The explicit read boundary confines it to the job directory. No model is
// named, so the account's own default is used.
QStringList providerArguments(const QString &mcpConfigPath) {
    return {"-p", "--safe-mode", "--strict-mcp-config", "--mcp-config", mcpConfigPath,
            "--settings", R"({"permissions":{"blockReadsOutsideWorkingDirectories":true}})",
            "--tools", "Read", "--allowedTools", "Read", "--permission-mode", "dontAsk",
            "--output-format", "json", "--no-session-persistence", "--json-schema", ResponseSchema};
}

QString buildPrompt(const ThemeInfo &theme, const QList<App> &batch, const QString &sheetName, bool hasWallpaper) {
    QStringList apps;
    for (int i = 0; i < batch.size(); ++i) {
        const App &app = batch[i];
        QString line = QStringLiteral("%1. id: %2 | name: %3").arg(i + 1).arg(app.id, app.name);
        if (!app.comment.isEmpty())
            line += " | about: " + shortened(app.comment, 120);
        if (!app.categories.isEmpty())
            line += " | categories: " + shortened(app.categories, 80);
        apps << line;
    }
    QString prompt = QStringLiteral(
        "You are designing a family of desktop app icons as hand-written SVG vector artwork, restyled to match "
        "the desktop theme \"%1\". This is vector design work: write the SVG markup yourself.\n\n"
        "## References\n"
        "First use the Read tool on `%2` in the current directory. It is a contact sheet of the apps' current "
        "icons, one labelled cell per app, numbered in the same order as the list below. Study each icon's "
        "identity: its silhouette, its mark, and its dominant brand hue.\n").arg(theme.slug, sheetName);
    if (hasWallpaper)
        prompt += "Then Read `wallpaper.png`, the theme's wallpaper, for mood only. Do not copy it.\n";
    prompt += QStringLiteral(
        "\n## Apps in this batch\n%1\n\n"
        "## Theme palette (colors.toml)\n```\n%2\n```\n\n"
        "## House style (identical for every icon, so they read as one family)\n"
        "- Canvas: viewBox=\"0 0 256 256\", transparent outside the plate.\n"
        "- Plate: exactly one rounded square, <rect x=\"16\" y=\"16\" width=\"224\" height=\"224\" rx=\"52\">, "
        "filled with a subtle top-to-bottom linearGradient between two neighbouring background tones of the "
        "palette, with a 3px stroke in the palette's muted or selection color.\n"
        "- Emblem: a bold, simplified drawing of the app's own recognisable mark, centred inside the area from "
        "48 to 208. Keep the app's identity: someone who knows the original must recognise it at a glance. "
        "Redraw it in the theme: the accent color is the lead, and the app's brand hue maps to the nearest "
        "palette color (a red brand uses the palette's red, and so on). Two to four colors per icon.\n"
        "- Flat geometric shapes, at most a gentle gradient, generous negative space, legible at 32px. "
        "Strokes at least 10 units wide with round caps and joins.\n"
        "- Use only colors from the palette above, as hex values. Opacity is allowed.\n"
        "- No lettering, unless the app's mark is itself a letterform, in which case draw it as paths.\n\n"
        "## Technical rules (anything else is rejected automatically)\n"
        "- Each icon is one complete standalone document starting with "
        "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 256 256\">.\n"
        "- Allowed elements only: svg, g, defs, path, rect, circle, ellipse, line, polyline, polygon, "
        "linearGradient, radialGradient, stop, clipPath, mask, title.\n"
        "- Presentation attributes only (fill, stroke, opacity, transform, …). No style attribute, no class, "
        "no <style>, <text>, <use>, <image>, <filter>, <foreignObject>, or <script>; no href or xlink; no "
        "external URLs, data URIs, DOCTYPE, or entities. url(#id) may only name an id in the same document.\n"
        "- Keep each SVG under 12 KB.\n\n"
        "## Answer\n"
        "Return the structured output only: an \"icons\" array with exactly one entry per app above, each with "
        "\"id\" copied exactly from the list and \"svg\" holding that app's SVG document. No other ids.\n")
                  .arg(apps.join('\n'), QString::fromUtf8(theme.colors.left(8000)).trimmed());
    return prompt;
}

// The reference the model reads: each original at 128px over a neutral grey
// that light and dark icons both stand out on, labelled with number, ID, name.
QImage contactSheet(const QList<App> &batch) {
    const int columns = 3, cellWidth = 256, cellHeight = 200;
    const int rows = (batch.size() + columns - 1) / columns;
    QImage sheet(columns * cellWidth, qMax(1, rows) * cellHeight, QImage::Format_RGB32);
    sheet.fill(QColor("#77797f"));
    QPainter painter(&sheet);
    painter.setRenderHint(QPainter::Antialiasing);
    QFont bold = painter.font();
    bold.setPixelSize(15);
    bold.setBold(true);
    QFont plain = bold;
    plain.setBold(false);
    for (int i = 0; i < batch.size(); ++i) {
        const QRect cell((i % columns) * cellWidth, (i / columns) * cellHeight, cellWidth, cellHeight);
        painter.fillRect(cell.adjusted(4, 4, -4, -4), QColor("#8d9096"));
        painter.drawImage(cell.x() + (cellWidth - ReferenceSize) / 2, cell.y() + 10,
                          originalImage(batch[i], ReferenceSize));
        const QRect label(cell.x() + 8, cell.y() + ReferenceSize + 14, cellWidth - 16, 22);
        painter.setPen(Qt::white);
        painter.setFont(bold);
        painter.drawText(label, Qt::AlignCenter,
                         QFontMetrics(bold).elidedText(QStringLiteral("%1. %2").arg(i + 1).arg(batch[i].id),
                                                       Qt::ElideMiddle, label.width()));
        painter.setFont(plain);
        painter.drawText(label.translated(0, 22), Qt::AlignCenter,
                         QFontMetrics(plain).elidedText(batch[i].name, Qt::ElideRight, label.width()));
    }
    return sheet;
}

bool parseProviderResponse(const QByteArray &output, const QStringList &expectedIds, QHash<QString, QString> *svgs,
                           QString *error) {
    QJsonParseError parseError;
    const QJsonDocument document = QJsonDocument::fromJson(output, &parseError);
    QJsonObject reply = document.object();
    // Some Claude versions print every message as an array; the result is last.
    if (document.isArray()) {
        const QJsonArray messages = document.array();
        for (const auto &message : messages)
            if (message.toObject().value("type").toString() == "result")
                reply = message.toObject();
    }
    if (reply.isEmpty()) {
        *error = tr("AI provider's reply was not the JSON Themify asked for (%1).")
                     .arg(output.trimmed().isEmpty() ? tr("it was empty") : parseError.errorString());
        return false;
    }
    if (reply.value("is_error").toBool()) {
        *error = tr("AI provider reported an error: %1").arg(shortened(reply.value("result").toString()));
        return false;
    }

    if (reply.contains("status") && reply.value("status").toString() != "SUCCESS") {
        *error = tr("Antigravity did not complete the request: %1").arg(reply.value("status").toString());
        return false;
    }
    QJsonValue structured = reply.value("structured_output");
    if (reply.value("icons").isArray())
        structured = reply;
    if (!structured.isObject() && reply.value("response").isString())
        structured = QJsonDocument::fromJson(reply.value("response").toString().toUtf8()).object();
    if (!structured.isObject() && reply.value("result").isString()) {
        // Older versions put the object in the result text. It is only taken
        // when the whole text is the JSON object, never fished out of prose.
        const QJsonDocument inner = QJsonDocument::fromJson(reply.value("result").toString().trimmed().toUtf8());
        if (inner.isObject())
            structured = inner.object();
    }
    if (!structured.isObject() || !structured.toObject().value("icons").isArray()) {
        *error = tr("AI provider's reply had no list of icons in it.");
        return false;
    }

    const QSet<QString> expected(expectedIds.begin(), expectedIds.end());
    svgs->clear();
    const QJsonArray icons = structured.toObject().value("icons").toArray();
    for (const auto &value : icons) {
        const QJsonObject icon = value.toObject();
        if (!icon.value("id").isString() || !icon.value("svg").isString()) {
            *error = tr("AI provider's reply had an icon without an id or SVG.");
            return false;
        }
        const QString id = icon.value("id").toString();
        if (!expected.contains(id)) {
            *error = tr("AI provider returned an icon for \"%1\", which was not asked for.").arg(shortened(id, 80));
            return false;
        }
        if (svgs->contains(id)) {
            *error = tr("AI provider returned more than one icon for \"%1\".").arg(id);
            return false;
        }
        svgs->insert(id, icon.value("svg").toString());
    }
    for (const QString &id : expectedIds) {
        if (!svgs->contains(id)) {
            *error = tr("AI provider returned no icon for \"%1\".").arg(id);
            return false;
        }
    }
    return true;
}

QString Generator::Summary::outcomeName() const {
    switch (outcome) {
    case Outcome::Completed: return rejected.isEmpty() ? "completed" : "incomplete";
    case Outcome::Failed: return "failed";
    case Outcome::Cancelled: return "cancelled";
    case Outcome::ThemeChanged: return "theme-changed";
    }
    return {};
}

Generator::Generator(const Paths &paths, QObject *parent) : QObject(parent), m_paths(paths) {
    m_cancelTimeout.setSingleShot(true);
    m_cancelTimeout.setInterval(2000);
    connect(&m_cancelTimeout, &QTimer::timeout, this, [this] {
        if (m_process.state() != QProcess::NotRunning) m_process.kill();
    });
    m_timeout.setSingleShot(true);
    m_timeout.setInterval(5 * 60 * 1000);
    connect(&m_timeout, &QTimer::timeout, this, [this] {
        m_batchError = trn("AI provider did not answer within %n minute(s).", qMax(1, m_timeout.interval() / 60000));
        m_process.kill();
    });
    connect(&m_process, &QProcess::readyReadStandardOutput, this, [this] {
        m_stdout += m_process.readAllStandardOutput();
        // A runaway reply is cut off rather than held in memory.
        if (m_stdout.size() > MaxOutputBytes && m_batchError.isEmpty()) {
            m_batchError = tr("AI provider's reply was larger than %1 MB.").arg(MaxOutputBytes / (1024 * 1024));
            m_process.kill();
        }
    });
    connect(&m_process, &QProcess::readyReadStandardError, this, [this] {
        const QByteArray chunk = m_process.readAllStandardError();
        m_stderr += chunk.left(qMax(0, MaxErrorBytes - int(m_stderr.size())));
    });
    connect(&m_process, &QProcess::finished, this, &Generator::processExited);
    connect(&m_process, &QProcess::errorOccurred, this, [this](QProcess::ProcessError processError) {
        // Only a failed start ends without a finished() of its own.
        if (processError == QProcess::FailedToStart && m_running) {
            m_timeout.stop();
            finish(Outcome::Failed, tr("Could not start %1: %2").arg(m_executable, m_process.errorString()));
        }
    });
}

Generator::~Generator() {
    if (m_process.state() != QProcess::NotRunning) {
        m_process.disconnect(this);
        m_process.kill();
        m_process.waitForFinished(2000);
    }
    if (m_running)
        saveJob("cancelled");
}

bool Generator::start(const QList<App> &apps, const ThemeInfo &theme, QString *error, bool followDesktop) {
    if (m_running) {
        *error = tr("A generation is already running.");
        return false;
    }
    m_cancelTimeout.stop();
    const Provider provider = readProvider(m_paths);
    if (!provider.error.isEmpty()) {
        *error = provider.error;
        return false;
    }
    if (!theme.valid) {
        *error = tr("No current Omarchy theme was found.");
        return false;
    }
    m_lock = acquireLock(m_paths, error);
    if (!m_lock)
        return false;

    m_executable = provider.executable;
    m_providerName = provider.name;
    if (!m_customTimeout)
        m_timeout.setInterval((provider.name == "agy" ? 10 : 5) * 60 * 1000);
    m_followDesktop = followDesktop;
    m_theme = theme;
    m_apps.clear();
    QSet<QString> requestedArtwork;
    for (const App &app : apps) {
        const QString key = artworkId(app.id);
        if (requestedArtwork.contains(key)) continue;
        requestedArtwork.insert(key);
        m_apps << app;
    }
    m_next = m_batchNumber = 0;
    m_summary = Summary();
    m_summary.theme = theme.slug;
    m_summary.cacheKey = theme.cacheKey;
    m_summary.requested = m_apps.size();
    m_summary.jobDir = m_paths.jobsDir() + "/" + QDateTime::currentDateTime().toString("yyyyMMdd-HHmmss-zzz") + "-"
                     + theme.slug;

    // Each job keeps its requests, replies, and reference sheets for looking
    // into a bad result; only the last few jobs are kept.
    QDir jobs(m_paths.jobsDir());
    const QStringList old = jobs.entryList(QDir::Dirs | QDir::NoDotAndDotDot, QDir::Name);
    for (int i = 0; i <= old.size() - KeptJobs; ++i)
        QDir(jobs.filePath(old[i])).removeRecursively();
    if (!QDir().mkpath(m_summary.jobDir) || !writeAtomic(m_summary.jobDir + "/mcp.json", "{\"mcpServers\":{}}\n", error)) {
        if (error->isEmpty())
            *error = tr("Could not create %1").arg(m_summary.jobDir);
        m_lock.reset();
        return false;
    }
    m_hasWallpaper = false;
    if (!theme.wallpaper.isEmpty()) {
        QImageReader reader(theme.wallpaper);
        const QSize size = reader.size();
        if (size.isValid()) {
            reader.setScaledSize(size.scaled(512, 512, Qt::KeepAspectRatio));
            m_hasWallpaper = reader.read().save(m_summary.jobDir + "/wallpaper.png");
        }
    }

    m_running = true;
    saveJob("running");
    emit progress(0, m_apps.size(), {});
    QTimer::singleShot(0, this, &Generator::nextBatch);
    return true;
}

void Generator::cancel() {
    if (!m_running)
        return;
    if (m_process.state() == QProcess::NotRunning) {
        finish(Outcome::Cancelled);
        return;
    }
    m_batchError = "cancelled";
    m_summary.outcome = Outcome::Cancelled;
    m_cancelTimeout.start();
    m_process.terminate();
}

QString Generator::batchFile(const QString &suffix) const {
    return m_summary.jobDir + QStringLiteral("/batch-%1").arg(m_batchNumber, 3, 10, QLatin1Char('0')) + suffix;
}

void Generator::nextBatch() {
    if (!m_running)
        return;
    if (m_next >= m_apps.size()) {
        finish(Outcome::Completed);
        return;
    }
    // Artwork is only ever drawn for the theme the user confirmed. If the
    // desktop has moved on, stop here; what is done stays in that theme's cache.
    if ((m_followDesktop ? readTheme(m_paths) : namedTheme(m_paths, m_theme.slug)).cacheKey != m_theme.cacheKey) {
        finish(Outcome::ThemeChanged,
               tr("The theme changed while icons were being generated, so the job stopped and nothing was applied."));
        return;
    }

    m_batch = m_apps.mid(m_next, m_batchSize);
    ++m_batchNumber;
    m_stdout.clear();
    m_stderr.clear();
    m_batchError.clear();
    QStringList names;
    for (const App &app : std::as_const(m_batch))
        names << app.name;
    emit progress(m_next, m_apps.size(), names);

    QString error;
    const QString sheet = batchFile(".png");
    QString prompt = buildPrompt(m_theme, m_batch, QFileInfo(sheet).fileName(), m_hasWallpaper);
    if (m_providerName == "agy") {
        prompt.replace("Read tool", "file-reading tool");
        prompt.replace("Then Read", "Then read");
        prompt.prepend("Use only file-reading tools to inspect the provided images. Do not write files, run commands, "
                       "use MCP, or browse. After inspecting the references, return the SVGs directly as structured output.\n\n");
    } else if (m_providerName == "codex") {
        prompt.replace(QStringLiteral("First use the Read tool on `%1` in the current directory.").arg(QFileInfo(sheet).fileName()),
                       "Use the first attached image as the contact sheet.");
        prompt.replace("Then Read `wallpaper.png`, the theme's wallpaper, for mood only.",
                       "Use the second attached image, the theme's wallpaper, for mood only.");
        prompt.prepend("Use the attached references directly. Return the SVGs as structured output without calling tools.\n\n");
    }
    if (!contactSheet(m_batch).save(sheet) || !writeAtomic(batchFile(".request.txt"), prompt.toUtf8(), &error)) {
        finish(Outcome::Failed, error.isEmpty() ? tr("Could not write %1").arg(sheet) : error);
        return;
    }

    // The job directory is the working directory and the read boundary.
    // Each CLI receives an argument vector directly, without shell evaluation.
    m_process.setWorkingDirectory(m_summary.jobDir);
    if (m_providerName == "agy") {
        // CLI settings are session-only; the account's configured model stays
        // in charge. The model can inspect references but cannot run commands,
        // edit launchers, browse, or call MCP tools.
        const QJsonObject permissions{
            {"allow", QJsonArray{QStringLiteral("read_file(%1)").arg(m_summary.jobDir)}},
            {"deny", QJsonArray{"command(*)", "write_file(*)", "mcp(*)", "read_url(*)", "execute_url(*)", "download_url(*)"}}};
        const QString settings = QString::fromUtf8(QJsonDocument(QJsonObject{
            {"allowNonWorkspaceAccess", false}, {"permissions", permissions},
            {"toolPermission", "request-review"}}).toJson(QJsonDocument::Compact));
        m_process.start(m_executable, {"--print", prompt, "--output-format", "json", "--json-schema", ResponseSchema,
                                     "--disable-slash-commands", "--effort", "low", "--settings", settings, "--print-timeout", "10m"});
    } else if (m_providerName == "codex") {
        const QString schema = m_summary.jobDir + "/output-schema.json";
        if (!writeAtomic(schema, ResponseSchema, &error)) {
            finish(Outcome::Failed, error);
            return;
        }
        QStringList args{"exec", "--ephemeral", "--skip-git-repo-check", "--ignore-user-config",
                         "--sandbox", "read-only", "-c", "approval_policy=\"never\"", "--color", "never",
                         "--output-schema", schema, "--image", sheet};
        if (m_hasWallpaper)
            args << "--image" << m_summary.jobDir + "/wallpaper.png";
        args << "-";
        m_process.start(m_executable, args);
        m_process.write(prompt.toUtf8());
    } else {
        m_process.start(m_executable, providerArguments(m_summary.jobDir + "/mcp.json"));
        m_process.write(prompt.toUtf8());
    }
    m_process.closeWriteChannel();
    m_timeout.start();
}

void Generator::processExited() {
    m_timeout.stop();
    m_cancelTimeout.stop();
    m_stdout += m_process.readAllStandardOutput();
    QString ignored;
    writeAtomic(batchFile(".response.json"), m_stdout.left(MaxOutputBytes), &ignored);
    if (!m_stderr.isEmpty())
        writeAtomic(batchFile(".stderr.txt"), m_stderr, &ignored);
    if (!m_running)
        return;

    if (m_summary.outcome == Outcome::Cancelled) {
        finish(Outcome::Cancelled);
        return;
    }
    if (!m_batchError.isEmpty()) {
        finish(Outcome::Failed, m_batchError);
        return;
    }
    QHash<QString, QString> svgs;
    QStringList ids;
    for (const App &app : std::as_const(m_batch))
        ids << app.id;
    QString error;
    const bool parsed = parseProviderResponse(m_stdout, ids, &svgs, &error);
    if (m_process.exitStatus() != QProcess::NormalExit || m_process.exitCode() != 0) {
        // claude says why in its JSON when it can; otherwise show what it printed.
        const QString detail = m_stderr.trimmed().isEmpty() ? error : shortened(QString::fromUtf8(m_stderr));
        finish(Outcome::Failed, m_process.exitStatus() != QProcess::NormalExit
                                    ? tr("AI provider stopped unexpectedly. %1").arg(detail)
                                    : tr("AI provider exited with status %1. %2").arg(m_process.exitCode()).arg(detail));
        return;
    }
    if (!parsed) {
        finish(Outcome::Failed, error);
        return;
    }

    // One bad drawing does not sink its batch: the good ones are kept, the
    // bad one is reported and stays missing for the next run.
    const ThemeCache cache(m_paths, m_theme);
    for (const App &app : std::as_const(m_batch)) {
        const QByteArray svg = svgs.value(app.id).toUtf8();
        QString why;
        const QImage image = renderSvg(svg, IconSize, &why);
        if (image.isNull()) {
            writeAtomic(batchFile("-rejected-" + app.id + ".svg"), svg.left(MaxSvgBytes), &ignored);
            m_summary.rejected << QStringLiteral("%1: %2").arg(app.name, why);
        } else if (!cache.store(app, svg, image, &why)) {
            finish(Outcome::Failed, why);
            return;
        } else {
            ++m_summary.generated;
        }
    }
    m_next += m_batch.size();
    saveJob("running");
    emit progress(m_next, m_apps.size(), {});
    QTimer::singleShot(0, this, &Generator::nextBatch);
}

void Generator::finish(Outcome outcome, const QString &error) {
    m_cancelTimeout.stop();
    m_summary.outcome = outcome;
    m_summary.error = error;
    if (outcome == Outcome::Completed && !m_summary.rejected.isEmpty())
        m_summary.error = trn("%n icon(s) did not pass validation and were left out. Generate again to retry them.",
                             int(m_summary.rejected.size()));
    m_running = false;
    saveJob(m_summary.outcomeName());
    m_lock.reset();
    emit finished(m_summary);
}

void Generator::saveJob(const QString &status) const {
    QString ignored;
    writeAtomic(m_paths.jobFile(),
                QJsonDocument(QJsonObject{{"status", status}, {"theme", m_summary.theme},
                                          {"cacheKey", m_summary.cacheKey}, {"jobDir", m_summary.jobDir},
                                          {"requested", m_summary.requested}, {"generated", m_summary.generated},
                                          {"rejected", QJsonArray::fromStringList(m_summary.rejected)},
                                          {"error", m_summary.error}}).toJson(),
                &ignored);
}

} // namespace themify
