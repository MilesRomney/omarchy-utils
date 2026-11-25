#include "backend.h"

#include <QFileInfo>
#include <QUrl>
#include <QtConcurrent>

using namespace themify;

namespace {
constexpr int PreviewCount = 12;
}

Backend::Backend(const Paths &paths, QObject *parent) : QObject(parent), m_paths(paths), m_generator(paths) {
    connect(&m_scan, &QFutureWatcherBase::finished, this, [this] {
        m_library = m_scan.result();
        m_status = m_library.status;
        m_ready = true;
        m_previews = m_library.icons;
        emit statusChanged();
        if (m_rescan) {
            m_rescan = false;
            refresh();
        }
    });
    connect(&m_activation, &QFutureWatcherBase::finished, this, &Backend::activationFinished);
    connect(&m_generator, &Generator::progress, this, [this](int done, int total, const QStringList &names) {
        m_progressDone = done;
        m_progressTotal = total;
        m_batchText = names.join(", ");
        emit progressChanged();
        // Finished batches show up in the previews as they land.
        if (names.isEmpty() && done > 0)
            refresh();
    });
    connect(&m_generator, &Generator::finished, this, &Backend::generationFinished);
    refresh();
}

Backend::~Backend() {
    m_scan.waitForFinished();
    m_activation.waitForFinished();
}

void Backend::refresh() {
    if (m_scan.isRunning()) {
        m_rescan = true;
        return;
    }
    m_scan.setFuture(QtConcurrent::run([paths = m_paths, slug = m_selectedSlug] { return scanLibrary(paths, slug); }));
}

void Backend::selectTheme(const QString &slug) {
    if (busy()) return;
    if (!namedTheme(m_paths, slug).valid) return;
    m_selectedSlug = slug;
    refresh();
}

void Backend::setProviderChoice(const QString &choice) {
    if (busy()) return;
    QString error;
    if (!themify::setProviderChoice(m_paths, choice, &error)) setMessage(error);
    else { m_status.provider = readProvider(m_paths); emit statusChanged(); refresh(); }
}

void Backend::generateSelected(const QString &confirmedKey, const QString &id, bool applyAfter) {
    if (busy() || !m_ready) return;
    const ThemeInfo target = namedTheme(m_paths, selectedTheme());
    if (!target.valid || confirmedKey != target.cacheKey || confirmedKey != selectedCacheKey()) {
        setMessage(tr("The theme changed. Please review and confirm again.")); refresh(); return;
    }
    const bool current = readTheme(m_paths).cacheKey == target.cacheKey;
    if (applyAfter && !current) { setMessage(tr("Only the current desktop theme can be applied.")); return; }
    const auto all = libraryApps(m_paths, target);
    QList<App> requested;
    if (id.isEmpty()) requested = missingApps(m_paths, target, all);
    else for (const App &app : all) if (app.id == id) requested << app;
    if (!id.isEmpty() && requested.isEmpty()) { setMessage(tr("That icon is no longer in this library.")); return; }
    setMessage({});
    if (requested.isEmpty()) {
        if (applyAfter) activate(false, target.cacheKey);
        return;
    }
    m_applyAfter = applyAfter;
    QString error;
    if (!m_generator.start(requested, target, &error, current)) { setMessage(error); return; }
    emit busyChanged();
}

void Backend::setMessage(const QString &error, const QString &notice) {
    m_error = error;
    m_notice = notice;
    emit messageChanged();
}

bool Backend::confirmCurrentTheme(const QString &confirmedCacheKey) {
    const ThemeInfo now = readTheme(m_paths);
    if (now.cacheKey == confirmedCacheKey && m_status.theme.cacheKey == confirmedCacheKey)
        return true;
    setMessage(tr("The theme changed to %1 since you were asked. Nothing was done; please review and confirm again.")
                   .arg(now.slug));
    refresh();
    return false;
}

void Backend::generate(const QString &confirmedCacheKey, bool applyAfter) {
    if (busy() || !m_ready)
        return;
    setMessage({});
    if (!confirmCurrentTheme(confirmedCacheKey))
        return;
    if (m_status.pending.isEmpty()) {
        if (applyAfter)
            activate(false, confirmedCacheKey);
        return;
    }
    QString error;
    m_applyAfter = applyAfter;
    if (!m_generator.start(m_status.pending, m_status.theme, &error)) {
        setMessage(error);
        return;
    }
    emit busyChanged();
}

void Backend::generationFinished(const Generator::Summary &summary) {
    using Outcome = Generator::Outcome;
    QString notice;
    if (summary.outcome == Outcome::Cancelled)
        notice = tr("Stopped. The %n icon(s) generated so far are kept.", "", summary.generated);
    else if (summary.outcome == Outcome::Failed && summary.generated > 0)
        notice = tr("The %n icon(s) generated before the error are kept; generating again continues from there.", "",
                    summary.generated);
    setMessage(summary.error, notice);
    emit busyChanged();

    // Applying is only ever for the theme that was confirmed, and only after
    // a run that got to the end. applyIcons checks the theme once more itself.
    if (m_applyAfter && summary.outcome == Outcome::Completed && summary.generated > 0)
        activate(false, summary.cacheKey);
    else
        refresh();
}

void Backend::applyCached(const QString &confirmedCacheKey) {
    if (busy() || !m_ready)
        return;
    setMessage({});
    if (confirmCurrentTheme(confirmedCacheKey))
        activate(false, confirmedCacheKey);
}

void Backend::restore() {
    if (busy())
        return;
    setMessage({});
    activate(true, {});
}

void Backend::activate(bool restoring, const QString &cacheKey) {
    m_restoring = restoring;
    m_activation.setFuture(QtConcurrent::run([paths = m_paths, restoring, cacheKey] {
        // The window's confirmation shows how many icons are cached, so a
        // partial set is what the user agreed to.
        return restoring ? restoreOriginals(paths) : applyIcons(paths, cacheKey, true);
    }));
    emit busyChanged();
}

void Backend::activationFinished() {
    const ActivationResult result = m_activation.result();
    // A generation's own report (icons that failed validation) stays visible.
    const QString earlier = m_error;
    if (!result.ok)
        setMessage(result.error);
    else if (m_restoring)
        setMessage(earlier, tr("Original icons are back. Generated icons stay cached for next time."));
    else if (result.missing > 0)
        setMessage(earlier, tr("%1 apps now use %2 icons; %3 have none yet and keep their originals.")
                                .arg(result.applied).arg(result.theme).arg(result.missing));
    else
        setMessage(earlier, tr("%1 apps now use %2 icons.").arg(result.applied).arg(result.theme));
    emit busyChanged();
    refresh();
}

void Backend::stop() {
    m_generator.cancel();
}
