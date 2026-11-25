// What the window shows and does. Scans, activation, and restore run on worker
// threads and generation on the event loop, so nothing here blocks the UI.
#pragma once

#include <QFutureWatcher>
#include <QObject>
#include <QVariantList>

#include "core.h"
#include "generator.h"
#include "library.h"

class Backend : public QObject {
    Q_OBJECT
    Q_PROPERTY(bool ready READ ready NOTIFY statusChanged)
    Q_PROPERTY(QString themeName READ themeName NOTIFY statusChanged)
    Q_PROPERTY(QString cacheKey READ cacheKey NOTIFY statusChanged)
    Q_PROPERTY(QString provider READ provider NOTIFY statusChanged)
    Q_PROPERTY(QString providerError READ providerError NOTIFY statusChanged)
    Q_PROPERTY(int total READ total NOTIFY statusChanged)
    Q_PROPERTY(int cached READ cached NOTIFY statusChanged)
    Q_PROPERTY(int missing READ missing NOTIFY statusChanged)
    Q_PROPERTY(int managed READ managed NOTIFY statusChanged)
    Q_PROPERTY(bool applied READ applied NOTIFY statusChanged)
    Q_PROPERTY(bool interrupted READ interrupted NOTIFY statusChanged)
    Q_PROPERTY(QVariantList previews READ previews NOTIFY statusChanged)
    Q_PROPERTY(bool busy READ busy NOTIFY busyChanged)
    Q_PROPERTY(bool generating READ generating NOTIFY busyChanged)
    Q_PROPERTY(int progressDone READ progressDone NOTIFY progressChanged)
    Q_PROPERTY(int progressTotal READ progressTotal NOTIFY progressChanged)
    Q_PROPERTY(QString batchText READ batchText NOTIFY progressChanged)
    Q_PROPERTY(QString error READ error NOTIFY messageChanged)
    Q_PROPERTY(QString notice READ notice NOTIFY messageChanged)

    Q_PROPERTY(QVariantList libraryThemes READ libraryThemes NOTIFY statusChanged)
    Q_PROPERTY(QVariantList libraryIcons READ libraryIcons NOTIFY statusChanged)
    Q_PROPERTY(QString selectedTheme READ selectedTheme NOTIFY statusChanged)
    Q_PROPERTY(QString selectedThemeName READ selectedThemeName NOTIFY statusChanged)
    Q_PROPERTY(QString selectedCacheKey READ selectedCacheKey NOTIFY statusChanged)
    Q_PROPERTY(bool selectedCurrent READ selectedCurrent NOTIFY statusChanged)
    Q_PROPERTY(int selectedCached READ selectedCached NOTIFY statusChanged)
    Q_PROPERTY(int selectedMissing READ selectedMissing NOTIFY statusChanged)
    Q_PROPERTY(QString canvasBackground READ canvasBackground NOTIFY statusChanged)
    Q_PROPERTY(QString canvasAccent READ canvasAccent NOTIFY statusChanged)
    Q_PROPERTY(QString providerChoice READ providerChoice NOTIFY statusChanged)

public:
    explicit Backend(const themify::Paths &paths, QObject *parent = nullptr);
    ~Backend() override;

    bool ready() const { return m_ready; }
    QString themeName() const { return m_status.theme.slug; }
    QString cacheKey() const { return m_status.theme.cacheKey; }
    QString provider() const { return m_status.provider.name; }
    QString providerError() const { return m_status.provider.error; }
    int total() const { return m_status.total(); }
    int cached() const { return m_status.cached(); }
    int missing() const { return m_status.pending.size(); }
    int managed() const { return m_status.managed; }
    bool applied() const { return m_status.applied(); }
    bool interrupted() const { return m_status.interruptedJob; }
    QVariantList previews() const { return m_previews; }
    bool busy() const { return m_generator.running() || m_activation.isRunning(); }
    bool generating() const { return m_generator.running(); }
    int progressDone() const { return m_progressDone; }
    int progressTotal() const { return m_progressTotal; }
    QString batchText() const { return m_batchText; }
    QString error() const { return m_error; }
    QString notice() const { return m_notice; }

    QVariantList libraryThemes() const { return m_library.themes; }
    QVariantList libraryIcons() const { return m_library.icons; }
    QString selectedTheme() const { return m_library.selected.slug; }
    QString selectedThemeName() const { return themify::themeTitle(selectedTheme()); }
    QString selectedCacheKey() const { return m_library.selected.cacheKey; }
    bool selectedCurrent() const { return selectedCacheKey() == cacheKey(); }
    int selectedCached() const { return m_library.cached; }
    int selectedMissing() const { return m_library.apps.size() - m_library.cached; }
    QString canvasBackground() const { return themify::paletteColor(m_library.selected, "background", "#202020"); }
    QString canvasAccent() const { return themify::paletteColor(m_library.selected, "accent", "#aaaaaa"); }
    QString providerChoice() const { return themify::providerChoice(m_paths); }
    Q_INVOKABLE void selectTheme(const QString &slug);
    Q_INVOKABLE void setProviderChoice(const QString &choice);
    Q_INVOKABLE void generateSelected(const QString &confirmedKey, const QString &id, bool applyAfter);
    Q_INVOKABLE void refresh();
    // confirmedCacheKey is the theme the confirmation showed. If the desktop
    // has changed theme since, nothing is sent or applied and the user is
    // asked to look again.
    Q_INVOKABLE void generate(const QString &confirmedCacheKey, bool applyAfter);
    Q_INVOKABLE void applyCached(const QString &confirmedCacheKey);
    Q_INVOKABLE void restore();
    Q_INVOKABLE void stop();

    // A theme hook, or a second launch, asking the open window to confirm.
    void requestConfirmation(const QString &requestedTheme) { emit confirmationRequested(requestedTheme); }
    themify::Generator &generator() { return m_generator; }

signals:
    void statusChanged();
    void busyChanged();
    void progressChanged();
    void messageChanged();
    void confirmationRequested(const QString &requestedTheme);

private:
    void setMessage(const QString &error, const QString &notice = {});
    void generationFinished(const themify::Generator::Summary &summary);
    void activationFinished();
    void activate(bool restoring, const QString &cacheKey);
    bool confirmCurrentTheme(const QString &confirmedCacheKey);

    themify::Paths m_paths;
    themify::Status m_status;
    themify::Generator m_generator;
    QFutureWatcher<themify::LibraryScan> m_scan;
    themify::LibraryScan m_library;
    QString m_selectedSlug;
    QFutureWatcher<themify::ActivationResult> m_activation;
    QVariantList m_previews;
    QString m_error, m_notice, m_batchText;
    int m_progressDone = 0, m_progressTotal = 0;
    bool m_ready = false;
    bool m_rescan = false;
    bool m_applyAfter = false;
    bool m_restoring = false;
};
