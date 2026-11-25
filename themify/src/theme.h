// Theme watching follows Omacut (MIT, David Heinemeier Hansson), extended with
// the theme's name and its background and text colors.
#pragma once

#include <QFileSystemWatcher>
#include <QObject>
#include <QProcess>
#include <QTimer>

class Theme : public QObject {
    Q_OBJECT
    Q_PROPERTY(QString name READ name NOTIFY changed)
    Q_PROPERTY(QString accent READ accent NOTIFY changed)
    Q_PROPERTY(QString accentForeground READ accentForeground NOTIFY changed)
    Q_PROPERTY(QString background READ background NOTIFY changed)
    Q_PROPERTY(QString surface READ surface NOTIFY changed)
    Q_PROPERTY(QString foreground READ foreground NOTIFY changed)
    Q_PROPERTY(QString dimForeground READ dimForeground NOTIFY changed)
    Q_PROPERTY(QString danger READ danger NOTIFY changed)
    Q_PROPERTY(bool dark READ dark NOTIFY changed)
    Q_PROPERTY(int radius READ radius NOTIFY changed)

public:
    explicit Theme(const QString &currentDirectory = {}, QObject *parent = nullptr, const QString &hyprctl = {});
    ~Theme() override;

    QString name() const { return m_name; }
    QString accent() const { return m_accent; }
    QString accentForeground() const;
    QString background() const { return m_background; }
    QString surface() const { return m_surface; }
    QString foreground() const { return m_foreground; }
    QString dimForeground() const { return m_dimForeground; }
    QString danger() const { return m_danger; }
    bool dark() const;
    int radius() const { return m_radius; }

    static QString readColor(const QString &path, const QString &key, const QString &fallback);
    static QString readAccent(const QString &path) { return readColor(path, "accent", "#FFD60A"); }

signals:
    void changed();

private:
    void reload();
    void refreshRounding();

    QString m_directory;
    QString m_name;
    QString m_accent = "#FFD60A";
    QString m_background = "#0e0e10";
    QString m_surface = "#1a1a1e";
    QString m_foreground = "#e6e6e6";
    QString m_dimForeground = "#8a8a92";
    QString m_danger = "#ff6b6b";
    QByteArray m_signature;
    QFileSystemWatcher m_watcher;
    QTimer m_debounce;
    QString m_hyprctl;
    int m_radius = 0;
    QProcess m_roundingProcess;
    QTimer m_roundingPoll, m_roundingTimeout;
};
