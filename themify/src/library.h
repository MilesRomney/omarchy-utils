#pragma once
#include "core.h"
#include <QVariantList>

namespace themify {
QString themeTitle(const QString &slug);
ThemeInfo namedTheme(const Paths &paths, const QString &slug);
QString paletteColor(const ThemeInfo &theme, const QString &key, const QString &fallback);
QList<ThemeInfo> availableThemes(const Paths &paths);
QList<App> libraryApps(const Paths &paths, const ThemeInfo &theme);
QList<App> missingApps(const Paths &paths, const ThemeInfo &theme, const QList<App> &apps,
                       bool onePerArtwork = false);
// No AI and no launcher changes. Seeds missing artwork from a matching palette,
// binding portable desktop IDs to this machine's original-icon fingerprints.
bool importBootstrap(const Paths &paths, const ThemeInfo &theme, int *imported, QString *error);
bool exportBootstrap(const Paths &paths, const ThemeInfo &theme, const QString &destination, QString *error);
struct LibraryScan {
    Status status;
    ThemeInfo selected;
    QList<App> apps;
    QVariantList themes, icons;
    int cached = 0;
};
LibraryScan scanLibrary(const Paths &paths, const QString &selectedSlug);
}
