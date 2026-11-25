#pragma once

#include <QStringList>

#include "core.h"

// The commands that need no display. Returns the process exit status, or -1
// when the arguments name no headless command.
bool isHeadlessCommand(const QStringList &arguments);
int runCli(const QStringList &arguments, const themify::Paths &paths);
