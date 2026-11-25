import QtQuick

// Declaring the dock's app menu gives this plugin the supported application
// library API. This entry also supports opening Apps through shell summon.
AppGrid {
  property var shell: null
  property var service: null
  appLibrary: shell ? shell.appLibrary : null
  dock: service
  onOpenedChanged: if (!opened && shell) shell.hide("omarchyutils.dock")
}
