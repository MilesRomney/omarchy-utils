import QtQuick
import Quickshell
import Quickshell.Io
import qs.Commons
import qs.Commons as Commons
import qs.Ui
import "Model.js" as Model

Panel {
  id: root
  moduleName: "omarchyutils.shader-watcher"
  ipcTarget: "omarchyutils.shader-watcher"

  property var snapshot: Model.empty()
  property real clock: Date.now() / 1000
  property string actionError: ""
  property int requestedLimit: -1
  readonly property bool gameCompiling: (snapshot.game_compilation || []).some(function(g) { return g.state === "compiling" })
  readonly property bool live: Model.isLive(snapshot, clock)
  readonly property string runtimeDirectory: Quickshell.env("XDG_RUNTIME_DIR")
    || ("/run/user/" + Quickshell.env("UID"))
  readonly property string statePath: runtimeDirectory + "/shader-watcher/status.json"

  implicitWidth: button.implicitWidth
  implicitHeight: button.implicitHeight

  Commons.Translations { id: strings; directory: Qt.resolvedUrl("i18n") }

  function setLimit(value) {
    var limit = Math.max(25, Math.min(400, Math.round(Number(value) / 25) * 25))
    if (!isFinite(limit)) return
    requestedLimit = limit
    actionError = ""
    if (!action.running) launchLimit()
  }

  function launchLimit() {
    if (requestedLimit < 0) return
    action.command = ["shader-watcher", "set-limit", String(requestedLimit)]
    requestedLimit = -1
    action.running = true
  }

  FileView {
    id: statusFile
    path: root.statePath
    watchChanges: true
    printErrors: false
    onLoaded: root.snapshot = Model.parse(text())
    onLoadFailed: root.snapshot = Model.empty()
    onFileChanged: reload()
  }

  // FileView cannot watch a not-yet-created file on every Qt version. This
  // low-frequency fallback also notices stale daemon state after a crash.
  Timer {
    interval: 5000
    running: true
    repeat: true
    triggeredOnStart: true
    onTriggered: { root.clock = Date.now() / 1000; statusFile.reload() }
  }

  Process {
    id: action
    onExited: function(code) {
      if (code !== 0) root.actionError = strings.t("action.failed")
      statusFile.reload()
      if (root.requestedLimit >= 0) root.launchLimit()
    }
  }

  BarIconButton {
    id: button
    anchors.fill: parent
    bar: root.bar
    text: "\uf1b2"
    slotSize: Style.bar.statusSlot
    active: root.live && (root.snapshot.worker_count > 0 || root.gameCompiling)
    useActiveColor: true
    activeColor: Commons.Color.accent
    tooltipText: Model.escapeMarkup(root.live && root.gameCompiling && root.snapshot.worker_count === 0 ? "In-game DXVK compilation detected · game uncapped" : root.live && root.snapshot.worker_count > 0
      ? strings.t("tooltip.active").arg(Commons.I18n.formatNumber(root.snapshot.worker_count)).arg(Commons.I18n.formatNumber(root.snapshot.limit_percent))
      : strings.t("tooltip").arg(Commons.I18n.formatNumber(root.snapshot.limit_percent)))
    onPressed: root.toggle()

    Rectangle {
      visible: root.live && (root.snapshot.worker_count > 0 || root.gameCompiling)
      width: Math.max(3, Style.space(3))
      height: width
      radius: width / 2
      color: Commons.Color.accent
      anchors.bottom: parent.bottom
      anchors.horizontalCenter: parent.horizontalCenter
      anchors.bottomMargin: Style.space(3)
    }
  }

  KeyboardPanel {
    id: panel
    anchorItem: button
    owner: root
    bar: root.bar
    open: root.opened
    focusTarget: panel.loadedContent
    contentWidth: panel.fittedContentWidth(Style.space(388))
    contentHeight: panel.fittedContentHeight(panel.loadedContentHeight)
    content: Workshop {
      snapshot: root.snapshot
      live: root.live
      actionError: root.actionError
      saving: action.running
      onLimitRequested: function(value) { root.setLimit(value) }
      onCloseRequested: root.close()
    }
  }
}
