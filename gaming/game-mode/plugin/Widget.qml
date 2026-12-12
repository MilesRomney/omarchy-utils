import QtQuick
import Quickshell
import Quickshell.Io
import qs.Commons
import qs.Commons as Commons
import qs.Ui
import "Model.js" as Model

Panel {
  id: root
  moduleName: "omarchyutils.game-mode"
  ipcTarget: "omarchyutils.game-mode"

  property var snapshot: Model.empty()
  property real clock: Date.now() / 1000
  property string actionError: ""
  property var pending: []
  readonly property bool live: Model.isLive(snapshot, clock)
  readonly property string runtimeDirectory: Quickshell.env("XDG_RUNTIME_DIR")
    || ("/run/user/" + Quickshell.env("UID"))

  implicitWidth: button.implicitWidth
  implicitHeight: button.implicitHeight

  Commons.Translations { id: strings; directory: Qt.resolvedUrl("i18n") }

  function enqueue(kind, values) {
    var queue = pending.filter(function(p) { return p.kind !== kind })
    queue.push({kind: kind, values: values})
    pending = queue
    actionError = ""
    if (!action.running) launchNext()
  }
  function setMode(mode) {
    if (["auto", "on", "off"].indexOf(mode) < 0) return
    enqueue("mode", ["game-mode", mode])
  }
  function setBudget(value) {
    var budget = Math.max(100, Math.min(2000, Math.round(Number(value) / 100) * 100))
    if (isFinite(budget)) enqueue("budget", ["game-mode", "set-budget", String(budget)])
  }
  function launchNext() {
    if (!pending.length) return
    var queue = pending.slice()
    action.command = queue.shift().values
    pending = queue
    action.running = true
  }

  FileView {
    id: statusFile
    path: root.runtimeDirectory + "/game-mode/status.json"
    watchChanges: true
    printErrors: false
    onLoaded: root.snapshot = Model.parse(text())
    onLoadFailed: root.snapshot = Model.empty()
    onFileChanged: reload()
  }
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
      if (root.pending.length) root.launchNext()
    }
  }

  BarIconButton {
    id: button
    anchors.fill: parent
    bar: root.bar
    text: "\uf11b"
    slotSize: Style.bar.statusSlot
    active: root.live && root.snapshot.active
    useActiveColor: true
    activeColor: Commons.Color.accent
    tooltipText: Model.escapeMarkup(!root.live ? strings.t("tooltip.offline")
      : root.snapshot.active ? strings.t("tooltip.active").arg(Commons.I18n.formatNumber(root.snapshot.workloads.length)).arg(Commons.I18n.formatNumber(root.snapshot.budget_percent))
      : strings.t("tooltip.idle").arg(strings.t("mode." + root.snapshot.mode)))
    onPressed: root.toggle()
    Rectangle {
      visible: root.live && root.snapshot.active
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
    contentWidth: panel.fittedContentWidth(Style.space(420))
    contentHeight: panel.fittedContentHeight(panel.loadedContentHeight)
    content: GamePanel {
      snapshot: root.snapshot
      live: root.live
      saving: action.running || root.pending.length > 0
      actionError: root.actionError
      onModeRequested: function(mode) { root.setMode(mode) }
      onBudgetRequested: function(value) { root.setBudget(value) }
      onCloseRequested: root.close()
    }
  }
}
