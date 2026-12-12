import QtQuick
import Quickshell
import Quickshell.Io
import qs.Commons
import qs.Commons as Commons
import qs.Ui
import "OptimizerModel.js" as OptimizerModel
import "ShaderModel.js" as ShaderModel

Panel {
  id: root
  moduleName: "omarchyutils.game-center"
  ipcTarget: "omarchyutils.game-center"
  manageIpc: false

  property int section: 0
  property var optimizer: OptimizerModel.empty()
  property var shaders: ShaderModel.empty()
  property real clock: Date.now() / 1000
  property string optimizerError: ""
  property string shaderError: ""
  property var optimizerPending: []
  property int shaderPending: -1
  readonly property bool optimizerLive: OptimizerModel.isLive(optimizer, clock)
  readonly property bool shadersLive: ShaderModel.isLive(shaders, clock)
  readonly property bool shaderBusy: shadersLive && (shaders.worker_count > 0 || shaders.game_compilation.some(function(g) { return g.state === "compiling" }))
  readonly property bool active: (optimizerLive && optimizer.active) || shaderBusy
  readonly property string statusKey: !optimizerLive && !shadersLive ? "status.offline"
    : !optimizerLive || !shadersLive || optimizerError !== "" || shaderError !== "" || optimizer.errors.length > 0 || shaders.errors.length > 0 ? "status.attention"
    : optimizer.active ? "status.optimizing" : shaderBusy ? "status.compiling" : "status.ready"
  readonly property string runtimeDirectory: Quickshell.env("XDG_RUNTIME_DIR") || ("/run/user/" + Quickshell.env("UID"))

  implicitWidth: button.implicitWidth
  implicitHeight: button.implicitHeight

  function setSection(name) {
    var next = OptimizerModel.sectionIndex(name)
    if (next >= 0) section = next
  }
  function optimizerCommand(kind, command) {
    var queue = optimizerPending.filter(function(p) { return p.kind !== kind })
    queue.push({kind: kind, command: command})
    optimizerPending = queue
    optimizerError = ""
    if (!optimizerAction.running) launchOptimizer()
  }
  function setMode(mode) {
    if (["auto", "on", "off"].indexOf(mode) >= 0) optimizerCommand("mode", ["game-mode", mode])
  }
  function setBudget(value) {
    var budget = Math.max(100, Math.min(2000, Math.round(Number(value) / 100) * 100))
    if (isFinite(budget)) optimizerCommand("budget", ["game-mode", "set-budget", String(budget)])
  }
  function launchOptimizer() {
    if (!optimizerPending.length) return
    var queue = optimizerPending.slice()
    optimizerAction.command = queue.shift().command
    optimizerPending = queue
    optimizerAction.running = true
  }
  function setShaderLimit(value) {
    var limit = Math.max(25, Math.min(400, Math.round(Number(value) / 25) * 25))
    if (!isFinite(limit)) return
    shaderPending = limit
    shaderError = ""
    if (!shaderAction.running) launchShader()
  }
  function launchShader() {
    if (shaderPending < 0) return
    shaderAction.command = ["shader-watcher", "set-limit", String(shaderPending)]
    shaderPending = -1
    shaderAction.running = true
  }

  Commons.Translations { id: strings; directory: Qt.resolvedUrl("i18n") }
  ShellIpc {
    target: "omarchyutils.game-center"
    function open(): void { root.open() }
    function close(): void { root.close() }
    function show(): void { root.open() }
    function hide(): void { root.close() }
    function toggle(): void { root.toggle() }
    function setSection(section: string): void { root.setSection(section) }
    function openSection(section: string): void { root.setSection(section); root.open() }
  }
  FileView {
    id: optimizerFile
    path: root.runtimeDirectory + "/game-mode/status.json"
    watchChanges: true
    printErrors: false
    onLoaded: root.optimizer = OptimizerModel.parse(text())
    onLoadFailed: root.optimizer = OptimizerModel.empty()
    onFileChanged: reload()
  }
  FileView {
    id: shaderFile
    path: root.runtimeDirectory + "/shader-watcher/status.json"
    watchChanges: true
    printErrors: false
    onLoaded: root.shaders = ShaderModel.parse(text())
    onLoadFailed: root.shaders = ShaderModel.empty()
    onFileChanged: reload()
  }
  Timer {
    interval: 5000
    running: true
    repeat: true
    triggeredOnStart: true
    onTriggered: { root.clock = Date.now() / 1000; optimizerFile.reload(); shaderFile.reload() }
  }
  Process {
    id: optimizerAction
    onExited: function(code) {
      if (code !== 0) root.optimizerError = strings.t("action.failed")
      optimizerFile.reload()
      if (root.optimizerPending.length) root.launchOptimizer()
    }
  }
  Process {
    id: shaderAction
    onExited: function(code) {
      if (code !== 0) root.shaderError = strings.t("action.failed")
      shaderFile.reload()
      if (root.shaderPending >= 0) root.launchShader()
    }
  }
  BarIconButton {
    id: button
    anchors.fill: parent
    bar: root.bar
    text: "\uf11b"
    slotSize: Style.bar.statusSlot
    active: root.active
    useActiveColor: true
    activeColor: Commons.Color.accent
    tooltipText: OptimizerModel.escapeMarkup(strings.t("title") + " · " + strings.t(root.statusKey))
    onPressed: root.toggle()
    Rectangle {
      visible: root.active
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
    content: CenterPanel {
      optimizer: root.optimizer
      shaders: root.shaders
      optimizerLive: root.optimizerLive
      shadersLive: root.shadersLive
      optimizerError: root.optimizerError
      shaderError: root.shaderError
      savingOptimizer: optimizerAction.running || root.optimizerPending.length > 0
      savingShaders: shaderAction.running
      section: root.section
      onSectionRequested: function(section) { root.section = section }
      onModeRequested: function(mode) { root.setMode(mode) }
      onBudgetRequested: function(value) { root.setBudget(value) }
      onShaderLimitRequested: function(value) { root.setShaderLimit(value) }
      onCloseRequested: root.close()
    }
  }
}
