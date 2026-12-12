import QtQuick
import Quickshell
import qs.Commons as Commons
import "Applet" as Applet

ShellRoot {
  FloatingWindow {
    id: window
    visible: true
    implicitWidth: Quickshell.env("GAME_MODE_PREVIEW_SMALL") ? 396 : 460
    implicitHeight: Quickshell.env("GAME_MODE_PREVIEW_SMALL") ? 460 : panel.implicitHeight + 40
    color: Commons.Color.popups.background
    title: "Game mode preview"
    Rectangle {
      id: canvas
      anchors.fill: parent
      color: Commons.Color.popups.background
      Applet.GamePanel {
        id: panel
        x: 20
        y: 20
        width: parent.width - 40
        height: Math.min(implicitHeight, parent.height - 40)
        live: true
        snapshot: ({
          version: 1, running: true, updated_at: Date.now() / 1000, mode: "auto", active: true,
          budget_percent: 400, protected_count: 18, errors: [], summary: "",
          games: [{appid: "2357570", name: "Overwatch"}],
          workloads: [
            {id: "sample-foundry.scope", label: "Chief Foundry", kind: "unit", cpu_percent: 68, limit_percent: 100},
            {id: "sample-zen.scope", label: "Zen Browser", kind: "unit", cpu_percent: 40, limit_percent: 100},
            {id: "sample-build", label: "CI build · browser assets", kind: "container", cpu_percent: 92, limit_percent: 100},
            {id: "sample-index.service", label: "File search indexer", kind: "unit", cpu_percent: 12, limit_percent: 100}
          ]
        })
        onBudgetRequested: function(value) { snapshot = Object.assign({}, snapshot, {budget_percent: value}) }
        onModeRequested: function(value) { snapshot = Object.assign({}, snapshot, {mode: value, active: value !== "off"}) }
      }
    }
    function findNamed(item, name) {
      if (item.objectName === name) return item
      var children = item.children || []
      for (var i = 0; i < children.length; i++) { var found = findNamed(children[i], name); if (found) return found }
      return null
    }
    Timer {
      interval: 120
      running: true
      onTriggered: {
        var mode = Quickshell.env("GAME_MODE_PREVIEW_MODE")
        if (mode === "offline") {
          panel.live = false
          panel.snapshot = Object.assign({}, panel.snapshot, {errors:["Could not restore the previous background CPU limits: session bus unavailable."]})
        } else if (mode === "idle") {
          panel.snapshot = Object.assign({}, panel.snapshot, {active: false, games: [], workloads: []})
        } else if (mode === "many") {
          var work = []
          for (var i = 0; i < 128; i++) work.push({id: "sample-" + i, label: "Background build " + (i + 1), kind:"container",cpu_percent:4,limit_percent:8})
          panel.snapshot = Object.assign({}, panel.snapshot, {workloads:work,errors:["A sample restore diagnostic that must stay inside the panel."]})
        }
      }
    }
    Timer {
      interval: 1300
      running: true
      onTriggered: {
        var viewport = window.findNamed(panel, "gameModeViewport")
        if (Quickshell.env("GAME_MODE_PREVIEW_BOTTOM")) viewport.contentY = Math.max(0, viewport.contentHeight - viewport.height)
        console.log("VIEWPORT", viewport.width, viewport.height, viewport.contentHeight, viewport.clip, viewport.contentY)
      }
    }
    Timer {
      interval: 1800
      running: true
      onTriggered: canvas.grabToImage(function(result) {
        var path = Quickshell.env("GAME_MODE_PREVIEW_OUTPUT") || "/tmp/game-mode-preview.png"
        console.log("PREVIEW_SAVED", result.saveToFile(path), path)
        Qt.quit()
      })
    }
  }
}
