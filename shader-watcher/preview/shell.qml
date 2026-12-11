import QtQuick
import Quickshell
import qs.Commons as Commons
import "Applet" as Applet

ShellRoot {
  FloatingWindow {
    id: window
    visible: true
    implicitWidth: 428
    implicitHeight: workshop.implicitHeight + 40
    color: Commons.Color.popups.background
    title: "Shader workshop preview"
    Rectangle {
      id: canvas
      anchors.fill: parent
      color: Commons.Color.popups.background
      Applet.Workshop {
        id: workshop
        x: 20
        y: 20
        width: parent.width - 40
        live: true
        snapshot: ({
          version: 1, running: true, updated_at: Date.now() / 1000, limit_percent: 100,
          cpu_percent: 96, worker_count: 4, enforced: true, errors: [],
          games: [
            { appid: "100", name: "THE FINALS", state: "processing", percent: 43, completed: 198734, total: 230334, workers: 3 },
            { appid: "101", name: "No Man’s Sky", state: "processing", percent: 78, completed: 44108, total: 56548, workers: 1 },
            { appid: "102", name: "Hollow Knight: Silksong", state: "available", percent: null, completed: 0, total: 0, workers: 0 }
          ]
        })
        onLimitRequested: function(value) { var next = Object.assign({}, snapshot); next.limit_percent = value; snapshot = next }
      }
    }
    Timer {
      interval: 1800
      running: true
      onTriggered: canvas.grabToImage(function(result) {
        var path = Quickshell.env("SHADER_PREVIEW_OUTPUT") || "/tmp/shader-workshop-preview.png"
        console.log("PREVIEW_SAVED", result.saveToFile(path), path)
        Qt.quit()
      })
    }
    Timer {
      interval: 100
      running: true
      onTriggered: {
        var mode = Quickshell.env("SHADER_PREVIEW_MODE")
        if (mode === "ingame") {
          workshop.snapshot = Object.assign({}, workshop.snapshot, {worker_count: 0, cpu_percent: 0, games: [], game_compilation: [{appid: "2357570",name:"Overwatch",renderer:"DXVK",state:"compiling",active_threads:13,compiler_threads:13,cpu_percent:980,percent:null,throttled:false}]})
        } else if (mode === "offline") {
          workshop.live = false
          workshop.snapshot = Object.assign({}, workshop.snapshot, {errors: ["CPU limit could not be released: session bus unavailable."]})
        } else if (mode === "waiting") {
          workshop.snapshot = Object.assign({}, workshop.snapshot, {worker_count: 0, cpu_percent: 0, games: [{appid: "103", name: "A game waiting for shader data", state: "downloading", percent: null, completed: 0, total: 0, workers: 0}]})
        }
      }
    }
  }
}
