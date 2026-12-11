import QtQuick
import QtQuick.Layouts
import QtQuick.Controls as Controls
import qs.Commons
import qs.Commons as Commons
import qs.Ui

PanelKeyCatcher {
  id: root
  property var snapshot: ({ limit_percent: 100, cpu_percent: 0, worker_count: 0, games: [], errors: [], enforced: false })
  property bool live: false
  property bool saving: false
  property string actionError: ""
  property int previewLimit: -1
  readonly property int shownLimit: previewLimit >= 0 ? previewLimit : snapshot.limit_percent
  readonly property color foreground: Commons.Color.popups.text
  readonly property color secondary: Qt.alpha(foreground, 0.65)
  readonly property color faint: Qt.alpha(foreground, 0.12)
  readonly property color accent: Commons.Color.accent
  readonly property var gameRows: live ? snapshot.games : []
  readonly property bool gameCompiling: (snapshot.game_compilation || []).some(function(g) { return g.state === "compiling" })
  readonly property string warning: actionError || (snapshot.errors.length ? snapshot.errors[0] : "")
  signal limitRequested(int value)

  implicitWidth: Style.space(388)
  implicitHeight: content.implicitHeight
  LayoutMirroring.enabled: Commons.I18n.rightToLeft
  LayoutMirroring.childrenInherit: true

  Commons.Translations { id: strings; directory: Qt.resolvedUrl("i18n") }

  function number(value, decimals) { return Commons.I18n.formatNumber(Number(value) || 0, decimals || 0) }
  function changeLimit(value) {
    var next = Math.max(25, Math.min(400, Math.round(value / 25) * 25))
    previewLimit = next
    root.limitRequested(next)
    pendingReset.restart()
  }
  function gameStatus(state) {
    if (state === "processing" || state === "compiling" || state === "active") return strings.t("state.processing")
    if (state === "queued" || state === "waiting") return strings.t("state.queued")
    if (state === "downloading") return strings.t("state.downloading")
    if (state === "available") return strings.t("state.available")
    if (state === "download-stopped") return strings.t("state.downloadStopped")
    if (state === "complete" || state === "completed") return strings.t("state.complete")
    if (state === "interrupted" || state === "failed" || state === "killed") return strings.t("state.interrupted")
    if (state === "stopped") return strings.t("state.stopped")
    if (state === "idle") return strings.t("state.idle")
    return strings.t("state.unknown")
  }

  onMoveRequested: function(dx, dy) { root.changeLimit(root.shownLimit + (dx || -dy) * 25) }
  onTextKey: function(text) {
    if (text === "+" || text === "=") root.changeLimit(root.shownLimit + 25)
    else if (text === "-") root.changeLimit(root.shownLimit - 25)
  }
  onSnapshotChanged: if (snapshot.limit_percent === previewLimit) previewLimit = -1

  Timer { id: pendingReset; interval: 4000; onTriggered: root.previewLimit = -1 }

  // KeyboardPanel gives this item the space left inside its padding and
  // border. Keep the natural height independent of that constraint so the
  // card can grow on tall screens and scroll, rather than overflow, on small
  // ones or when diagnostic text adds another section.
  Flickable {
    id: viewport
    objectName: "workshopViewport"
    anchors.fill: parent
    contentWidth: width
    contentHeight: content.implicitHeight
    clip: true
    boundsBehavior: Flickable.StopAtBounds
    interactive: contentHeight > height

    Controls.ScrollBar.vertical: Controls.ScrollBar {
      policy: Controls.ScrollBar.AsNeeded
      visible: viewport.contentHeight > viewport.height + 0.5
      contentItem: Rectangle {
        implicitWidth: Style.space(3)
        radius: Math.min(Style.space(2), Style.cornerRadius)
        color: Qt.alpha(root.foreground, 0.45)
      }
      background: Item {}
    }

  Column {
    id: content
    // Reserve the scrollbar gutter even before it appears so long labels
    // never sit underneath its handle or cause a reflow while scrolling.
    width: parent.width - Style.space(8)
    spacing: Style.space(16)

    Column {
      width: parent.width
      spacing: Style.space(5)
      Caption { text: strings.t("subtitle"); color: root.accent; font.letterSpacing: 1.2 }
      RowLayout {
        width: parent.width
        spacing: Style.space(10)
        Label {
          text: strings.t("title")
          font.pixelSize: Style.font.heading
          font.weight: Font.DemiBold
          Layout.fillWidth: true
        }
        Rectangle {
          width: Style.space(7)
          height: width
          radius: width / 2
          color: !root.live ? root.secondary : root.snapshot.worker_count > 0 ? root.accent : Qt.alpha(root.accent, 0.45)
        }
      }
      Label {
        text: !root.live ? strings.t("status.offline")
          : root.snapshot.worker_count > 0 ? strings.t(root.snapshot.enforced ? "status.active" : "status.unenforced")
          : root.gameCompiling ? "In-game shader compilation detected (unthrottled)" : strings.t("status.idle")
        color: root.secondary
        font.pixelSize: Style.font.bodySmall
      }
    }

    Divider {}

    Column {
      width: parent.width
      spacing: Style.space(8)
      Caption { text: strings.t("budget") }
      RowLayout {
        width: parent.width
        spacing: Style.space(10)
        Row {
          spacing: Style.space(3)
          Label { text: root.number(root.shownLimit); color: root.accent; font.pixelSize: Style.font.displayLarge; font.weight: Font.DemiBold }
          Label { text: "%"; color: root.secondary; font.pixelSize: Style.font.subtitle; anchors.baseline: parent.children[0].baseline }
        }
        Item { Layout.fillWidth: true }
        Column {
          width: Math.max(cpuCount.implicitWidth, cpuUsage.implicitWidth)
          spacing: Style.space(4)
          Label {
            id: cpuCount
            text: strings.tn("budget.cpus", root.shownLimit / 100).arg(root.number(root.shownLimit / 100, root.shownLimit % 100 ? 2 : 0))
            horizontalAlignment: Text.AlignRight
            width: parent.width
            font.pixelSize: Style.font.bodySmall
          }
          Label {
            id: cpuUsage
            text: root.live ? strings.t("usage").arg(root.number(root.snapshot.cpu_percent, 0)) : "—"
            horizontalAlignment: Text.AlignRight
            width: parent.width
            font.pixelSize: Style.font.bodySmall
            color: root.secondary
          }
        }
      }
      PanelSlider {
        id: slider
        objectName: "budgetSlider"
        width: parent.width
        minimum: 25
        maximum: 400
        step: 25
        integer: true
        value: root.shownLimit
        fillColor: root.accent
        knobColor: root.accent
        trackColor: root.faint
        onMoved: function(value) { root.previewLimit = Math.round(value / 25) * 25 }
        onReleased: function(value) { root.changeLimit(value) }
        Accessible.name: strings.t("budget")
        Accessible.role: Accessible.Slider
      }
      Row {
        width: parent.width
        spacing: Style.space(5)
        Repeater {
          model: [25, 50, 100, 200, 400]
          Button {
            required property int modelData
            width: (parent.width - parent.spacing * 4) / 5
            text: root.number(modelData) + "%"
            fontSize: Style.font.bodySmall
            horizontalPadding: 0
            foreground: root.foreground
            accent: root.accent
            selected: root.shownLimit === modelData
            bordered: true
            focusable: true
            onClicked: root.changeLimit(modelData)
          }
        }
      }
      RowLayout {
        width: parent.width
        Caption { text: strings.t("budget.quiet"); color: root.secondary }
        Item { Layout.fillWidth: true }
        Caption { text: strings.t("budget.faster"); color: root.secondary }
      }
      Label {
        text: root.saving ? strings.t("action.saving") : strings.t("budget.hint")
        width: parent.width
        wrapMode: Text.WordWrap
        font.pixelSize: Style.font.caption
        color: root.secondary
      }
    }

    Divider {}

    Column {
      width: parent.width
      spacing: Style.space(12)
      RowLayout {
        width: parent.width
        Caption { text: strings.t("jobs") }
        Item { Layout.fillWidth: true }
        Caption {
          text: root.gameRows.length > 0
            ? strings.tn("games", root.gameRows.length).arg(root.number(root.gameRows.length))
            : root.live ? "0" : "—"
          color: root.secondary
        }
      }

      Flickable {
        width: parent.width
        height: Math.min(games.implicitHeight, Style.space(248))
        visible: root.gameRows.length > 0
        contentWidth: width
        contentHeight: games.implicitHeight
        clip: true
        boundsBehavior: Flickable.StopAtBounds
        Column {
          id: games
          width: parent.width
          spacing: Style.space(18)
          Repeater {
            model: root.gameRows
            Column {
              id: game
              required property var modelData
              width: games.width
              spacing: Style.space(6)
              readonly property bool interrupted: ["interrupted", "failed", "killed"].indexOf(modelData.state) >= 0
              readonly property bool progressing: ["processing", "compiling", "active"].indexOf(modelData.state) >= 0
              readonly property color progressColor: interrupted ? Commons.Color.urgent : root.accent

              RowLayout {
                width: parent.width
                spacing: Style.space(10)
                Label {
                  text: game.modelData.name
                  elide: Text.ElideRight
                  font.pixelSize: Style.font.subtitle
                  font.weight: Font.DemiBold
                  Layout.fillWidth: true
                }
                Label {
                  text: game.modelData.percent === null ? "—" : root.number(game.modelData.percent) + "%"
                  color: game.progressColor
                  font.pixelSize: Style.font.subtitle
                  font.weight: Font.DemiBold
                }
              }
              Rectangle {
                width: parent.width
                height: Style.space(4)
                radius: Math.min(height / 2, Style.cornerRadius)
                color: root.faint
                clip: true
                Rectangle {
                  width: game.modelData.percent === null ? (game.progressing ? parent.width * 0.2 : 0) : parent.width * game.modelData.percent / 100
                  height: parent.height
                  radius: parent.radius
                  color: game.progressColor
                  opacity: game.modelData.percent === null ? 0.45 : 1
                  Behavior on width { NumberAnimation { duration: Style.duration(180); easing.type: Easing.OutCubic } }
                }
              }
              RowLayout {
                width: parent.width
                spacing: Style.space(8)
                Caption {
                  text: root.gameStatus(game.modelData.state)
                  color: game.interrupted ? Commons.Color.urgent : root.secondary
                  Layout.fillWidth: true
                  elide: Text.ElideRight
                }
                Caption {
                  text: strings.tn("workers", game.modelData.workers).arg(root.number(game.modelData.workers))
                  color: root.secondary
                }
              }
              Caption {
                width: parent.width
                text: game.modelData.total > 0
                  ? strings.t("pipelines").arg(root.number(game.modelData.completed)).arg(root.number(game.modelData.total))
                  : strings.t("starting")
                visible: game.progressing || game.modelData.total > 0
                color: root.secondary
                elide: Text.ElideRight
              }
            }
          }
        }
      }

      Column {
        visible: root.gameRows.length === 0
        width: parent.width
        spacing: Style.space(7)
        topPadding: Style.space(8)
        bottomPadding: Style.space(8)
        Label {
          text: strings.t(root.live ? "empty.title" : "offline.title")
          font.pixelSize: Style.font.subtitle
          font.weight: Font.DemiBold
        }
        Label {
          width: parent.width
          text: strings.t(root.live ? "empty.detail" : "offline.detail")
          font.pixelSize: Style.font.bodySmall
          wrapMode: Text.WordWrap
          color: root.secondary
        }
      }
    }

    Column {
      width: parent.width
      spacing: Style.space(10)
      visible: root.live && (root.snapshot.game_compilation || []).length > 0
      Caption { text: "IN-GAME COMPILATION"; color: root.accent }
      Repeater {
        model: root.live && root.snapshot.game_compilation ? root.snapshot.game_compilation : []
        Column {
          required property var modelData
          width: parent.width
          spacing: Style.space(5)
          Label { text: parent.modelData.name; width: parent.width; elide: Text.ElideRight; font.weight: Font.DemiBold }
          Label {
            width: parent.width; wrapMode: Text.WordWrap; font.pixelSize: Style.font.bodySmall
            text: parent.modelData.state === "compiling"
              ? "DXVK compiling · " + root.number(parent.modelData.active_threads) + " active threads · " + root.number(parent.modelData.cpu_percent) + "% CPU"
              : parent.modelData.state === "sampling" ? "Sampling DXVK compiler threads…" : "No supported compiler activity detected"
            color: parent.modelData.state === "compiling" ? root.accent : root.secondary
          }
          Label { text: "Completion unknown · observed only, never throttled"; width: parent.width; wrapMode: Text.WordWrap; font.pixelSize: Style.font.caption; color: root.secondary }
        }
      }
      Label { text: "Detects named DXVK shader threads in Steam game windows. Other engines may compile without exposing this signal."; width: parent.width; wrapMode: Text.WordWrap; font.pixelSize: Style.font.caption; color: root.secondary }
    }

    Column {
      visible: root.warning !== ""
      width: parent.width
      spacing: Style.space(5)
      Label { text: strings.t("error"); color: Commons.Color.urgent; font.pixelSize: Style.font.bodySmall; font.weight: Font.DemiBold }
      Label {
        width: parent.width
        text: root.warning
        color: root.secondary
        font.pixelSize: Style.font.caption
        wrapMode: Text.WrapAnywhere
        maximumLineCount: 4
        elide: Text.ElideRight
      }
    }

    Divider {}

    RowLayout {
      width: parent.width
      Caption { text: strings.t("footer"); color: root.secondary; Layout.fillWidth: true }
      Caption { text: strings.t("controls"); color: root.secondary; font.pixelSize: Style.font.caption - 1 }
    }
  }

  }

  component Label: Text {
    textFormat: Text.PlainText
    color: root.foreground
    font.family: Style.font.family
    font.pixelSize: Style.font.body
    renderType: Text.NativeRendering
  }
  component Caption: Label { font.pixelSize: Style.font.caption }
  component Divider: Rectangle { width: content.width; height: 1; color: root.faint }
}
