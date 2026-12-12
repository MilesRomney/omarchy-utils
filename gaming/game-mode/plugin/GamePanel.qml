import QtQuick
import QtQuick.Layouts
import QtQuick.Controls as Controls
import qs.Commons
import qs.Commons as Commons
import qs.Ui
import "Model.js" as Model

PanelKeyCatcher {
  id: root
  property var snapshot: Model.empty()
  property bool live: false
  property bool saving: false
  property string actionError: ""
  property int previewBudget: -1
  property string previewMode: ""
  readonly property int shownBudget: previewBudget >= 0 ? previewBudget : snapshot.budget_percent
  readonly property string shownMode: previewMode !== "" ? previewMode : snapshot.mode
  readonly property color foreground: Commons.Color.popups.text
  readonly property color secondary: Qt.alpha(foreground, 0.65)
  readonly property color faint: Qt.alpha(foreground, 0.12)
  readonly property color accent: Commons.Color.accent
  readonly property var workRows: live ? snapshot.workloads : []
  readonly property var gameRows: live ? snapshot.games : []
  readonly property string warning: actionError || (snapshot.errors.length ? snapshot.errors[0] : "")
  signal modeRequested(string mode)
  signal budgetRequested(int value)

  implicitWidth: Style.space(420)
  implicitHeight: content.implicitHeight
  LayoutMirroring.enabled: Commons.I18n.rightToLeft
  LayoutMirroring.childrenInherit: true

  Commons.Translations { id: strings; directory: Qt.resolvedUrl("i18n") }
  function number(value, decimals) { return Commons.I18n.formatNumber(Number(value) || 0, decimals || 0) }
  function changeMode(mode) {
    previewMode = mode
    root.modeRequested(mode)
    pendingReset.restart()
  }
  function changeBudget(value) {
    var next = Math.max(100, Math.min(2000, Math.round(value / 100) * 100))
    previewBudget = next
    root.budgetRequested(next)
    pendingReset.restart()
  }
  onMoveRequested: function(dx, dy) { root.changeBudget(root.shownBudget + (dx || -dy) * 100) }
  onTextKey: function(text) {
    var key = text.toLowerCase()
    if (key === "a") root.changeMode("auto")
    else if (key === "g") root.changeMode(root.shownMode === "off" ? "on" : "off")
    else if (text === "+" || text === "=") root.changeBudget(root.shownBudget + 100)
    else if (text === "-") root.changeBudget(root.shownBudget - 100)
  }
  onSnapshotChanged: {
    if (snapshot.budget_percent === previewBudget) previewBudget = -1
    if (snapshot.mode === previewMode) previewMode = ""
  }
  Timer {
    id: pendingReset
    interval: 5000
    onTriggered: { root.previewBudget = -1; root.previewMode = "" }
  }

  // Native panel height includes its border and padding. The content keeps a
  // stable natural height, and scrolls inside the space the Loader assigns.
  Flickable {
    id: viewport
    objectName: "gameModeViewport"
    anchors.fill: parent
    contentWidth: width
    contentHeight: content.implicitHeight
    clip: true
    interactive: contentHeight > height
    boundsBehavior: Flickable.StopAtBounds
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
      width: parent.width - Style.space(8)
      spacing: Style.space(16)

      Column {
        width: parent.width
        spacing: Style.space(6)
        Caption { text: strings.t("subtitle"); color: root.accent; font.letterSpacing: 1.2 }
        RowLayout {
          width: parent.width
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
            color: root.live && root.snapshot.active ? root.accent : root.secondary
          }
        }
        Label {
          text: !root.live ? strings.t("status.offline")
            : root.snapshot.errors.length > 0 ? strings.t("status.attention")
            : root.snapshot.active ? strings.t("status.active")
            : root.workRows.length > 0 ? strings.t("status.recovery")
            : root.snapshot.mode === "off" ? strings.t("status.off") : strings.t("status.armed")
          color: root.secondary
          width: parent.width
          wrapMode: Text.WordWrap
          font.pixelSize: Style.font.bodySmall
        }
      }

      Column {
        width: parent.width
        spacing: Style.space(7)
        Row {
          width: parent.width
          spacing: Style.space(5)
          Repeater {
            model: ["auto", "on", "off"]
            Button {
              required property string modelData
              width: (parent.width - parent.spacing * 2) / 3
              text: strings.t("mode." + modelData)
              fontSize: Style.font.bodySmall
              horizontalPadding: 0
              foreground: root.foreground
              accent: root.accent
              selected: root.shownMode === modelData
              bordered: true
              focusable: true
              onClicked: root.changeMode(modelData)
            }
          }
        }
        Caption {
          text: root.saving ? strings.t("action.saving") : strings.t("mode.hint")
          color: root.secondary
          width: parent.width
          wrapMode: Text.WordWrap
        }
      }

      Column {
        width: parent.width
        spacing: Style.space(8)
        visible: root.gameRows.length > 0
        Caption { text: strings.t("games") }
        Repeater {
          model: root.gameRows
          RowLayout {
            required property var modelData
            width: content.width
            spacing: Style.space(8)
            Label {
              text: parent.modelData.name
              Layout.fillWidth: true
              elide: Text.ElideRight
              font.pixelSize: Style.font.subtitle
              font.weight: Font.DemiBold
            }
            Caption { text: strings.t("games.unrestricted"); color: root.accent }
          }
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
            Label {
              text: root.number(root.shownBudget)
              color: root.accent
              font.pixelSize: Style.font.displayLarge
              font.weight: Font.DemiBold
            }
            Label {
              text: "%"
              color: root.secondary
              font.pixelSize: Style.font.subtitle
              anchors.baseline: parent.children[0].baseline
            }
          }
          Item { Layout.fillWidth: true }
          Column {
            width: Math.max(cpuCount.implicitWidth, cpuUsage.implicitWidth)
            spacing: Style.space(4)
            Label {
              id: cpuCount
              text: strings.tn("budget.cpus", root.shownBudget / 100).arg(root.number(root.shownBudget / 100, root.shownBudget % 100 ? 1 : 0))
              width: parent.width
              horizontalAlignment: Text.AlignRight
              font.pixelSize: Style.font.bodySmall
            }
            Label {
              id: cpuUsage
              text: root.live && root.snapshot.active ? strings.t("usage").arg(root.number(Model.usedCpu(root.snapshot))) : "—"
              width: parent.width
              horizontalAlignment: Text.AlignRight
              color: root.secondary
              font.pixelSize: Style.font.bodySmall
            }
          }
        }
        PanelSlider {
          objectName: "budgetSlider"
          width: parent.width
          minimum: 100
          maximum: 2000
          step: 100
          integer: true
          value: root.shownBudget
          fillColor: root.accent
          knobColor: root.accent
          trackColor: root.faint
          onMoved: function(value) { root.previewBudget = Math.round(value / 100) * 100 }
          onReleased: function(value) { root.changeBudget(value) }
          Accessible.name: strings.t("budget")
          Accessible.role: Accessible.Slider
        }
        Row {
          width: parent.width
          spacing: Style.space(5)
          Repeater {
            model: [100, 200, 400, 800]
            Button {
              required property int modelData
              width: (parent.width - parent.spacing * 3) / 4
              text: root.number(modelData) + "%"
              fontSize: Style.font.bodySmall
              horizontalPadding: 0
              foreground: root.foreground
              accent: root.accent
              selected: root.shownBudget === modelData
              bordered: true
              focusable: true
              onClicked: root.changeBudget(modelData)
            }
          }
        }
        RowLayout {
          width: parent.width
          Caption { text: strings.t("budget.less"); color: root.secondary }
          Item { Layout.fillWidth: true }
          Caption { text: strings.t("budget.more"); color: root.secondary }
        }
        Caption {
          text: strings.t("budget.hint")
          width: parent.width
          wrapMode: Text.WordWrap
          color: root.secondary
        }
      }

      Divider {}

      Column {
        width: parent.width
        spacing: Style.space(12)
        RowLayout {
          width: parent.width
          Caption { text: strings.t("workloads") }
          Item { Layout.fillWidth: true }
          Caption {
            text: strings.tn("workloads.count", root.workRows.length).arg(root.number(root.workRows.length))
            color: root.secondary
          }
        }
        Flickable {
          id: workViewport
          width: parent.width
          height: Math.min(workList.implicitHeight, Style.space(220))
          visible: root.workRows.length > 0
          contentWidth: width
          contentHeight: workList.implicitHeight
          clip: true
          boundsBehavior: Flickable.StopAtBounds
          Column {
            id: workList
            width: parent.width
            spacing: Style.space(13)
            Repeater {
              model: root.workRows
              Column {
                id: work
                required property var modelData
                width: workList.width
                spacing: Style.space(5)
                RowLayout {
                  width: parent.width
                  spacing: Style.space(8)
                  Label {
                    text: work.modelData.label
                    Layout.fillWidth: true
                    elide: Text.ElideRight
                    font.pixelSize: Style.font.bodySmall
                  }
                  Caption {
                    text: strings.t("workloads.cap").arg(root.number(work.modelData.limit_percent, work.modelData.limit_percent % 1 ? 1 : 0))
                    color: root.accent
                  }
                }
                RowLayout {
                  width: parent.width
                  Caption {
                    text: strings.t(work.modelData.kind === "container" ? "workloads.build" : "workloads.app")
                    color: root.secondary
                  }
                  Item { Layout.fillWidth: true }
                  Caption { text: strings.t("usage").arg(root.number(work.modelData.cpu_percent)); color: root.secondary }
                }
                Rectangle {
                  width: parent.width
                  height: Style.space(2)
                  color: root.faint
                  Rectangle {
                    height: parent.height
                    width: parent.width * Math.min(1, work.modelData.limit_percent > 0 ? work.modelData.cpu_percent / work.modelData.limit_percent : 0)
                    color: Qt.alpha(root.accent, 0.65)
                  }
                }
              }
            }
          }
        }
        Label {
          visible: root.workRows.length === 0
          text: strings.t(root.live && root.snapshot.active ? "workloads.emptyActive" : "workloads.emptyIdle")
          width: parent.width
          wrapMode: Text.WordWrap
          color: root.secondary
          font.pixelSize: Style.font.bodySmall
        }
      }

      Column {
        width: parent.width
        spacing: Style.space(5)
        Label {
          text: strings.tn("protected", root.snapshot.protected_count).arg(root.number(root.snapshot.protected_count))
          visible: root.live
          color: root.secondary
          font.pixelSize: Style.font.bodySmall
        }
        Caption { text: strings.t("protected.hint"); color: root.secondary; width: parent.width; wrapMode: Text.WordWrap }
      }

      Column {
        visible: root.warning !== ""
        width: parent.width
        spacing: Style.space(5)
        Label { text: strings.t("error"); color: Commons.Color.urgent; font.pixelSize: Style.font.bodySmall; font.weight: Font.DemiBold }
        Caption {
          text: root.warning
          width: parent.width
          color: root.secondary
          wrapMode: Text.WrapAnywhere
          maximumLineCount: 5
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
