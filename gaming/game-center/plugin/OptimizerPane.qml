import QtQuick
import QtQuick.Layouts
import QtQuick.Controls as Controls
import qs.Commons
import qs.Commons as Commons
import qs.Ui
import "OptimizerModel.js" as OptimizerModel

Item {
  id: root
  property var snapshot: OptimizerModel.empty()
  property bool live: false
  property bool saving: false
  property string actionError: ""
  property string previewMode: ""
  readonly property string shownMode: previewMode || snapshot.mode
  readonly property var workRows: live ? OptimizerModel.busiest(snapshot.workloads) : []
  readonly property string warning: actionError || (snapshot.errors.length ? snapshot.errors[0] : "")
  signal modeRequested(string mode)
  signal budgetRequested(int value)
  implicitHeight: content.implicitHeight

  Commons.Translations { id: strings; directory: Qt.resolvedUrl("i18n") }
  function number(value, decimals) { return Commons.I18n.formatNumber(Number(value) || 0, decimals || 0) }
  function chooseMode(mode) { previewMode = mode; modeRequested(mode); reset.restart() }
  function adjustBudget(direction) { budget.adjust(direction) }
  onSnapshotChanged: if (snapshot.mode === previewMode) previewMode = ""
  Timer { id: reset; interval: 5000; onTriggered: root.previewMode = "" }

  Flickable {
    id: viewport
    objectName: "optimizerViewport"
    anchors.fill: parent
    contentWidth: width
    contentHeight: content.implicitHeight
    clip: true
    boundsBehavior: Flickable.StopAtBounds
    interactive: contentHeight > height
    Controls.ScrollBar.vertical: Controls.ScrollBar {
      policy: Controls.ScrollBar.AsNeeded
      visible: viewport.contentHeight > viewport.height + 0.5
      contentItem: Rectangle { implicitWidth: Style.space(3); radius: Math.min(Style.space(2), Style.cornerRadius); color: Qt.alpha(Commons.Color.popups.text, 0.45) }
      background: Item {}
    }
    Column {
      id: content
      width: parent.width - Style.space(7)
      spacing: Style.space(18)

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
              selected: root.shownMode === modelData
              bordered: true
              focusable: true
              onClicked: root.chooseMode(modelData)
            }
          }
        }
        Small {
          visible: !root.live || (!root.snapshot.active && root.snapshot.mode === "auto") || root.saving
          width: parent.width
          wrapMode: Text.WordWrap
          text: !root.live ? strings.t("offline.optimizer") : root.saving ? strings.t("saving") : strings.t("mode.armed")
        }
      }

      Column {
        width: parent.width
        spacing: Style.space(7)
        visible: root.live && root.snapshot.games.length > 0
        Repeater {
          model: root.live ? root.snapshot.games : []
          RowLayout {
            required property var modelData
            width: content.width
            spacing: Style.space(8)
            Label { text: parent.modelData.name; font.weight: Font.DemiBold; Layout.fillWidth: true; elide: Text.ElideRight }
            Small { text: strings.t("protected"); color: Commons.Color.accent }
          }
        }
      }

      BudgetControl {
        id: budget
        objectName: "optimizerBudget"
        width: parent.width
        caption: strings.t("optimizer.budget")
        value: root.snapshot.budget_percent
        minimum: 100
        maximum: 2000
        step: 100
        presets: [100, 200, 400, 800]
        showUsage: root.live && root.snapshot.active
        cpuUsage: OptimizerModel.usedCpu(root.snapshot)
        onValueRequested: function(value) { root.budgetRequested(value) }
      }

      Column {
        width: parent.width
        spacing: Style.space(9)
        RowLayout {
          width: parent.width
          Label { text: root.live ? strings.tn("workloads.title", root.workRows.length).arg(root.number(root.workRows.length)) : strings.t("workloads"); font.pixelSize: Style.font.bodySmall; Layout.fillWidth: true }
          Small { text: strings.t("workloads.cpuHeader") }
        }
        Flickable {
          width: parent.width
          height: Math.min(workList.implicitHeight, Style.space(160))
          visible: root.workRows.length > 0
          contentWidth: width
          contentHeight: workList.implicitHeight
          clip: true
          boundsBehavior: Flickable.StopAtBounds
          Column {
            id: workList
            width: parent.width
            spacing: Style.space(10)
            Repeater {
              model: root.workRows
              RowLayout {
                required property var modelData
                width: workList.width
                spacing: Style.space(10)
                Label { text: parent.modelData.label; font.pixelSize: Style.font.bodySmall; Layout.fillWidth: true; elide: Text.ElideRight }
                Small {
                  text: strings.t("workloads.values").arg(root.number(parent.modelData.cpu_percent)).arg(root.number(parent.modelData.limit_percent, parent.modelData.limit_percent % 1 ? 1 : 0))
                  color: Commons.Color.popups.text
                }
              }
            }
          }
        }
        Small {
          visible: root.workRows.length === 0
          width: parent.width
          wrapMode: Text.WordWrap
          text: !root.live ? strings.t("activity.unavailable") : root.warning !== "" ? strings.t("activity.check")
            : strings.t(root.snapshot.active ? "workloads.emptyActive" : "workloads.emptyIdle")
        }
      }

      Column {
        visible: root.warning !== ""
        width: parent.width
        spacing: Style.space(5)
        Label { text: strings.t("error"); color: Commons.Color.urgent; font.pixelSize: Style.font.bodySmall }
        Small { text: root.warning; width: parent.width; wrapMode: Text.WrapAnywhere; maximumLineCount: 4; elide: Text.ElideRight }
      }
      Small {
        text: strings.t("essential")
        width: parent.width
        wrapMode: Text.WordWrap
      }
    }
  }
  component Label: Text { textFormat: Text.PlainText; font.family: Style.font.family; font.pixelSize: Style.font.body; color: Commons.Color.popups.text; renderType: Text.NativeRendering }
  component Small: Label { font.pixelSize: Style.font.caption; color: Qt.alpha(Commons.Color.popups.text, 0.65) }
}
