import QtQuick
import QtQuick.Layouts
import QtQuick.Controls as Controls
import qs.Commons
import qs.Commons as Commons
import "ShaderModel.js" as ShaderModel

Item {
  id: root
  property var snapshot: ShaderModel.empty()
  property bool live: false
  property bool saving: false
  property string actionError: ""
  readonly property string warning: actionError || (snapshot.errors.length ? snapshot.errors[0] : "")
  readonly property var jobs: live ? snapshot.games : []
  readonly property var runtimeJobs: live ? snapshot.game_compilation : []
  signal limitRequested(int value)
  implicitHeight: content.implicitHeight
  Commons.Translations { id: strings; directory: Qt.resolvedUrl("i18n") }
  function number(value, decimals) { return Commons.I18n.formatNumber(Number(value) || 0, decimals || 0) }
  function adjustBudget(direction) { budget.adjust(direction) }
  function stateLabel(state) {
    if (["compiling", "processing", "active"].indexOf(state) >= 0) return strings.t("shader.state.compiling")
    if (["interrupted", "failed", "killed"].indexOf(state) >= 0) return strings.t("shader.state.interrupted")
    if (["complete", "completed"].indexOf(state) >= 0) return strings.t("shader.state.complete")
    return strings.t("shader.state." + state, strings.t("shader.state.unknown"))
  }

  Flickable {
    id: viewport
    objectName: "shaderViewport"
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

      Small {
        visible: !root.live || root.saving
        text: root.saving ? strings.t("saving") : strings.t("offline.shaders")
        width: parent.width
        wrapMode: Text.WordWrap
      }
      BudgetControl {
        id: budget
        objectName: "shaderBudget"
        width: parent.width
        caption: strings.t("shader.budget")
        value: root.snapshot.limit_percent
        minimum: 25
        maximum: 400
        step: 25
        presets: [25, 50, 100, 200, 400]
        showUsage: root.live && root.snapshot.worker_count > 0
        cpuUsage: root.snapshot.cpu_percent
        onValueRequested: function(value) { root.limitRequested(value) }
      }

      Column {
        width: parent.width
        spacing: Style.space(10)
        RowLayout {
          width: parent.width
          Label { text: strings.t("shader.jobs"); font.pixelSize: Style.font.bodySmall; Layout.fillWidth: true }
          Small {
            text: strings.tn("shader.workers", root.snapshot.worker_count).arg(root.number(root.snapshot.worker_count))
            visible: root.live && root.snapshot.worker_count > 0
          }
        }
        Flickable {
          id: jobViewport
          width: parent.width
          height: Math.min(jobList.implicitHeight, Style.space(170))
          visible: root.jobs.length > 0
          contentWidth: width
          contentHeight: jobList.implicitHeight
          clip: true
          boundsBehavior: Flickable.StopAtBounds
          Column {
            id: jobList
            width: parent.width
            spacing: Style.space(14)
          Repeater {
            model: root.jobs
            Column {
              id: job
              required property var modelData
              width: jobList.width
              spacing: Style.space(5)
              readonly property bool interrupted: ["interrupted", "failed", "killed"].indexOf(modelData.state) >= 0
              readonly property color progressColor: interrupted ? Commons.Color.urgent : Commons.Color.accent
              RowLayout {
                width: parent.width
                spacing: Style.space(9)
                Label { text: job.modelData.name; font.pixelSize: Style.font.bodySmall; font.weight: Font.DemiBold; Layout.fillWidth: true; elide: Text.ElideRight }
                Label { text: job.modelData.percent === null ? "—" : root.number(job.modelData.percent) + "%"; color: job.progressColor; font.pixelSize: Style.font.bodySmall }
              }
              Rectangle {
                width: parent.width
                height: Style.space(3)
                color: Qt.alpha(Commons.Color.popups.text, 0.12)
                radius: Math.min(height / 2, Style.cornerRadius)
                Rectangle {
                  height: parent.height
                  width: parent.width * (job.modelData.percent === null ? 0 : job.modelData.percent / 100)
                  radius: parent.radius
                  color: job.progressColor
                  Behavior on width { NumberAnimation { duration: Style.duration(180); easing.type: Easing.OutCubic } }
                }
              }
              RowLayout {
                width: parent.width
                spacing: Style.space(8)
                Small { text: root.stateLabel(job.modelData.state); color: job.interrupted ? Commons.Color.urgent : Qt.alpha(Commons.Color.popups.text, 0.65); Layout.fillWidth: true }
                Small {
                  visible: job.modelData.total > 0
                  text: strings.t("shader.pipelines").arg(root.number(job.modelData.completed)).arg(root.number(job.modelData.total))
                }
              }
              Small {
                visible: job.modelData.state === "compiling" && job.modelData.percent === null
                width: parent.width
                wrapMode: Text.WordWrap
                text: strings.t("shader.starting")
              }
            }
          }
        }
          }
        Small { visible: root.jobs.length === 0; text: strings.t(root.live ? "shader.idle" : "activity.unavailable"); width: parent.width; wrapMode: Text.WordWrap }
      }

      Column {
        width: parent.width
        spacing: Style.space(8)
        Label { text: strings.t("runtime.title"); font.pixelSize: Style.font.bodySmall }
        Flickable {
          id: runtimeViewport
          width: parent.width
          height: Math.min(runtimeList.implicitHeight, Style.space(160))
          visible: root.runtimeJobs.length > 0
          contentWidth: width
          contentHeight: runtimeList.implicitHeight
          clip: true
          boundsBehavior: Flickable.StopAtBounds
          Column {
            id: runtimeList
            width: parent.width
            spacing: Style.space(12)
          Repeater {
            model: root.runtimeJobs
            Column {
              required property var modelData
              width: runtimeList.width
              spacing: Style.space(4)
              Label { text: parent.modelData.name; font.pixelSize: Style.font.bodySmall; font.weight: Font.DemiBold; width: parent.width; elide: Text.ElideRight }
              Small {
                text: parent.modelData.state === "compiling" ? strings.tn("runtime.busy", parent.modelData.active_threads).arg(root.number(parent.modelData.active_threads))
                  : parent.modelData.state === "sampling" ? strings.t("runtime.sampling") : strings.t("runtime.quiet")
                color: parent.modelData.state === "compiling" ? Commons.Color.accent : Qt.alpha(Commons.Color.popups.text, 0.65)
                width: parent.width
                wrapMode: Text.WordWrap
              }
              Small { text: strings.t("runtime.cpu").arg(root.number(parent.modelData.cpu_percent)); width: parent.width; wrapMode: Text.WordWrap }
            }
          }
        }
          }
        Small { visible: root.runtimeJobs.length === 0; text: strings.t(root.live ? "runtime.empty" : "activity.unavailable"); width: parent.width; wrapMode: Text.WordWrap }
        Small { text: strings.t("runtime.observed"); width: parent.width; wrapMode: Text.WordWrap }
      }
      Column {
        visible: root.warning !== ""
        width: parent.width
        spacing: Style.space(5)
        Label { text: strings.t("error"); color: Commons.Color.urgent; font.pixelSize: Style.font.bodySmall }
        Small { text: root.warning; width: parent.width; wrapMode: Text.WrapAnywhere; maximumLineCount: 4; elide: Text.ElideRight }
      }
    }
  }
  component Label: Text { textFormat: Text.PlainText; font.family: Style.font.family; font.pixelSize: Style.font.body; color: Commons.Color.popups.text; renderType: Text.NativeRendering }
  component Small: Label { font.pixelSize: Style.font.caption; color: Qt.alpha(Commons.Color.popups.text, 0.65) }
}
