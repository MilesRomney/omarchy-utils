import QtQuick
import QtQuick.Layouts
import qs.Commons
import qs.Commons as Commons
import qs.Ui
import "OptimizerModel.js" as OptimizerModel
import "ShaderModel.js" as ShaderModel

Item {
  id: root
  property var optimizer: OptimizerModel.empty()
  property var shaders: ShaderModel.empty()
  property bool optimizerLive: false
  property bool shadersLive: false
  property bool savingOptimizer: false
  property bool savingShaders: false
  property string optimizerError: ""
  property string shaderError: ""
  property int section: 0
  readonly property bool optimizerAttention: !optimizerLive || optimizerError !== "" || optimizer.errors.length > 0
  readonly property bool shaderAttention: !shadersLive || shaderError !== "" || shaders.errors.length > 0
  readonly property bool shaderBusy: shadersLive && (shaders.worker_count > 0 || shaders.game_compilation.some(function(g) { return g.state === "compiling" }))
  readonly property string statusKey: !optimizerLive && !shadersLive ? "status.offline"
    : optimizerAttention || shaderAttention ? "status.attention"
    : optimizer.active ? "status.optimizing" : shaderBusy ? "status.compiling" : "status.ready"
  readonly property color statusColor: optimizerAttention || shaderAttention ? Commons.Color.urgent
    : optimizer.active || shaderBusy ? Commons.Color.accent : Qt.alpha(Commons.Color.popups.text, 0.65)
  signal sectionRequested(int section)
  signal modeRequested(string mode)
  signal budgetRequested(int value)
  signal shaderLimitRequested(int value)
  signal closeRequested()
  implicitWidth: Style.space(420)
  implicitHeight: header.implicitHeight + Style.space(17) + (body.item ? body.item.implicitHeight : 0)
  focus: true
  LayoutMirroring.enabled: Commons.I18n.rightToLeft
  LayoutMirroring.childrenInherit: true
  Commons.Translations { id: strings; directory: Qt.resolvedUrl("i18n") }

  // Keep ordinary Tab/Shift+Tab navigation intact. Focused buttons and budget
  // controls handle their own keys before the panel's section shortcuts.
  Keys.priority: Keys.AfterItem
  Keys.onPressed: function(event) {
    if (event.key === Qt.Key_Escape) { root.closeRequested(); event.accepted = true }
    else if (event.text === "1" || event.text === "2") { root.sectionRequested(Number(event.text) - 1); event.accepted = true }
    else if (root.activeFocus && (event.key === Qt.Key_Left || event.key === Qt.Key_Right || event.text === "+" || event.text === "=" || event.text === "-")) {
      var direction = event.key === Qt.Key_Left || event.text === "-" ? -1 : 1
      if (LayoutMirroring.enabled && (event.key === Qt.Key_Left || event.key === Qt.Key_Right)) direction = -direction
      if (body.item) body.item.adjustBudget(direction)
      event.accepted = true
    }
  }

  Column {
    id: header
    width: parent.width
    spacing: Style.space(12)
    RowLayout {
      width: parent.width
      spacing: Style.space(10)
      Text {
        textFormat: Text.PlainText
        text: strings.t("title")
        font.family: Style.font.family
        font.pixelSize: Style.font.heading
        font.weight: Font.DemiBold
        color: Commons.Color.popups.text
        Layout.fillWidth: true
      }
      Rectangle {
        implicitWidth: statusLabel.implicitWidth + Style.space(14)
        implicitHeight: statusLabel.implicitHeight + Style.space(8)
        radius: Math.min(Style.cornerRadius, Style.space(6))
        color: Qt.alpha(root.statusColor, 0.12)
        Text {
          id: statusLabel
          anchors.centerIn: parent
          textFormat: Text.PlainText
          text: strings.t(root.statusKey)
          color: root.statusColor
          font.family: Style.font.family
          font.pixelSize: Style.font.caption
        }
      }
    }
    Row {
      width: parent.width
      spacing: Style.space(6)
      Repeater {
        model: ["optimizer", "shaders"]
        Button {
          required property int index
          required property string modelData
          width: (parent.width - parent.spacing) / 2
          text: strings.t("tab." + modelData)
          fontSize: Style.font.bodySmall
          horizontalPadding: Style.space(5)
          selected: root.section === index
          bordered: true
          focusable: true
          tooltipText: String(index + 1)
          onClicked: root.sectionRequested(index)
          Rectangle {
            visible: index === 0 ? root.optimizerAttention : root.shaderAttention
            width: Style.space(4)
            height: width
            radius: width / 2
            color: Commons.Color.urgent
            anchors.right: parent.right
            anchors.rightMargin: Style.space(8)
            anchors.verticalCenter: parent.verticalCenter
          }
        }
      }
    }
  }

  Loader {
    id: body
    objectName: "sectionBody"
    anchors.top: header.bottom
    anchors.topMargin: Style.space(17)
    anchors.left: parent.left
    anchors.right: parent.right
    anchors.bottom: parent.bottom
    sourceComponent: root.section === 0 ? optimizerComponent : shaderComponent
  }
  Component {
    id: optimizerComponent
    OptimizerPane {
      snapshot: root.optimizer
      live: root.optimizerLive
      saving: root.savingOptimizer
      actionError: root.optimizerError
      onModeRequested: function(mode) { root.modeRequested(mode) }
      onBudgetRequested: function(value) { root.budgetRequested(value) }
    }
  }
  Component {
    id: shaderComponent
    ShaderPane {
      snapshot: root.shaders
      live: root.shadersLive
      saving: root.savingShaders
      actionError: root.shaderError
      onLimitRequested: function(value) { root.shaderLimitRequested(value) }
    }
  }
}
