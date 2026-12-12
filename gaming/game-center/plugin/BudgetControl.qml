import QtQuick
import QtQuick.Layouts
import qs.Commons
import qs.Commons as Commons
import qs.Ui

Item {
  id: root
  property string caption: ""
  property int value: 100
  property int minimum: 100
  property int maximum: 2000
  property int step: 100
  property var presets: [100, 200, 400, 800]
  property bool showUsage: false
  property real cpuUsage: 0
  property int previewValue: -1
  readonly property int shownValue: previewValue >= 0 ? previewValue : value
  signal valueRequested(int value)
  implicitHeight: content.implicitHeight
  activeFocusOnTab: true

  Commons.Translations { id: strings; directory: Qt.resolvedUrl("i18n") }
  function number(value, decimals) { return Commons.I18n.formatNumber(value, decimals || 0) }
  function choose(value) {
    previewValue = Math.max(minimum, Math.min(maximum, Math.round(value / step) * step))
    valueRequested(previewValue)
    reset.restart()
  }
  function adjust(direction) { choose(shownValue + direction * step) }
  onValueChanged: if (value === previewValue) previewValue = -1
  Keys.onPressed: function(event) {
    if (event.key === Qt.Key_Left || event.key === Qt.Key_Right) {
      var direction = event.key === Qt.Key_Right ? 1 : -1
      root.adjust(LayoutMirroring.enabled ? -direction : direction)
      event.accepted = true
    } else if (event.text === "+" || event.text === "=" || event.text === "-") {
      root.adjust(event.text === "-" ? -1 : 1)
      event.accepted = true
    }
  }
  Timer { id: reset; interval: 5000; onTriggered: root.previewValue = -1 }

  Column {
    id: content
    width: parent.width
    spacing: Style.space(8)
    Text {
      textFormat: Text.PlainText
      text: root.caption
      font.family: Style.font.family
      font.pixelSize: Style.font.bodySmall
      color: Commons.Color.popups.text
    }
    RowLayout {
      width: parent.width
      spacing: Style.space(10)
      Row {
        spacing: Style.space(2)
        Text {
          id: amount
          textFormat: Text.PlainText
          text: root.number(root.shownValue)
          color: Commons.Color.accent
          font.family: Style.font.family
          font.pixelSize: Style.font.heading + Style.space(8)
          font.weight: Font.DemiBold
        }
        Text {
          textFormat: Text.PlainText
          text: "%"
          color: Qt.alpha(Commons.Color.popups.text, 0.65)
          font.family: Style.font.family
          font.pixelSize: Style.font.subtitle
          anchors.baseline: amount.baseline
        }
      }
      Item { Layout.fillWidth: true }
      Column {
        width: Math.max(units.implicitWidth, usage.implicitWidth)
        spacing: Style.space(3)
        Text {
          id: units
          textFormat: Text.PlainText
          text: strings.tn("budget.cpus", root.shownValue / 100).arg(root.number(root.shownValue / 100, root.shownValue % 100 ? 2 : 0))
          width: parent.width
          horizontalAlignment: Text.AlignRight
          color: Commons.Color.popups.text
          font.family: Style.font.family
          font.pixelSize: Style.font.caption
        }
        Text {
          id: usage
          textFormat: Text.PlainText
          visible: root.showUsage
          text: strings.t("budget.now").arg(root.number(root.cpuUsage))
          width: parent.width
          horizontalAlignment: Text.AlignRight
          color: Qt.alpha(Commons.Color.popups.text, 0.65)
          font.family: Style.font.family
          font.pixelSize: Style.font.caption
        }
      }
    }
    PanelSlider {
      objectName: "budgetSlider"
      width: parent.width
      minimum: root.minimum
      maximum: root.maximum
      step: root.step
      integer: true
      value: root.shownValue
      fillColor: Commons.Color.accent
      knobColor: Commons.Color.accent
      trackColor: Qt.alpha(Commons.Color.popups.text, 0.12)
      onMoved: function(value) { root.previewValue = Math.round(value / root.step) * root.step }
      onReleased: function(value) { root.choose(value) }
      Accessible.name: root.caption
      Accessible.role: Accessible.Slider
    }
    Row {
      width: parent.width
      spacing: Style.space(5)
      Repeater {
        model: root.presets
        Button {
          required property int modelData
          width: (parent.width - parent.spacing * (root.presets.length - 1)) / root.presets.length
          text: root.number(modelData) + "%"
          fontSize: Style.font.caption
          horizontalPadding: 0
          foreground: Commons.Color.popups.text
          accent: Commons.Color.accent
          selected: root.shownValue === modelData
          bordered: true
          focusable: true
          onClicked: root.choose(modelData)
        }
      }
    }
  }
}
