import QtQuick
import QtQuick.Controls
import QtQuick.Controls.Material
import QtQuick.Layouts

ApplicationWindow {
    id: win
    width: 1120
    height: 760
    minimumWidth: 600
    minimumHeight: 540
    visible: true
    title: "Themify"
    color: theme.background

    Material.theme: theme.dark ? Material.Dark : Material.Light
    Material.accent: theme.accent
    Material.primary: theme.accent
    Material.foreground: theme.foreground
    Material.roundedScale: theme.radius

    // -------------------------------------------------------------------------
    // Responsive breakpoints & adaptive theme tokens
    // -------------------------------------------------------------------------
    readonly property bool compactSidebar: width < 980
    readonly property bool compactInspector: width < 820

    readonly property int controlRadius: theme.radius
    readonly property int panelRadius: theme.radius
    readonly property int cellRadius: theme.radius
    readonly property int swatchRadius: Math.min(theme.radius, 4)

    readonly property color hairline: Qt.alpha(theme.foreground, theme.dark ? 0.11 : 0.12)
    readonly property color subtleBorder: Qt.alpha(theme.foreground, theme.dark ? 0.18 : 0.19)
    readonly property color subtleFill: Qt.alpha(theme.foreground, theme.dark ? 0.04 : 0.035)
    readonly property color hoverFill: Qt.alpha(theme.foreground, theme.dark ? 0.07 : 0.055)
    readonly property color pressFill: Qt.alpha(theme.foreground, theme.dark ? 0.12 : 0.095)
    readonly property color accentTint: Qt.alpha(theme.accent, theme.dark ? 0.16 : 0.13)
    readonly property color dangerTint: Qt.alpha(theme.danger, theme.dark ? 0.15 : 0.11)

    readonly property color effectiveCanvasBg: backend.canvasBackground !== "" ? backend.canvasBackground : theme.surface
    readonly property color effectiveCanvasAccent: backend.canvasAccent !== "" ? backend.canvasAccent : theme.accent
    readonly property bool canvasIsDark: isDarkHex(backend.canvasBackground !== "" ? backend.canvasBackground : theme.surface, theme.dark)
    readonly property color canvasDimText: canvasIsDark ? "#b8b8c4" : "#444450"
    readonly property color canvasSubtleBorder: canvasIsDark ? Qt.alpha("#ffffff", 0.16) : Qt.alpha("#000000", 0.16)

    function isDarkHex(value, fallback) {
        if (!value || typeof value !== "string")
            return fallback
        var s = value.trim()
        if (s.startsWith("#"))
            s = s.substring(1)
        if (s.length === 3)
            s = s[0] + s[0] + s[1] + s[1] + s[2] + s[2]
        if (s.length === 8)
            s = s.substring(2)
        if (s.length !== 6)
            return fallback
        var r = parseInt(s.substring(0, 2), 16)
        var g = parseInt(s.substring(2, 4), 16)
        var b = parseInt(s.substring(4, 6), 16)
        if (isNaN(r) || isNaN(g) || isNaN(b))
            return fallback
        return (0.299 * r + 0.587 * g + 0.114 * b) < 128
    }

    function swatchColor(value, fallback) {
        return (value && value !== "") ? value : fallback
    }

    function iconMonogram(iconObj) {
        if (!iconObj)
            return "?"
        var label = (iconObj.name && iconObj.name !== "") ? iconObj.name : (iconObj.id || "")
        return label.length > 0 ? label.charAt(0).toUpperCase() : "?"
    }

    function resolvedProviderLabel() {
        return backend.provider !== "" ? backend.provider : qsTr("selected AI")
    }

    // -------------------------------------------------------------------------
    // AI provider selector & theme library tracking
    // (Reactive bindings observe backend properties regardless of C++ signal names)
    // -------------------------------------------------------------------------
    readonly property var providerModel: [
        { text: qsTr("Omarchy default"), value: "default" },
        { text: "Claude", value: "claude" },
        { text: "Antigravity", value: "agy" },
        { text: "Codex", value: "codex" }
    ]

    readonly property int providerIndex: {
        var choice = backend.providerChoice
        for (var i = 0; i < providerModel.length; ++i) {
            if (providerModel[i].value === choice)
                return i
        }
        return 0
    }

    readonly property int selectedThemeIndex: {
        var list = backend.libraryThemes
        var slug = backend.selectedTheme
        if (!list)
            return -1
        for (var i = 0; i < list.length; ++i) {
            if (list[i].slug === slug)
                return i
        }
        return -1
    }

    readonly property string selectedThemeDisplay: {
        if (backend.selectedThemeName !== "")
            return backend.selectedThemeName
        if (backend.selectedTheme !== "")
            return backend.selectedTheme
        return qsTr("No theme")
    }

    readonly property string desktopThemeDisplay: {
        var list = backend.libraryThemes
        if (list) {
            for (var i = 0; i < list.length; ++i) {
                if (list[i].current)
                    return (list[i].name && list[i].name !== "") ? list[i].name : list[i].slug
            }
        }
        return backend.themeName !== "" ? backend.themeName : qsTr("none")
    }

    readonly property string activeErrorText: backend.error !== ""
        ? backend.error
        : (backend.ready ? backend.providerError : "")

    // -------------------------------------------------------------------------
    // Icon browser state: search, filter, persistent selection by id, image reload
    // -------------------------------------------------------------------------
    property string searchQuery: ""
    property string filterMode: "all" // "all" | "ready" | "missing"
    property string selectedIconId: ""
    property int imageEpoch: 0

    readonly property var filteredIcons: {
        var list = backend.libraryIcons
        if (!list || list.length === 0)
            return []
        var q = searchQuery.trim().toLowerCase()
        var mode = filterMode
        var out = []
        for (var i = 0; i < list.length; ++i) {
            var item = list[i]
            if (mode === "ready" && !item.cached)
                continue
            if (mode === "missing" && item.cached)
                continue
            if (q !== "") {
                var nameStr = (item.name || "").toLowerCase()
                var idStr = (item.id || "").toLowerCase()
                if (nameStr.indexOf(q) === -1 && idStr.indexOf(q) === -1)
                    continue
            }
            out.push(item)
        }
        return out
    }

    readonly property var selectedIcon: {
        var list = backend.libraryIcons
        if (!list || list.length === 0)
            return null
        if (selectedIconId !== "") {
            for (var i = 0; i < list.length; ++i) {
                if (list[i].id === selectedIconId)
                    return list[i]
            }
        }
        if (filteredIcons.length > 0)
            return filteredIcons[0]
        return list[0]
    }

    readonly property int selectedFilteredIndex: {
        var targetId = selectedIcon ? selectedIcon.id : ""
        if (targetId === "")
            return -1
        for (var i = 0; i < filteredIcons.length; ++i) {
            if (filteredIcons[i].id === targetId)
                return i
        }
        return -1
    }

    function reconcileSelection() {
        var list = backend.libraryIcons
        if (!list || list.length === 0) {
            selectedIconId = ""
            return
        }
        if (selectedIconId !== "") {
            for (var i = 0; i < list.length; ++i) {
                if (list[i].id === selectedIconId)
                    return
            }
        }
        selectedIconId = filteredIcons.length > 0 ? filteredIcons[0].id : list[0].id
    }

    // Track backend properties for imperative syncs without relying on C++ signal names
    readonly property var _observedLibraryIcons: backend.libraryIcons
    on_ObservedLibraryIconsChanged: {
        reconcileSelection()
        imageEpoch += 1
    }

    readonly property bool _observedReady: backend.ready
    on_ObservedReadyChanged: {
        if (_observedReady)
            scheduleHookCheck()
    }

    readonly property bool _observedBusy: backend.busy
    on_ObservedBusyChanged: {
        if (!_observedBusy) {
            imageEpoch += 1
            if (pendingThemeRequest !== "") {
                Qt.callLater(function() {
                    if (backend.busy || win.pendingThemeRequest === "")
                        return
                    var requested = win.pendingThemeRequest
                    win.pendingThemeRequest = ""
                    win.startThemeHookFlow(requested === "__current__" ? "" : requested)
                })
            } else if (waitingForHook) {
                scheduleHookCheck()
            }
        }
    }

    readonly property string _observedSelectedTheme: backend.selectedTheme
    on_ObservedSelectedThemeChanged: {
        if (waitingForHook)
            scheduleHookCheck()
    }

    readonly property string _observedSelectedCacheKey: backend.selectedCacheKey
    on_ObservedSelectedCacheKeyChanged: {
        if (waitingForHook)
            scheduleHookCheck()
    }

    // -------------------------------------------------------------------------
    // Theme-hook flow, confirmation dialogs, and quit safeguards
    // -------------------------------------------------------------------------
    // Opened by the theme hook: declining closes the app again, since the
    // window only came up to ask.
    property bool quitOnDecline: false
    property bool quitting: false
    property string pendingThemeRequest: ""

    property bool waitingForHook: false
    property string hookRequestedTheme: ""
    property bool hookSelectSent: false
    property int hookRetries: 0

    readonly property bool anyModal: confirm.opened || quitDialog.opened || helpPopup.opened
    readonly property bool themeMoved: confirm.requestedThemeMoved || confirm.selectedKeyStale || confirm.desktopKeyStale

    function startThemeHookFlow(requestedTheme) {
        hookRequestedTheme = requestedTheme || ""
        hookSelectSent = false
        hookRetries = 0
        waitingForHook = true
        if (backend.themeName !== "" && !backend.busy && backend.selectedTheme !== backend.themeName) {
            hookSelectSent = true
            backend.selectTheme(backend.themeName)
        }
        scheduleHookCheck()
    }

    function scheduleHookCheck() {
        if (!waitingForHook)
            return
        Qt.callLater(tryOpenHookPrompt)
    }

    function tryOpenHookPrompt() {
        if (!waitingForHook || backend.busy)
            return

        if (!backend.ready) {
            hookRetryTimer.restart()
            return
        }

        var target = backend.themeName

        if (target !== "" && backend.selectedTheme !== target) {
            if (!hookSelectSent) {
                hookSelectSent = true
                backend.selectTheme(target)
                hookRetryTimer.restart()
                return
            }
            if (hookRetries < 12) {
                hookRetries += 1
                hookRetryTimer.restart()
                return
            }
        }

        if (backend.selectedCacheKey === "" && hookRetries < 6) {
            hookRetries += 1
            hookRetryTimer.restart()
            return
        }

        hookRetryTimer.stop()
        waitingForHook = false
        var req = hookRequestedTheme
        hookRequestedTheme = ""
        openConfirm("theme-hook", null, req)
    }

    Timer {
        id: hookRetryTimer
        interval: 120
        repeat: false
        onTriggered: win.tryOpenHookPrompt()
    }

    function openConfirm(mode, iconObj, requestedTheme) {
        if (backend.busy)
            return
        confirm.mode = mode
        confirm.decided = false
        confirm.askedKey = backend.selectedCacheKey
        confirm.askedDesktopKey = backend.cacheKey
        confirm.askedThemeSlug = backend.selectedTheme
        confirm.askedThemeName = win.selectedThemeDisplay
        confirm.askedRequestedTheme = requestedTheme || ""
        confirm.askedWasCurrent = backend.selectedCurrent
        confirm.askedMissing = backend.selectedMissing
        confirm.askedCached = backend.selectedCached
        confirm.askedDesktopCached = backend.cached
        confirm.askedDesktopTotal = backend.total
        confirm.askedIconId = iconObj ? iconObj.id : ""
        confirm.askedIconName = iconObj ? ((iconObj.name && iconObj.name !== "") ? iconObj.name : iconObj.id) : ""
        confirm.askedIconOriginal = iconObj ? iconObj.original : ""
        confirm.askedIconCached = iconObj ? !!iconObj.cached : false
        if (mode === "regenerate-one")
            confirm.applyAfterChoice = backend.selectedCurrent && backend.applied
        else if (mode === "generate-missing")
            confirm.applyAfterChoice = backend.selectedCurrent
        else
            confirm.applyAfterChoice = backend.selectedCurrent
        confirm.open()
    }

    function requestQuit() {
        if (backend.busy)
            quitDialog.open()
        else
            Qt.quit()
    }

    Component.onCompleted: {
        reconcileSelection()
        if (launchRequest.startsWith("theme-change")) {
            quitOnDecline = true
            startThemeHookFlow(launchRequest.substring(13))
        }
    }

    // Apps installed or removed while the window was in the background show
    // up when it is looked at again.
    onActiveChanged: if (active && !backend.busy) backend.refresh()

    onClosing: (close) => {
        if (backend.busy && !quitting) {
            close.accepted = false
            quitDialog.open()
        }
    }

    Connections {
        target: backend
        function onConfirmationRequested(requestedTheme) {
            // A theme switch can arrive while an old job is winding down.
            // Keep the latest request so its confirmation is not lost.
            if (backend.busy)
                win.pendingThemeRequest = (requestedTheme && requestedTheme !== "") ? requestedTheme : "__current__"
            else
                win.startThemeHookFlow(requestedTheme)
        }
    }

    // Keyboard shortcuts: Ctrl+F focuses search, Ctrl+Q quits.
    // Avoids single-letter shortcuts (Q, Space) that would steal search input.
    Shortcut {
        sequences: [StandardKey.Find]
        context: Qt.ApplicationShortcut
        enabled: !win.anyModal
        onActivated: {
            searchField.forceActiveFocus()
            searchField.selectAll()
        }
    }
    Shortcut {
        sequences: [StandardKey.Quit]
        context: Qt.ApplicationShortcut
        enabled: !quitDialog.opened
        onActivated: win.requestQuit()
    }

    Shortcut {
        sequence: "Space"
        context: Qt.ApplicationShortcut
        enabled: backend.ready && !backend.busy && !win.anyModal && !searchField.activeFocus
        onActivated: win.openConfirm(backend.selectedMissing > 0 ? "generate-missing" : "apply-cached", null, "")
    }
    Shortcut {
        sequence: "Q"
        context: Qt.ApplicationShortcut
        enabled: !win.anyModal && !searchField.activeFocus
        onActivated: win.requestQuit()
    }
    Shortcut {
        sequence: "?"
        context: Qt.ApplicationShortcut
        enabled: !searchField.activeFocus
        onActivated: helpPopup.opened ? helpPopup.close() : helpPopup.open()
    }
    Popup {
        id: helpPopup
        anchors.centerIn: Overlay.overlay
        width: Math.min(win.width - 40, 400)
        modal: true; focus: true; padding: 20
        background: DialogPanel {}
        Overlay.modal: Rectangle { color: Qt.alpha("black", 0.62) }
        contentItem: GridLayout {
            columns: 2; columnSpacing: 18; rowSpacing: 10
            PlainLabel { Layout.columnSpan: 2; text: qsTr("Keyboard"); font.bold: true; font.pixelSize: 18 }
            MonoLabel { text: "Ctrl+F" }
            PlainLabel { text: qsTr("Search icons") }
            MonoLabel { text: "Space" }
            PlainLabel { text: qsTr("Generate or apply icons (asks first)") }
            MonoLabel { text: "Enter" }
            PlainLabel { text: qsTr("Regenerate selected icon (asks first)") }
            MonoLabel { text: "Esc" }
            PlainLabel { text: qsTr("Dismiss a dialog") }
            MonoLabel { text: "Q / Ctrl+Q" }
            PlainLabel { text: qsTr("Quit") }
        }
    }
    // -------------------------------------------------------------------------
    // Reusable native QML components styled strictly to the live Omarchy theme
    // -------------------------------------------------------------------------
    component PlainLabel: Label {
        // Names, slugs, and errors come from desktop files and subprocesses;
        // always rendered as plain text, never rich text.
        textFormat: Text.PlainText
        color: theme.foreground
        wrapMode: Text.Wrap
    }

    component MonoLabel: Label {
        textFormat: Text.PlainText
        color: theme.dimForeground
        font.family: "monospace"
        font.pixelSize: 11
    }

    component StatusPill: Rectangle {
        id: pill
        property alias text: pillText.text
        property bool accented: false
        property bool muted: false
        implicitWidth: pillText.implicitWidth + 14
        implicitHeight: 20
        radius: Math.min(height / 2, win.controlRadius)
        color: accented ? theme.accent : (muted ? win.subtleFill : win.hoverFill)
        border.width: accented ? 0 : 1
        border.color: accented ? "transparent" : win.subtleBorder

        Label {
            id: pillText
            anchors.centerIn: parent
            textFormat: Text.PlainText
            font.family: "monospace"
            font.pixelSize: 10
            font.bold: pill.accented
            color: pill.accented ? theme.accentForeground
                 : pill.muted ? theme.dimForeground : theme.foreground
        }
    }

    component ThemeSwatch: Rectangle {
        id: swatch
        property string bgHex: ""
        property string accentHex: ""
        property int size: 26
        implicitWidth: size
        implicitHeight: size
        radius: win.swatchRadius
        color: win.swatchColor(bgHex, theme.background)
        border.width: 1
        border.color: win.subtleBorder

        Rectangle {
            width: Math.max(8, Math.round(swatch.size * 0.38))
            height: width
            anchors.right: parent.right
            anchors.bottom: parent.bottom
            anchors.margins: Math.max(3, Math.round(swatch.size * 0.14))
            radius: Math.min(width / 2, win.swatchRadius)
            color: win.swatchColor(swatch.accentHex, theme.accent)
        }
    }

    component ActionButton: Button {
        id: control
        property bool primary: false
        property bool danger: false
        property bool compact: false
        topPadding: compact ? 5 : 8
        bottomPadding: compact ? 5 : 8
        leftPadding: compact ? 12 : 16
        rightPadding: compact ? 12 : 16
        focusPolicy: Qt.StrongFocus

        contentItem: Label {
            text: control.text
            textFormat: Text.PlainText
            font.pixelSize: control.compact ? 12 : 13
            font.bold: control.primary || control.danger
            horizontalAlignment: Text.AlignHCenter
            verticalAlignment: Text.AlignVCenter
            elide: Text.ElideRight
            color: control.primary ? theme.accentForeground
                 : control.danger ? theme.danger
                 : theme.foreground
            opacity: control.enabled ? 1.0 : 0.42
        }

        background: Rectangle {
            implicitHeight: control.compact ? 32 : 36
            radius: win.controlRadius
            color: control.primary ? theme.accent
                 : control.danger ? (control.down ? Qt.alpha(theme.danger, 0.24) : control.hovered ? Qt.alpha(theme.danger, 0.18) : win.dangerTint)
                 : control.down ? win.pressFill
                 : control.hovered ? win.hoverFill
                 : "transparent"
            opacity: control.enabled ? (control.primary && control.down ? 0.84 : 1.0) : 0.42
            border.width: control.visualFocus ? 2 : (control.primary ? 0 : 1)
            border.color: control.visualFocus ? theme.foreground
                        : control.danger ? Qt.alpha(theme.danger, 0.55)
                        : win.subtleBorder
        }
    }

    component IconButton: Button {
        id: iconBtn
        property string glyph: ""
        property string tip: ""
        implicitWidth: 32
        implicitHeight: 32
        padding: 0
        focusPolicy: Qt.StrongFocus
        Accessible.name: tip

        contentItem: Label {
            text: iconBtn.glyph
            textFormat: Text.PlainText
            font.pixelSize: 15
            horizontalAlignment: Text.AlignHCenter
            verticalAlignment: Text.AlignVCenter
            color: theme.foreground
            opacity: iconBtn.enabled ? 1.0 : 0.38
        }

        background: Rectangle {
            radius: win.controlRadius
            color: iconBtn.down ? win.pressFill
                 : iconBtn.hovered ? win.hoverFill
                 : "transparent"
            border.width: iconBtn.visualFocus ? 2 : 1
            border.color: iconBtn.visualFocus ? theme.foreground : win.subtleBorder
            opacity: iconBtn.enabled ? 1.0 : 0.45
        }

        ToolTip {
            visible: iconBtn.hovered && iconBtn.tip !== ""
            delay: 450
            contentItem: Label {
                text: iconBtn.tip
                textFormat: Text.PlainText
                font.pixelSize: 12
                color: theme.foreground
            }
            background: Rectangle {
                color: theme.surface
                border.color: win.subtleBorder
                border.width: 1
                radius: win.controlRadius
            }
        }
    }

    component ThemedCheckBox: CheckBox {
        id: cb
        padding: 0
        spacing: 8
        focusPolicy: Qt.StrongFocus

        indicator: Rectangle {
            implicitWidth: 18
            implicitHeight: 18
            x: cb.leftPadding
            y: parent.height / 2 - height / 2
            radius: Math.min(4, win.controlRadius)
            color: cb.checked ? theme.accent : theme.background
            border.width: cb.visualFocus ? 2 : 1
            border.color: cb.visualFocus ? theme.foreground
                        : cb.checked ? theme.accent
                        : win.subtleBorder

            Label {
                anchors.centerIn: parent
                visible: cb.checked
                text: "✓"
                textFormat: Text.PlainText
                font.pixelSize: 12
                font.bold: true
                color: theme.accentForeground
            }
        }

        contentItem: Label {
            leftPadding: cb.indicator.width + cb.spacing
            text: cb.text
            textFormat: Text.PlainText
            font.pixelSize: 13
            color: theme.foreground
            verticalAlignment: Text.AlignVCenter
            wrapMode: Text.Wrap
            opacity: cb.enabled ? 1.0 : 0.45
        }
    }

    component ThemedScrollBar: ScrollBar {
        id: sb
        policy: ScrollBar.AsNeeded
        implicitWidth: 8
        padding: 1
        background: Item {}
        contentItem: Rectangle {
            implicitWidth: 6
            radius: Math.min(3, win.controlRadius)
            color: sb.pressed ? Qt.alpha(theme.foreground, 0.42)
                 : sb.hovered ? Qt.alpha(theme.foreground, 0.30)
                 : Qt.alpha(theme.foreground, 0.18)
            visible: sb.size < 1.0
        }
    }

    component DialogPanel: Rectangle {
        color: theme.surface
        radius: win.panelRadius
        border.color: win.subtleBorder
        border.width: 1
    }

    component FilterTab: Button {
        id: ftab
        property string tabKey: ""
        property string tabLabel: ""
        property int tabCount: 0
        readonly property bool active: win.filterMode === tabKey
        implicitHeight: 26
        leftPadding: 9
        rightPadding: 9
        topPadding: 0
        bottomPadding: 0
        focusPolicy: Qt.StrongFocus
        onClicked: win.filterMode = tabKey

        contentItem: RowLayout {
            spacing: 5
            Label {
                text: ftab.tabLabel
                textFormat: Text.PlainText
                font.pixelSize: 12
                font.bold: ftab.active
                color: ftab.active ? theme.accentForeground : theme.foreground
            }
            Label {
                visible: win.width >= 660
                text: String(ftab.tabCount)
                textFormat: Text.PlainText
                font.family: "monospace"
                font.pixelSize: 10
                color: ftab.active ? theme.accentForeground : theme.dimForeground
                opacity: ftab.active ? 0.9 : 0.85
            }
        }

        background: Rectangle {
            radius: Math.max(0, win.controlRadius - 2)
            color: ftab.active ? theme.accent
                 : ftab.down ? win.pressFill
                 : ftab.hovered ? win.hoverFill
                 : "transparent"
            border.width: ftab.visualFocus ? 1.5 : 0
            border.color: theme.foreground
        }
    }

    component ReloadableImage: Image {
        id: rimg
        property url targetSource: ""
        property int epoch: 0
        cache: false
        asynchronous: true
        fillMode: Image.PreserveAspectFit
        onTargetSourceChanged: source = targetSource
        onEpochChanged: {
            if (targetSource.toString() !== "") {
                source = ""
                source = targetSource
            }
        }
        Component.onCompleted: source = targetSource
    }

    // -------------------------------------------------------------------------
    // Root Workspace Container (RTL-aware)
    // -------------------------------------------------------------------------
    Item {
        anchors.fill: parent
        LayoutMirroring.enabled: Qt.application.layoutDirection === Qt.RightToLeft
        LayoutMirroring.childrenInherit: true

        ColumnLayout {
            anchors.fill: parent
            spacing: 0

            // =================================================================
            // TOP TOOLBAR
            // =================================================================
            Rectangle {
                Layout.fillWidth: true
                Layout.preferredHeight: 50
                color: theme.surface

                RowLayout {
                    anchors.fill: parent
                    anchors.leftMargin: 16
                    anchors.rightMargin: 14
                    spacing: 10

                    // Brand mark (geometric icon grid motif)
                    RowLayout {
                        spacing: 9

                        Rectangle {
                            Layout.preferredWidth: 22
                            Layout.preferredHeight: 22
                            radius: win.swatchRadius
                            color: theme.background
                            border.width: 1
                            border.color: win.subtleBorder

                            Grid {
                                anchors.centerIn: parent
                                columns: 2
                                spacing: 2
                                Rectangle { width: 6; height: 6; radius: Math.min(1, win.swatchRadius); color: theme.accent }
                                Rectangle { width: 6; height: 6; radius: Math.min(1, win.swatchRadius); color: Qt.alpha(theme.foreground, 0.45) }
                                Rectangle { width: 6; height: 6; radius: Math.min(1, win.swatchRadius); color: Qt.alpha(theme.foreground, 0.45) }
                                Rectangle { width: 6; height: 6; radius: Math.min(1, win.swatchRadius); color: Qt.alpha(theme.foreground, 0.85) }
                            }
                        }

                        PlainLabel {
                            text: "Themify"
                            font.pixelSize: 15
                            font.bold: true
                            font.letterSpacing: -0.2
                            wrapMode: Text.NoWrap
                        }
                    }

                    // Compact theme selector (visible when sidebar hides under 980px)
                    Rectangle {
                        visible: win.compactSidebar
                        Layout.preferredWidth: 1
                        Layout.preferredHeight: 20
                        color: win.hairline
                    }

                    ComboBox {
                        id: themeCombo
                                objectName: "themeCombo"
                        visible: win.compactSidebar
                        enabled: !backend.busy && count > 0
                        model: backend.libraryThemes
                        Layout.preferredWidth: Math.min(205, Math.max(138, Math.floor(win.width * 0.28)))
                        Layout.preferredHeight: 32
                        padding: 0
                        leftPadding: 0
                        rightPadding: 0
                        topPadding: 0
                        bottomPadding: 0
                        focusPolicy: Qt.StrongFocus
                        Accessible.name: qsTr("Select theme")

                        function syncIndex() {
                            var idx = win.selectedThemeIndex
                            if (idx >= 0 && idx < count && currentIndex !== idx)
                                currentIndex = idx
                        }

                        Component.onCompleted: syncIndex()
                        onCountChanged: syncIndex()

                        Connections {
                            target: win
                            function onSelectedThemeIndexChanged() { themeCombo.syncIndex() }
                            function on_ObservedReadyChanged() { if (backend.ready) themeCombo.syncIndex() }
                            function on_ObservedBusyChanged() { if (!backend.busy) themeCombo.syncIndex() }
                        }

                        onActivated: (index) => {
                            if (backend.busy) {
                                syncIndex()
                                return
                            }
                            var list = backend.libraryThemes
                            if (list && index >= 0 && index < list.length) {
                                var slug = list[index].slug
                                if (slug && slug !== backend.selectedTheme)
                                    backend.selectTheme(slug)
                            }
                        }

                        contentItem: RowLayout {
                            spacing: 7

                            ThemeSwatch {
                                Layout.leftMargin: 8
                                size: 16
                                bgHex: backend.canvasBackground
                                accentHex: backend.canvasAccent
                            }

                            Label {
                                Layout.fillWidth: true
                                Layout.rightMargin: 22
                                text: win.selectedThemeDisplay
                                textFormat: Text.PlainText
                                font.pixelSize: 12
                                font.bold: true
                                color: theme.foreground
                                elide: Text.ElideRight
                                verticalAlignment: Text.AlignVCenter
                                opacity: themeCombo.enabled ? 1.0 : 0.45
                            }
                        }

                        indicator: Label {
                            x: themeCombo.width - width - 9
                            y: (themeCombo.height - height) / 2
                            text: "▾"
                            textFormat: Text.PlainText
                            font.pixelSize: 11
                            color: theme.dimForeground
                            opacity: themeCombo.enabled ? 1.0 : 0.4
                        }

                        background: Rectangle {
                            radius: win.controlRadius
                            color: themeCombo.hovered && themeCombo.enabled ? win.hoverFill : theme.background
                            border.width: themeCombo.visualFocus ? 2 : 1
                            border.color: themeCombo.visualFocus ? theme.accent : win.subtleBorder
                        }

                        delegate: ItemDelegate {
                            id: themeComboDel
                            required property var modelData
                            required property int index
                            width: ListView.view ? ListView.view.width : themeCombo.width
                            implicitHeight: 36
                            leftPadding: 8
                            rightPadding: 8
                            topPadding: 4
                            bottomPadding: 4
                            highlighted: themeCombo.highlightedIndex === index

                            contentItem: RowLayout {
                                spacing: 8
                                ThemeSwatch {
                                    size: 18
                                    bgHex: themeComboDel.modelData ? (themeComboDel.modelData.background || "") : ""
                                    accentHex: themeComboDel.modelData ? (themeComboDel.modelData.accent || "") : ""
                                }
                                Label {
                                    Layout.fillWidth: true
                                    text: themeComboDel.modelData ? ((themeComboDel.modelData.name && themeComboDel.modelData.name !== "") ? themeComboDel.modelData.name : themeComboDel.modelData.slug) : ""
                                    textFormat: Text.PlainText
                                    font.pixelSize: 12
                                    font.bold: themeComboDel.modelData && themeComboDel.modelData.slug === backend.selectedTheme
                                    color: theme.foreground
                                    elide: Text.ElideRight
                                }
                                StatusPill {
                                    visible: themeComboDel.modelData && !!themeComboDel.modelData.current
                                    text: qsTr("Active")
                                    accented: true
                                }
                                MonoLabel {
                                    text: themeComboDel.modelData ? String(themeComboDel.modelData.count) : ""
                                }
                            }

                            background: Rectangle {
                                radius: Math.max(0, win.controlRadius - 2)
                                color: (themeComboDel.modelData && themeComboDel.modelData.slug === backend.selectedTheme) ? win.accentTint
                                     : themeComboDel.highlighted ? win.hoverFill
                                     : "transparent"
                            }
                        }

                        popup: Popup {
                            y: themeCombo.height + 4
                            width: Math.max(themeCombo.width, 236)
                            implicitHeight: Math.min(Math.max(themePopupList.contentHeight, Math.max(1, themeCombo.count) * 36) + 10, 320)
                            padding: 5

                            contentItem: ListView {
                                id: themePopupList
                                clip: true
                                model: themeCombo.popup.visible ? themeCombo.delegateModel : null
                                currentIndex: themeCombo.highlightedIndex
                                ScrollBar.vertical: ThemedScrollBar {}
                            }

                            background: DialogPanel {}
                        }
                    }

                    Item { Layout.fillWidth: true }

                    // AI provider label + ComboBox
                    RowLayout {
                        spacing: 7

                        MonoLabel {
                            visible: win.width >= 680
                            text: qsTr("AI")
                            font.letterSpacing: 0.6
                        }

                        ComboBox {
                            id: providerCombo
                                objectName: "providerCombo"
                            enabled: !backend.busy
                            model: win.providerModel
                            Layout.preferredWidth: 158
                            Layout.preferredHeight: 32
                            padding: 0
                            leftPadding: 0
                            rightPadding: 0
                            topPadding: 0
                            bottomPadding: 0
                            focusPolicy: Qt.StrongFocus
                            Accessible.name: qsTr("AI provider")

                            function syncIndex() {
                                var idx = win.providerIndex
                                if (idx >= 0 && idx < count && currentIndex !== idx)
                                    currentIndex = idx
                            }

                            Component.onCompleted: syncIndex()
                            onCountChanged: syncIndex()

                            Connections {
                                target: win
                                function onProviderIndexChanged() { providerCombo.syncIndex() }
                                function on_ObservedReadyChanged() { if (backend.ready) providerCombo.syncIndex() }
                                function on_ObservedBusyChanged() { if (!backend.busy) providerCombo.syncIndex() }
                            }

                            onActivated: (index) => {
                                if (backend.busy) {
                                    syncIndex()
                                    return
                                }
                                if (index >= 0 && index < win.providerModel.length) {
                                    var val = win.providerModel[index].value
                                    if (val !== backend.providerChoice)
                                        backend.setProviderChoice(val)
                                }
                            }

                            contentItem: Label {
                                leftPadding: 10
                                rightPadding: 24
                                text: (providerCombo.currentIndex >= 0 && providerCombo.currentIndex < win.providerModel.length)
                                    ? win.providerModel[providerCombo.currentIndex].text
                                    : qsTr("Omarchy default")
                                textFormat: Text.PlainText
                                font.pixelSize: 12
                                color: theme.foreground
                                elide: Text.ElideRight
                                verticalAlignment: Text.AlignVCenter
                                opacity: providerCombo.enabled ? 1.0 : 0.45
                            }

                            indicator: Label {
                                x: providerCombo.width - width - 9
                                y: (providerCombo.height - height) / 2
                                text: "▾"
                                textFormat: Text.PlainText
                                font.pixelSize: 11
                                color: theme.dimForeground
                                opacity: providerCombo.enabled ? 1.0 : 0.4
                            }

                            background: Rectangle {
                                radius: win.controlRadius
                                color: providerCombo.hovered && providerCombo.enabled ? win.hoverFill : theme.background
                                border.width: providerCombo.visualFocus ? 2 : 1
                                border.color: backend.ready && backend.providerError !== "" ? theme.danger
                                            : providerCombo.visualFocus ? theme.accent
                                            : win.subtleBorder
                            }

                            delegate: ItemDelegate {
                                id: providerDel
                                required property var modelData
                                required property int index
                                width: ListView.view ? ListView.view.width : providerCombo.width
                                implicitHeight: 34
                                leftPadding: 8
                                rightPadding: 8
                                topPadding: 4
                                bottomPadding: 4
                                highlighted: providerCombo.highlightedIndex === index

                                contentItem: RowLayout {
                                    spacing: 6
                                    Label {
                                        Layout.fillWidth: true
                                        text: providerDel.modelData ? providerDel.modelData.text : ""
                                        textFormat: Text.PlainText
                                        font.pixelSize: 12
                                        font.bold: providerDel.modelData && providerDel.modelData.value === backend.providerChoice
                                        color: theme.foreground
                                        elide: Text.ElideRight
                                    }
                                    MonoLabel {
                                        visible: providerDel.modelData && providerDel.modelData.value === "default" && backend.provider !== ""
                                        text: backend.provider
                                    }
                                }

                                background: Rectangle {
                                    radius: Math.max(0, win.controlRadius - 2)
                                    color: (providerDel.modelData && providerDel.modelData.value === backend.providerChoice) ? win.accentTint
                                         : providerDel.highlighted ? win.hoverFill
                                         : "transparent"
                                }
                            }

                            popup: Popup {
                                y: providerCombo.height + 4
                                width: Math.max(providerCombo.width, 200)
                                implicitHeight: Math.max(providerPopupList.contentHeight, win.providerModel.length * 34) + 10
                                padding: 5

                                contentItem: ListView {
                                    id: providerPopupList
                                    clip: true
                                    model: providerCombo.popup.visible ? providerCombo.delegateModel : null
                                    currentIndex: providerCombo.highlightedIndex
                                }

                                background: DialogPanel {}
                            }

                            ToolTip {
                                visible: providerCombo.hovered && (backend.provider !== "" || backend.providerError !== "")
                                delay: 450
                                contentItem: Label {
                                    text: backend.providerError !== "" ? backend.providerError
                                        : qsTr("Resolved provider: %1").arg(backend.provider)
                                    textFormat: Text.PlainText
                                    font.pixelSize: 12
                                    color: backend.providerError !== "" ? theme.danger : theme.foreground
                                }
                                background: Rectangle {
                                    color: theme.surface
                                    border.color: win.subtleBorder
                                    border.width: 1
                                    radius: win.controlRadius
                                }
                            }
                        }
                    }

                    IconButton {
                        glyph: "↻"
                        tip: qsTr("Refresh apps and themes")
                        enabled: !backend.busy
                        onClicked: backend.refresh()
                    }

                    IconButton {
                        id: moreButton
                        glyph: "⋯"
                        tip: qsTr("More actions")
                        onClicked: moreMenu.opened ? moreMenu.close() : moreMenu.open()

                        Menu {
                            id: moreMenu
                            y: moreButton.height + 4
                            x: moreButton.width - width
                            padding: 4
                            implicitWidth: 210

                            background: DialogPanel {}

                            MenuItem {
                                id: restoreMenuItem
                                enabled: backend.managed > 0 && !backend.busy
                                leftPadding: 10
                                rightPadding: 10
                                topPadding: 7
                                bottomPadding: 7
                                text: qsTr("Restore originals")
                                onTriggered: backend.restore()

                                contentItem: ColumnLayout {
                                    spacing: 1
                                    Label {
                                        text: restoreMenuItem.text
                                        textFormat: Text.PlainText
                                        font.pixelSize: 12
                                        color: theme.foreground
                                        opacity: restoreMenuItem.enabled ? 1.0 : 0.42
                                    }
                                    MonoLabel {
                                        text: backend.managed > 0
                                            ? qsTr("%1 managed icon(s)").arg(backend.managed)
                                            : qsTr("Originals already in use")
                                        font.pixelSize: 10
                                        opacity: restoreMenuItem.enabled ? 0.9 : 0.45
                                    }
                                }

                                background: Rectangle {
                                    radius: Math.max(0, win.controlRadius - 2)
                                    color: restoreMenuItem.highlighted && restoreMenuItem.enabled ? win.hoverFill : "transparent"
                                }
                            }

                            MenuItem {
                                id: refreshMenuItem
                                enabled: !backend.busy
                                leftPadding: 10
                                rightPadding: 10
                                topPadding: 7
                                bottomPadding: 7
                                text: qsTr("Refresh library")
                                onTriggered: backend.refresh()

                                contentItem: Label {
                                    text: refreshMenuItem.text
                                    textFormat: Text.PlainText
                                    font.pixelSize: 12
                                    color: theme.foreground
                                    opacity: refreshMenuItem.enabled ? 1.0 : 0.42
                                    verticalAlignment: Text.AlignVCenter
                                }

                                background: Rectangle {
                                    radius: Math.max(0, win.controlRadius - 2)
                                    color: refreshMenuItem.highlighted && refreshMenuItem.enabled ? win.hoverFill : "transparent"
                                }
                            }
                        }
                    }
                }

                // Bottom toolbar hairline
                Rectangle {
                    anchors.left: parent.left
                    anchors.right: parent.right
                    anchors.bottom: parent.bottom
                    height: 1
                    color: win.hairline
                }
            }

            // =================================================================
            // MAIN 3-PANE WORKSHOP BODY
            // =================================================================
            RowLayout {
                Layout.fillWidth: true
                Layout.fillHeight: true
                spacing: 0

                // -------------------------------------------------------------
                // LEFT SIDEBAR: THEME LIBRARY (hidden under 980px)
                // -------------------------------------------------------------
                Rectangle {
                    visible: !win.compactSidebar
                    Layout.preferredWidth: 230
                    Layout.fillHeight: true
                    color: theme.surface

                    ColumnLayout {
                        anchors.fill: parent
                        spacing: 0

                        // Sidebar section header
                        RowLayout {
                            Layout.fillWidth: true
                            Layout.leftMargin: 14
                            Layout.rightMargin: 14
                            Layout.topMargin: 12
                            Layout.bottomMargin: 8

                            MonoLabel {
                                text: qsTr("THEMES")
                                font.letterSpacing: 0.9
                                font.bold: true
                            }
                            Item { Layout.fillWidth: true }
                            MonoLabel {
                                text: backend.libraryThemes ? String(backend.libraryThemes.length) : "0"
                            }
                        }

                        // Scrollable theme list
                        ListView {
                            id: themeList
                            Layout.fillWidth: true
                            Layout.fillHeight: true
                            clip: true
                            model: backend.libraryThemes
                            boundsBehavior: Flickable.StopAtBounds
                            spacing: 1
                            ScrollBar.vertical: ThemedScrollBar {}

                            delegate: ItemDelegate {
                                id: themeRow
                                required property var modelData
                                required property int index
                                readonly property bool isSelected: modelData && modelData.slug === backend.selectedTheme
                                readonly property bool isCurrent: modelData && !!modelData.current
                                width: ListView.view ? ListView.view.width : 230
                                implicitHeight: 48
                                enabled: !backend.busy
                                leftPadding: 14
                                rightPadding: 14
                                topPadding: 0
                                bottomPadding: 0
                                hoverEnabled: true
                                Accessible.name: modelData ? ((modelData.name || modelData.slug) + (isCurrent ? " " + qsTr("(active desktop)") : "")) : ""

                                onClicked: {
                                    if (!backend.busy && modelData && modelData.slug !== backend.selectedTheme)
                                        backend.selectTheme(modelData.slug)
                                }

                                background: Rectangle {
                                    color: themeRow.isSelected ? win.accentTint
                                         : themeRow.down ? win.pressFill
                                         : themeRow.hovered ? win.hoverFill
                                         : "transparent"

                                    // Left accent bar for selected theme
                                    Rectangle {
                                        visible: themeRow.isSelected
                                        anchors.left: parent.left
                                        anchors.top: parent.top
                                        anchors.bottom: parent.bottom
                                        anchors.topMargin: 6
                                        anchors.bottomMargin: 6
                                        width: 3
                                        radius: Math.min(2, win.swatchRadius)
                                        color: theme.accent
                                    }
                                }

                                contentItem: RowLayout {
                                    spacing: 10
                                    opacity: themeRow.enabled ? 1.0 : 0.55

                                    ThemeSwatch {
                                        size: 26
                                        bgHex: themeRow.modelData ? (themeRow.modelData.background || "") : ""
                                        accentHex: themeRow.modelData ? (themeRow.modelData.accent || "") : ""
                                    }

                                    ColumnLayout {
                                        Layout.fillWidth: true
                                        spacing: 2

                                        Label {
                                            Layout.fillWidth: true
                                            text: themeRow.modelData
                                                ? ((themeRow.modelData.name && themeRow.modelData.name !== "") ? themeRow.modelData.name : themeRow.modelData.slug)
                                                : ""
                                            textFormat: Text.PlainText
                                            font.pixelSize: 13
                                            font.bold: themeRow.isSelected
                                            color: theme.foreground
                                            elide: Text.ElideRight
                                        }

                                        RowLayout {
                                            Layout.fillWidth: true
                                            spacing: 5

                                            Rectangle {
                                                visible: themeRow.isCurrent
                                                Layout.preferredWidth: 6
                                                Layout.preferredHeight: 6
                                                radius: 3
                                                color: theme.accent
                                            }

                                            MonoLabel {
                                                Layout.fillWidth: true
                                                font.pixelSize: 10
                                                color: themeRow.isCurrent ? theme.foreground : theme.dimForeground
                                                elide: Text.ElideRight
                                                text: themeRow.isCurrent ? qsTr("Active desktop")
                                                    : (themeRow.modelData && themeRow.modelData.bundled) ? qsTr("Bundled")
                                                    : themeRow.modelData.count > 0 ? qsTr("Local library") : qsTr("No artwork yet")
                                            }
                                        }
                                    }

                                    MonoLabel {
                                        text: themeRow.modelData ? String(themeRow.modelData.count) : "0"
                                        color: themeRow.isSelected ? theme.foreground : theme.dimForeground
                                        font.bold: themeRow.isSelected
                                    }
                                }
                            }

                            Label {
                                anchors.centerIn: parent
                                width: parent.width - 28
                                visible: themeList.count === 0
                                horizontalAlignment: Text.AlignHCenter
                                textFormat: Text.PlainText
                                wrapMode: Text.Wrap
                                font.pixelSize: 12
                                color: theme.dimForeground
                                text: backend.ready ? qsTr("No themes found") : qsTr("Loading themes…")
                            }
                        }

                        // Sidebar footer: desktop state + quick Restore originals
                        Rectangle {
                            Layout.fillWidth: true
                            Layout.preferredHeight: 1
                            color: win.hairline
                        }

                        ColumnLayout {
                            Layout.fillWidth: true
                            Layout.margins: 12
                            spacing: 6

                            RowLayout {
                                Layout.fillWidth: true
                                spacing: 6
                                MonoLabel {
                                    text: qsTr("DESKTOP")
                                    font.letterSpacing: 0.8
                                    font.bold: true
                                }
                                Item { Layout.fillWidth: true }
                                MonoLabel {
                                    visible: backend.ready
                                    text: qsTr("%1/%2").arg(backend.cached).arg(backend.total)
                                }
                            }

                            Label {
                                Layout.fillWidth: true
                                textFormat: Text.PlainText
                                font.pixelSize: 12
                                font.bold: true
                                color: theme.foreground
                                elide: Text.ElideRight
                                text: win.desktopThemeDisplay
                            }

                            Label {
                                Layout.fillWidth: true
                                textFormat: Text.PlainText
                                font.pixelSize: 11
                                color: theme.dimForeground
                                wrapMode: Text.Wrap
                                text: !backend.ready ? qsTr("Scanning apps…")
                                    : backend.applied ? qsTr("Generated icons are in use.")
                                    : backend.managed > 0 ? qsTr("Another theme's icons are in use.")
                                    : qsTr("Original icons are in use.")
                            }

                            ActionButton {
                                visible: backend.managed > 0
                                Layout.fillWidth: true
                                Layout.topMargin: 2
                                compact: true
                                enabled: !backend.busy
                                text: qsTr("Restore originals")
                                onClicked: backend.restore()
                            }
                        }
                    }

                    // Right sidebar hairline
                    Rectangle {
                        anchors.top: parent.top
                        anchors.bottom: parent.bottom
                        anchors.right: parent.right
                        width: 1
                        color: win.hairline
                    }
                }

                // -------------------------------------------------------------
                // CENTER MAIN WORKSPACE: HEADER + FILTERS + ICON GRID + COMPACT INSPECTOR
                // -------------------------------------------------------------
                ColumnLayout {
                    Layout.fillWidth: true
                    Layout.fillHeight: true
                    spacing: 0

                    // Selected theme header & primary actions
                    Rectangle {
                        id: headerContainer
                        readonly property bool stacked: width < 520 || (backend.selectedCurrent && backend.cached > 0 && backend.selectedMissing > 0 && width < 680)
                        Layout.fillWidth: true
                        implicitHeight: headerGrid.implicitHeight + 22
                        color: theme.background

                        GridLayout {
                            id: headerGrid
                            anchors.left: parent.left
                            anchors.right: parent.right
                            anchors.top: parent.top
                            anchors.leftMargin: 18
                            anchors.rightMargin: 18
                            anchors.topMargin: 11
                            columns: headerContainer.stacked ? 1 : 2
                            columnSpacing: 12
                            rowSpacing: 8

                            RowLayout {
                                Layout.fillWidth: true
                                spacing: 11

                                ThemeSwatch {
                                    visible: !win.compactSidebar
                                    size: 30
                                    bgHex: backend.canvasBackground
                                    accentHex: backend.canvasAccent
                                }

                                ColumnLayout {
                                    Layout.fillWidth: true
                                    spacing: 3

                                    RowLayout {
                                        Layout.fillWidth: true
                                        spacing: 8

                                        Label {
                                            Layout.preferredWidth: implicitWidth
                                            Layout.maximumWidth: Math.max(90, headerContainer.width - 220)
                                            text: win.selectedThemeDisplay
                                            textFormat: Text.PlainText
                                            font.pixelSize: 16
                                            font.bold: true
                                            color: theme.foreground
                                            elide: Text.ElideRight
                                        }

                                        StatusPill {
                                            visible: backend.ready && backend.selectedTheme !== ""
                                            text: backend.selectedCurrent ? qsTr("Active desktop") : qsTr("Previewing")
                                            accented: backend.selectedCurrent
                                            muted: !backend.selectedCurrent
                                        }

                                        // Quick jump back to active desktop theme when previewing another
                                        Button {
                                            id: jumpActiveBtn
                                            visible: backend.ready && !backend.selectedCurrent && backend.themeName !== "" && headerContainer.width >= 500
                                            enabled: !backend.busy
                                            padding: 4
                                            leftPadding: 8
                                            rightPadding: 8
                                            focusPolicy: Qt.StrongFocus
                                            onClicked: backend.selectTheme(backend.themeName)

                                            contentItem: Label {
                                                text: qsTr("Back to active")
                                                textFormat: Text.PlainText
                                                font.pixelSize: 11
                                                color: theme.foreground
                                                opacity: jumpActiveBtn.enabled ? 0.85 : 0.4
                                            }

                                            background: Rectangle {
                                                radius: win.controlRadius
                                                color: jumpActiveBtn.down ? win.pressFill
                                                     : jumpActiveBtn.hovered ? win.hoverFill
                                                     : "transparent"
                                                border.width: jumpActiveBtn.visualFocus ? 2 : 0
                                                border.color: theme.foreground
                                            }
                                        }

                                        Item { Layout.fillWidth: true }
                                    }

                                    MonoLabel {
                                        Layout.fillWidth: true
                                        elide: Text.ElideRight
                                        text: {
                                            if (!backend.ready)
                                                return qsTr("Scanning installed apps…")
                                            var counts = qsTr("%1 ready · %2 missing").arg(backend.selectedCached).arg(backend.selectedMissing)
                                            if (backend.selectedCurrent) {
                                                var desk = backend.applied ? qsTr("applied on desktop")
                                                         : backend.managed > 0 ? qsTr("other theme on desktop")
                                                         : qsTr("originals on desktop")
                                                return counts + " · " + desk
                                            }
                                            return backend.themeName !== ""
                                                ? counts + " · " + qsTr("desktop: %1").arg(win.desktopThemeDisplay)
                                                : counts
                                        }
                                    }
                                }
                            }

                            // Primary actions for selected theme
                            RowLayout {
                                Layout.alignment: headerContainer.stacked ? Qt.AlignLeft : (Qt.AlignRight | Qt.AlignVCenter)
                                spacing: 8

                                ActionButton {
                                    visible: backend.generating
                                    danger: true
                                    compact: true
                                    text: qsTr("Stop")
                                    onClicked: backend.stop()
                                }

                                ActionButton {
                                    visible: !backend.generating && backend.selectedCurrent && backend.cached > 0
                                    primary: backend.selectedMissing === 0 && !backend.applied
                                    compact: true
                                    enabled: backend.ready && !backend.busy && backend.cacheKey !== ""
                                    text: qsTr("Use on desktop…")
                                    onClicked: win.openConfirm("apply-cached", null, "")
                                }

                                ActionButton {
                                    visible: !backend.generating && backend.selectedMissing > 0
                                    primary: true
                                    compact: true
                                    enabled: backend.ready && !backend.busy && backend.selectedMissing > 0 && backend.selectedCacheKey !== ""
                                    text: qsTr("Generate missing…")
                                    onClicked: win.openConfirm("generate-missing", null, "")
                                }
                            }
                        }

                        Rectangle {
                            anchors.left: parent.left
                            anchors.right: parent.right
                            anchors.bottom: parent.bottom
                            height: 1
                            color: win.hairline
                        }
                    }

                    // Progress strip (only visible while backend.busy)
                    Rectangle {
                        visible: backend.busy
                        Layout.fillWidth: true
                        implicitHeight: progressContent.implicitHeight + 16
                        color: win.subtleFill

                        ColumnLayout {
                            id: progressContent
                            anchors.left: parent.left
                            anchors.right: parent.right
                            anchors.top: parent.top
                            anchors.leftMargin: 18
                            anchors.rightMargin: 18
                            anchors.topMargin: 8
                            spacing: 6

                            RowLayout {
                                Layout.fillWidth: true
                                spacing: 10

                                Label {
                                    Layout.fillWidth: true
                                    textFormat: Text.PlainText
                                    font.pixelSize: 12
                                    color: theme.foreground
                                    elide: Text.ElideRight
                                    text: !backend.generating ? qsTr("Updating launcher icons…")
                                        : backend.batchText !== ""
                                            ? qsTr("%1 drawing: %2").arg(win.resolvedProviderLabel()).arg(backend.batchText)
                                            : qsTr("Generating icons…")
                                }

                                MonoLabel {
                                    visible: backend.generating && backend.progressTotal > 0
                                    color: theme.foreground
                                    text: qsTr("%1 / %2").arg(backend.progressDone).arg(backend.progressTotal)
                                }
                            }

                            ProgressBar {
                                id: busyBar
                                Layout.fillWidth: true
                                indeterminate: !backend.generating
                                value: backend.progressTotal > 0 ? backend.progressDone / backend.progressTotal : 0
                                implicitHeight: 4
                                background: Rectangle {
                                    implicitHeight: 4
                                    radius: Math.min(2, win.swatchRadius)
                                    color: win.hairline
                                }
                                contentItem: Item {
                                    id: barTrack
                                    implicitHeight: 4

                                    Rectangle {
                                        visible: !busyBar.indeterminate
                                        x: 0
                                        width: busyBar.visualPosition * barTrack.width
                                        height: barTrack.height
                                        radius: Math.min(2, win.swatchRadius)
                                        color: theme.accent
                                    }

                                    Rectangle {
                                        visible: busyBar.indeterminate
                                        width: barTrack.width * 0.28
                                        height: barTrack.height
                                        radius: Math.min(2, win.swatchRadius)
                                        color: theme.accent

                                        SequentialAnimation on x {
                                            running: backend.busy && busyBar.indeterminate
                                            loops: Animation.Infinite
                                            NumberAnimation { from: 0; to: Math.max(0, barTrack.width * 0.72); duration: 900; easing.type: Easing.InOutQuad }
                                            NumberAnimation { from: Math.max(0, barTrack.width * 0.72); to: 0; duration: 900; easing.type: Easing.InOutQuad }
                                        }
                                    }
                                }
                            }
                        }

                        Rectangle {
                            anchors.left: parent.left
                            anchors.right: parent.right
                            anchors.bottom: parent.bottom
                            height: 1
                            color: win.hairline
                        }
                    }

                    // Error strip
                    Rectangle {
                        visible: win.activeErrorText !== ""
                        Layout.fillWidth: true
                        implicitHeight: errLabel.implicitHeight + 14
                        color: win.dangerTint

                        Rectangle {
                            anchors.left: parent.left
                            anchors.top: parent.top
                            anchors.bottom: parent.bottom
                            width: 3
                            color: theme.danger
                        }

                        PlainLabel {
                            id: errLabel
                            anchors.left: parent.left
                            anchors.right: parent.right
                            anchors.verticalCenter: parent.verticalCenter
                            anchors.leftMargin: 18
                            anchors.rightMargin: 18
                            font.pixelSize: 12
                            color: theme.danger
                            maximumLineCount: 3
                            elide: Text.ElideRight
                            text: win.activeErrorText
                        }

                        Rectangle {
                            anchors.left: parent.left
                            anchors.right: parent.right
                            anchors.bottom: parent.bottom
                            height: 1
                            color: win.hairline
                        }
                    }

                    // Notice / Interrupted strip
                    Rectangle {
                        readonly property string bannerText: backend.notice !== ""
                            ? backend.notice
                            : (backend.interrupted && !backend.busy
                                ? qsTr("The last generation was interrupted. Finished icons stay cached; generating again continues from there.")
                                : "")
                        visible: bannerText !== ""
                        Layout.fillWidth: true
                        implicitHeight: noticeLabel.implicitHeight + 14
                        color: win.subtleFill

                        Rectangle {
                            anchors.left: parent.left
                            anchors.top: parent.top
                            anchors.bottom: parent.bottom
                            width: 3
                            color: theme.accent
                        }

                        PlainLabel {
                            id: noticeLabel
                            anchors.left: parent.left
                            anchors.right: parent.right
                            anchors.verticalCenter: parent.verticalCenter
                            anchors.leftMargin: 18
                            anchors.rightMargin: 18
                            font.pixelSize: 12
                            color: theme.foreground
                            maximumLineCount: 2
                            elide: Text.ElideRight
                            text: parent.bannerText
                        }

                        Rectangle {
                            anchors.left: parent.left
                            anchors.right: parent.right
                            anchors.bottom: parent.bottom
                            height: 1
                            color: win.hairline
                        }
                    }

                    // Search & segmented filter bar
                    Rectangle {
                        Layout.fillWidth: true
                        Layout.preferredHeight: 48
                        color: theme.background

                        RowLayout {
                            anchors.fill: parent
                            anchors.leftMargin: 18
                            anchors.rightMargin: 18
                            spacing: 10

                            // Local search input (name or id)
                            TextField {
                                id: searchField
                                objectName: "searchField"
                                Layout.fillWidth: true
                                Layout.preferredHeight: 32
                                placeholderText: qsTr("Search apps by name or ID…  (Ctrl+F)")
                                font.pixelSize: 12
                                color: theme.foreground
                                placeholderTextColor: theme.dimForeground
                                selectionColor: theme.accent
                                selectedTextColor: theme.accentForeground
                                leftPadding: 11
                                rightPadding: clearSearchBtn.visible ? 30 : 10
                                verticalAlignment: TextInput.AlignVCenter
                                selectByMouse: true
                                Accessible.name: qsTr("Search apps")

                                onTextChanged: win.searchQuery = text

                                Keys.onEscapePressed: (event) => {
                                    if (text !== "") {
                                        text = ""
                                    } else {
                                        iconGrid.forceActiveFocus()
                                    }
                                    event.accepted = true
                                }

                                background: Rectangle {
                                    radius: win.controlRadius
                                    color: theme.surface
                                    border.width: searchField.activeFocus ? 1.5 : 1
                                    border.color: searchField.activeFocus ? theme.accent : win.subtleBorder
                                }

                                Button {
                                    id: clearSearchBtn
                                    visible: searchField.text !== ""
                                    anchors.right: parent.right
                                    anchors.verticalCenter: parent.verticalCenter
                                    anchors.rightMargin: 4
                                    width: 24
                                    height: 24
                                    padding: 0
                                    Accessible.name: qsTr("Clear search")
                                    onClicked: {
                                        searchField.text = ""
                                        searchField.forceActiveFocus()
                                    }

                                    contentItem: Label {
                                        text: "×"
                                        textFormat: Text.PlainText
                                        font.pixelSize: 14
                                        horizontalAlignment: Text.AlignHCenter
                                        verticalAlignment: Text.AlignVCenter
                                        color: theme.dimForeground
                                    }

                                    background: Rectangle {
                                        radius: win.controlRadius
                                        color: clearSearchBtn.hovered ? win.hoverFill : "transparent"
                                    }

                                    ToolTip {
                                        visible: clearSearchBtn.hovered
                                        delay: 450
                                        contentItem: Label {
                                            text: qsTr("Clear search")
                                            textFormat: Text.PlainText
                                            font.pixelSize: 12
                                            color: theme.foreground
                                        }
                                        background: Rectangle {
                                            color: theme.surface
                                            border.color: win.subtleBorder
                                            border.width: 1
                                            radius: win.controlRadius
                                        }
                                    }
                                }
                            }

                            // Segmented filter: All / Ready / Missing
                            Rectangle {
                                Layout.preferredHeight: 32
                                implicitWidth: filterRow.implicitWidth + 6
                                radius: win.controlRadius
                                color: theme.surface
                                border.width: 1
                                border.color: win.subtleBorder

                                RowLayout {
                                    id: filterRow
                                    anchors.centerIn: parent
                                    spacing: 2

                                    FilterTab {
                                        tabKey: "all"
                                        tabLabel: qsTr("All")
                                        tabCount: backend.libraryIcons ? backend.libraryIcons.length : 0
                                    }
                                    FilterTab {
                                        tabKey: "ready"
                                        tabLabel: qsTr("Ready")
                                        tabCount: backend.selectedCached
                                    }
                                    FilterTab {
                                        tabKey: "missing"
                                        tabLabel: qsTr("Missing")
                                        tabCount: backend.selectedMissing
                                    }
                                }
                            }
                        }

                        Rectangle {
                            anchors.left: parent.left
                            anchors.right: parent.right
                            anchors.bottom: parent.bottom
                            height: 1
                            color: win.hairline
                        }
                    }

                    // Generous Icon Grid
                    Item {
                        Layout.fillWidth: true
                        Layout.fillHeight: true

                        GridView {
                            id: iconGrid
                                objectName: "iconGrid"
                            anchors.fill: parent
                            anchors.leftMargin: 12
                            anchors.rightMargin: 12
                            topMargin: 12
                            bottomMargin: 12
                            clip: true
                            focus: true
                            boundsBehavior: Flickable.StopAtBounds
                            model: win.filteredIcons

                            readonly property int columnsCount: Math.max(2, Math.floor(Math.max(112, width) / 112))
                            cellWidth: Math.floor(Math.max(112, width) / columnsCount)
                            cellHeight: 132

                            ScrollBar.vertical: ThemedScrollBar {}

                            function moveSelection(delta) {
                                var count = win.filteredIcons.length
                                if (count === 0)
                                    return
                                var cur = win.selectedFilteredIndex
                                var next = cur < 0 ? 0 : Math.max(0, Math.min(count - 1, cur + delta))
                                win.selectedIconId = win.filteredIcons[next].id
                                positionViewAtIndex(next, GridView.Contain)
                            }

                            Keys.onPressed: (event) => {
                                if (win.anyModal)
                                    return
                                if (event.key === Qt.Key_Left) {
                                    moveSelection(-1)
                                    event.accepted = true
                                } else if (event.key === Qt.Key_Right) {
                                    moveSelection(1)
                                    event.accepted = true
                                } else if (event.key === Qt.Key_Up) {
                                    moveSelection(-columnsCount)
                                    event.accepted = true
                                } else if (event.key === Qt.Key_Down) {
                                    moveSelection(columnsCount)
                                    event.accepted = true
                                } else if (event.key === Qt.Key_Return || event.key === Qt.Key_Enter) {
                                    if (win.selectedIcon && backend.ready && !backend.busy && backend.selectedCacheKey !== "") {
                                        win.openConfirm("regenerate-one", win.selectedIcon, "")
                                        event.accepted = true
                                    }
                                }
                            }

                            delegate: Item {
                                id: cellRoot
                                required property var modelData
                                required property int index
                                readonly property bool isSelected: win.selectedIcon && modelData && win.selectedIcon.id === modelData.id
                                readonly property bool hasGenerated: modelData && !!modelData.cached && modelData.generated && modelData.generated.toString() !== ""
                                width: iconGrid.cellWidth
                                height: iconGrid.cellHeight

                                Rectangle {
                                    id: tile
                                    anchors.fill: parent
                                    anchors.margins: 4
                                    radius: win.cellRadius
                                    color: cellRoot.isSelected ? win.accentTint
                                         : cellArea.containsMouse ? win.hoverFill
                                         : "transparent"
                                    border.width: cellRoot.isSelected ? 2 : (cellArea.containsMouse ? 1 : 0)
                                    border.color: cellRoot.isSelected ? theme.accent : win.subtleBorder

                                    Behavior on color { ColorAnimation { duration: 110 } }

                                    ColumnLayout {
                                        anchors.fill: parent
                                        anchors.margins: 7
                                        spacing: 6

                                        // Icon stage (shows bespoke icon on target theme canvas when ready)
                                        Rectangle {
                                            Layout.alignment: Qt.AlignHCenter
                                            Layout.preferredWidth: 70
                                            Layout.preferredHeight: 70
                                            radius: win.cellRadius
                                            color: cellRoot.hasGenerated ? win.effectiveCanvasBg : win.subtleFill
                                            border.width: 1
                                            border.color: cellRoot.hasGenerated ? win.canvasSubtleBorder : win.hairline

                                            ReloadableImage {
                                                id: gridImg
                                                anchors.centerIn: parent
                                                width: 50
                                                height: 50
                                                sourceSize: Qt.size(100, 100)
                                                epoch: win.imageEpoch
                                                targetSource: cellRoot.hasGenerated
                                                    ? cellRoot.modelData.generated
                                                    : (cellRoot.modelData ? cellRoot.modelData.original : "")
                                                opacity: cellRoot.hasGenerated ? 1.0 : 0.68
                                            }

                                            // Fallback monogram when neither generated nor original icon loads
                                            Label {
                                                anchors.centerIn: parent
                                                visible: gridImg.status !== Image.Ready && gridImg.status !== Image.Loading
                                                text: win.iconMonogram(cellRoot.modelData)
                                                textFormat: Text.PlainText
                                                font.family: "monospace"
                                                font.pixelSize: 20
                                                font.bold: true
                                                color: cellRoot.hasGenerated ? win.canvasDimText : theme.dimForeground
                                            }

                                            // Installed / Missing micro-indicator
                                            Rectangle {
                                                visible: cellRoot.modelData && (cellRoot.modelData.installed || !cellRoot.modelData.cached)
                                                anchors.top: parent.top
                                                anchors.right: parent.right
                                                anchors.margins: 5
                                                width: cellRoot.modelData && cellRoot.modelData.installed ? 8 : 6
                                                height: width
                                                radius: width / 2
                                                color: cellRoot.modelData && cellRoot.modelData.installed
                                                    ? theme.accent
                                                    : "transparent"
                                                border.width: 1.5
                                                border.color: cellRoot.modelData && cellRoot.modelData.installed
                                                    ? win.effectiveCanvasBg
                                                    : Qt.alpha(theme.dimForeground, 0.7)
                                            }
                                        }

                                        // App display name
                                        Label {
                                            Layout.fillWidth: true
                                            Layout.fillHeight: true
                                            text: cellRoot.modelData
                                                ? ((cellRoot.modelData.name && cellRoot.modelData.name !== "") ? cellRoot.modelData.name : cellRoot.modelData.id)
                                                : ""
                                            textFormat: Text.PlainText
                                            font.pixelSize: 12
                                            font.bold: cellRoot.isSelected
                                            color: cellRoot.hasGenerated || cellRoot.isSelected ? theme.foreground : theme.dimForeground
                                            horizontalAlignment: Text.AlignHCenter
                                            verticalAlignment: Text.AlignTop
                                            wrapMode: Text.Wrap
                                            maximumLineCount: 2
                                            elide: Text.ElideRight
                                            lineHeight: 1.15
                                        }
                                    }

                                    MouseArea {
                                        id: cellArea
                                        anchors.fill: parent
                                        hoverEnabled: true
                                        onClicked: {
                                            if (cellRoot.modelData) {
                                                win.selectedIconId = cellRoot.modelData.id
                                                iconGrid.forceActiveFocus()
                                            }
                                        }
                                    }
                                }
                            }
                        }

                        // Empty / Loading overlay inside grid
                        ColumnLayout {
                            anchors.centerIn: parent
                            width: Math.min(parent.width - 48, 360)
                            visible: win.filteredIcons.length === 0
                            spacing: 8

                            PlainLabel {
                                Layout.fillWidth: true
                                horizontalAlignment: Text.AlignHCenter
                                font.pixelSize: 14
                                font.bold: true
                                text: !backend.ready ? qsTr("Looking at your apps…")
                                    : (!backend.libraryIcons || backend.libraryIcons.length === 0) ? qsTr("No desktop apps found")
                                    : win.searchQuery.trim() !== "" ? qsTr("No apps match \"%1\"").arg(win.searchQuery.trim())
                                    : win.filterMode === "ready" ? qsTr("No ready icons for %1 yet").arg(win.selectedThemeDisplay)
                                    : qsTr("No missing icons in %1").arg(win.selectedThemeDisplay)
                            }

                            PlainLabel {
                                Layout.fillWidth: true
                                horizontalAlignment: Text.AlignHCenter
                                font.pixelSize: 12
                                color: theme.dimForeground
                                text: !backend.ready ? qsTr("Reading desktop entries and cached icon sets.")
                                    : (!backend.libraryIcons || backend.libraryIcons.length === 0) ? qsTr("Install desktop applications or refresh to scan again.")
                                    : (win.searchQuery.trim() !== "" || win.filterMode !== "all")
                                        ? qsTr("Try clearing your search or switching back to All.")
                                        : ""
                            }

                            ActionButton {
                                Layout.alignment: Qt.AlignHCenter
                                Layout.topMargin: 4
                                compact: true
                                visible: backend.ready && backend.libraryIcons && backend.libraryIcons.length > 0
                                    && (win.searchQuery.trim() !== "" || win.filterMode !== "all")
                                text: qsTr("Show all apps")
                                onClicked: {
                                    searchField.text = ""
                                    win.filterMode = "all"
                                }
                            }
                        }
                    }

                    // =========================================================
                    // COMPACT BOTTOM INSPECTOR BAR (when width < 820px)
                    // =========================================================
                    Rectangle {
                        visible: win.compactInspector
                        Layout.fillWidth: true
                        Layout.preferredHeight: 82
                        color: theme.surface

                        Rectangle {
                            anchors.left: parent.left
                            anchors.right: parent.right
                            anchors.top: parent.top
                            height: 1
                            color: win.hairline
                        }

                        RowLayout {
                            anchors.fill: parent
                            anchors.topMargin: 1
                            anchors.leftMargin: 14
                            anchors.rightMargin: 14
                            spacing: 12
                            visible: win.selectedIcon !== null

                            // Mini side-by-side comparison
                            RowLayout {
                                spacing: 6

                                Rectangle {
                                    Layout.preferredWidth: 50
                                    Layout.preferredHeight: 50
                                    radius: win.controlRadius
                                    color: theme.background
                                    border.width: 1
                                    border.color: win.subtleBorder

                                    Image {
                                        id: compactOrigImg
                                        anchors.centerIn: parent
                                        width: 36
                                        height: 36
                                        sourceSize: Qt.size(72, 72)
                                        fillMode: Image.PreserveAspectFit
                                        asynchronous: true
                                        source: win.selectedIcon ? win.selectedIcon.original : ""
                                    }

                                    Label {
                                        anchors.centerIn: parent
                                        visible: compactOrigImg.status !== Image.Ready && compactOrigImg.status !== Image.Loading
                                        text: win.iconMonogram(win.selectedIcon)
                                        textFormat: Text.PlainText
                                        font.family: "monospace"
                                        font.pixelSize: 16
                                        font.bold: true
                                        color: theme.dimForeground
                                    }
                                }

                                MonoLabel {
                                    text: "→"
                                    font.pixelSize: 13
                                }

                                Rectangle {
                                    readonly property bool readyImg: win.selectedIcon && win.selectedIcon.cached && win.selectedIcon.generated && win.selectedIcon.generated.toString() !== ""
                                    Layout.preferredWidth: 50
                                    Layout.preferredHeight: 50
                                    radius: win.controlRadius
                                    color: win.effectiveCanvasBg
                                    border.width: readyImg ? 1.5 : 1
                                    border.color: readyImg ? win.effectiveCanvasAccent : win.canvasSubtleBorder

                                    ReloadableImage {
                                        anchors.centerIn: parent
                                        width: 36
                                        height: 36
                                        sourceSize: Qt.size(72, 72)
                                        epoch: win.imageEpoch
                                        visible: parent.readyImg
                                        targetSource: parent.readyImg ? win.selectedIcon.generated : ""
                                    }

                                    Label {
                                        anchors.centerIn: parent
                                        visible: !parent.readyImg
                                        text: "—"
                                        textFormat: Text.PlainText
                                        font.family: "monospace"
                                        font.pixelSize: 14
                                        color: win.canvasDimText
                                    }
                                }
                            }

                            // Selected app identity + state
                            ColumnLayout {
                                Layout.fillWidth: true
                                spacing: 3

                                RowLayout {
                                    Layout.fillWidth: true
                                    spacing: 7

                                    Label {
                                        Layout.fillWidth: true
                                        text: win.selectedIcon
                                            ? ((win.selectedIcon.name && win.selectedIcon.name !== "") ? win.selectedIcon.name : win.selectedIcon.id)
                                            : ""
                                        textFormat: Text.PlainText
                                        font.pixelSize: 13
                                        font.bold: true
                                        color: theme.foreground
                                        elide: Text.ElideRight
                                    }

                                    StatusPill {
                                        text: !win.selectedIcon ? ""
                                            : win.selectedIcon.installed ? qsTr("Installed")
                                            : win.selectedIcon.cached ? qsTr("Cached")
                                            : qsTr("Missing")
                                        accented: win.selectedIcon && !!win.selectedIcon.installed
                                        muted: win.selectedIcon && !win.selectedIcon.cached
                                    }
                                }

                                MonoLabel {
                                    Layout.fillWidth: true
                                    elide: Text.ElideRight
                                    text: win.selectedIcon ? win.selectedIcon.id : ""
                                }
                            }

                            ActionButton {
                                compact: true
                                primary: win.selectedIcon && !win.selectedIcon.cached
                                enabled: win.selectedIcon !== null && backend.ready && !backend.busy && backend.selectedCacheKey !== ""
                                text: win.selectedIcon && win.selectedIcon.cached ? qsTr("Regenerate…") : qsTr("Generate…")
                                onClicked: win.openConfirm("regenerate-one", win.selectedIcon, "")
                            }
                        }

                        PlainLabel {
                            anchors.centerIn: parent
                            visible: win.selectedIcon === null
                            font.pixelSize: 12
                            color: theme.dimForeground
                            text: qsTr("Select an app to compare original and bespoke icons.")
                        }
                    }
                }

                // -------------------------------------------------------------
                // RIGHT INSPECTOR PANE (visible when width >= 820px)
                // -------------------------------------------------------------
                Rectangle {
                    visible: !win.compactInspector
                    Layout.preferredWidth: win.compactSidebar ? 276 : 300
                    Layout.fillHeight: true
                    color: theme.surface

                    // Left inspector hairline
                    Rectangle {
                        anchors.top: parent.top
                        anchors.bottom: parent.bottom
                        anchors.left: parent.left
                        width: 1
                        color: win.hairline
                    }

                    Flickable {
                        id: inspectorFlick
                        anchors.fill: parent
                        anchors.leftMargin: 1
                        contentWidth: width
                        contentHeight: inspectorCol.implicitHeight + 32
                        clip: true
                        boundsBehavior: Flickable.StopAtBounds
                        visible: win.selectedIcon !== null
                        ScrollBar.vertical: ThemedScrollBar {}

                        ColumnLayout {
                            id: inspectorCol
                            x: 16
                            y: 14
                            width: inspectorFlick.width - 32
                            spacing: 14

                            // Inspector header + status badge
                            RowLayout {
                                Layout.fillWidth: true
                                spacing: 8

                                MonoLabel {
                                    text: qsTr("INSPECTOR")
                                    font.letterSpacing: 0.9
                                    font.bold: true
                                }
                                Item { Layout.fillWidth: true }
                                StatusPill {
                                    visible: win.selectedIcon !== null
                                    text: !win.selectedIcon ? ""
                                        : win.selectedIcon.installed ? qsTr("Installed")
                                        : win.selectedIcon.cached ? qsTr("Cached")
                                        : qsTr("Missing")
                                    accented: win.selectedIcon && !!win.selectedIcon.installed
                                    muted: win.selectedIcon && !win.selectedIcon.cached
                                }
                            }

                            // Selected App Identity
                            ColumnLayout {
                                Layout.fillWidth: true
                                spacing: 3

                                PlainLabel {
                                    Layout.fillWidth: true
                                    font.pixelSize: 16
                                    font.bold: true
                                    maximumLineCount: 2
                                    elide: Text.ElideRight
                                    text: win.selectedIcon
                                        ? ((win.selectedIcon.name && win.selectedIcon.name !== "") ? win.selectedIcon.name : win.selectedIcon.id)
                                        : ""
                                }

                                MonoLabel {
                                    Layout.fillWidth: true
                                    wrapMode: Text.WrapAnywhere
                                    maximumLineCount: 2
                                    elide: Text.ElideRight
                                    text: win.selectedIcon ? win.selectedIcon.id : ""
                                }
                            }

                            Rectangle {
                                Layout.fillWidth: true
                                Layout.preferredHeight: 1
                                color: win.hairline
                            }

                            // Original vs Bespoke Comparison
                            ColumnLayout {
                                Layout.fillWidth: true
                                spacing: 8

                                MonoLabel {
                                    text: qsTr("ORIGINAL VS BESPOKE")
                                    font.letterSpacing: 0.7
                                }

                                RowLayout {
                                    Layout.fillWidth: true
                                    spacing: 10

                                    // Original Well
                                    ColumnLayout {
                                        Layout.fillWidth: true
                                        Layout.preferredWidth: 1
                                        spacing: 6

                                        Rectangle {
                                            Layout.fillWidth: true
                                            Layout.preferredHeight: 112
                                            radius: win.panelRadius
                                            color: theme.background
                                            border.width: 1
                                            border.color: win.subtleBorder

                                            Image {
                                                id: inspOrigImg
                                                anchors.centerIn: parent
                                                width: 64
                                                height: 64
                                                sourceSize: Qt.size(128, 128)
                                                fillMode: Image.PreserveAspectFit
                                                asynchronous: true
                                                source: win.selectedIcon ? win.selectedIcon.original : ""
                                            }

                                            Label {
                                                anchors.centerIn: parent
                                                visible: inspOrigImg.status !== Image.Ready && inspOrigImg.status !== Image.Loading
                                                text: win.iconMonogram(win.selectedIcon)
                                                textFormat: Text.PlainText
                                                font.family: "monospace"
                                                font.pixelSize: 22
                                                font.bold: true
                                                color: theme.dimForeground
                                            }
                                        }

                                        MonoLabel {
                                            Layout.fillWidth: true
                                            horizontalAlignment: Text.AlignHCenter
                                            font.pixelSize: 10
                                            font.letterSpacing: 0.6
                                            text: qsTr("ORIGINAL")
                                        }
                                    }

                                    // Bespoke Well (rendered on selected theme's actual canvas colors)
                                    ColumnLayout {
                                        Layout.fillWidth: true
                                        Layout.preferredWidth: 1
                                        spacing: 6

                                        Rectangle {
                                            readonly property bool hasBespoke: win.selectedIcon && win.selectedIcon.cached && win.selectedIcon.generated && win.selectedIcon.generated.toString() !== ""
                                            Layout.fillWidth: true
                                            Layout.preferredHeight: 112
                                            radius: win.panelRadius
                                            color: win.effectiveCanvasBg
                                            border.width: hasBespoke ? 1.5 : 1
                                            border.color: hasBespoke ? win.effectiveCanvasAccent : win.canvasSubtleBorder

                                            // Subtle theme accent pip
                                            Rectangle {
                                                anchors.top: parent.top
                                                anchors.right: parent.right
                                                anchors.margins: 7
                                                width: 6
                                                height: 6
                                                radius: 3
                                                color: win.effectiveCanvasAccent
                                            }

                                            ReloadableImage {
                                                anchors.centerIn: parent
                                                width: 64
                                                height: 64
                                                sourceSize: Qt.size(128, 128)
                                                epoch: win.imageEpoch
                                                visible: parent.hasBespoke
                                                targetSource: parent.hasBespoke ? win.selectedIcon.generated : ""
                                            }

                                            ColumnLayout {
                                                anchors.centerIn: parent
                                                visible: !parent.hasBespoke
                                                spacing: 4

                                                Rectangle {
                                                    Layout.alignment: Qt.AlignHCenter
                                                    width: 34
                                                    height: 34
                                                    radius: win.controlRadius
                                                    color: "transparent"
                                                    border.width: 1
                                                    border.color: win.canvasSubtleBorder

                                                    Label {
                                                        anchors.centerIn: parent
                                                        text: "+"
                                                        textFormat: Text.PlainText
                                                        font.family: "monospace"
                                                        font.pixelSize: 16
                                                        color: win.canvasDimText
                                                    }
                                                }

                                                Label {
                                                    Layout.alignment: Qt.AlignHCenter
                                                    text: qsTr("Not yet drawn")
                                                    textFormat: Text.PlainText
                                                    font.family: "monospace"
                                                    font.pixelSize: 10
                                                    color: win.canvasDimText
                                                }
                                            }
                                        }

                                        MonoLabel {
                                            Layout.fillWidth: true
                                            horizontalAlignment: Text.AlignHCenter
                                            font.pixelSize: 10
                                            font.letterSpacing: 0.6
                                            text: qsTr("BESPOKE")
                                        }
                                    }
                                }

                                // Canvas palette strip (theme surface + accent hex metadata)
                                RowLayout {
                                    Layout.fillWidth: true
                                    Layout.topMargin: 2
                                    spacing: 10

                                    RowLayout {
                                        spacing: 5
                                        Rectangle {
                                            width: 10
                                            height: 10
                                            radius: Math.min(2, win.swatchRadius)
                                            color: win.effectiveCanvasBg
                                            border.width: 1
                                            border.color: win.subtleBorder
                                        }
                                        MonoLabel {
                                            font.pixelSize: 10
                                            text: backend.canvasBackground !== "" ? backend.canvasBackground.toUpperCase() : "—"
                                        }
                                    }

                                    RowLayout {
                                        spacing: 5
                                        Rectangle {
                                            width: 10
                                            height: 10
                                            radius: Math.min(2, win.swatchRadius)
                                            color: win.effectiveCanvasAccent
                                            border.width: 1
                                            border.color: win.subtleBorder
                                        }
                                        MonoLabel {
                                            font.pixelSize: 10
                                            text: backend.canvasAccent !== "" ? backend.canvasAccent.toUpperCase() : "—"
                                        }
                                    }

                                    Item { Layout.fillWidth: true }
                                }
                            }

                            Rectangle {
                                Layout.fillWidth: true
                                Layout.preferredHeight: 1
                                color: win.hairline
                            }

                            // Structured Metadata
                            GridLayout {
                                Layout.fillWidth: true
                                columns: 2
                                columnSpacing: 12
                                rowSpacing: 6

                                MonoLabel { text: qsTr("Theme") }
                                Label {
                                    Layout.fillWidth: true
                                    text: win.selectedThemeDisplay
                                    textFormat: Text.PlainText
                                    font.pixelSize: 12
                                    color: theme.foreground
                                    elide: Text.ElideRight
                                }

                                MonoLabel { text: qsTr("State") }
                                Label {
                                    Layout.fillWidth: true
                                    text: !win.selectedIcon ? "—"
                                        : win.selectedIcon.cached && backend.applied ? qsTr("Active on desktop")
                                        : win.selectedIcon.cached ? qsTr("Ready to apply")
                                        : win.selectedIcon.cached ? qsTr("Cached in library")
                                        : qsTr("Missing")
                                    textFormat: Text.PlainText
                                    font.pixelSize: 12
                                    color: theme.foreground
                                    elide: Text.ElideRight
                                }

                                MonoLabel { text: qsTr("Provider") }
                                Label {
                                    Layout.fillWidth: true
                                    text: backend.provider !== "" ? backend.provider : qsTr("Not set")
                                    textFormat: Text.PlainText
                                    font.pixelSize: 12
                                    color: backend.providerError !== "" ? theme.danger : theme.foreground
                                    elide: Text.ElideRight
                                }
                            }

                            // Per-icon Regenerate / Generate action
                            ColumnLayout {
                                Layout.fillWidth: true
                                Layout.topMargin: 4
                                spacing: 7

                                ActionButton {
                                    Layout.fillWidth: true
                                    primary: win.selectedIcon && !win.selectedIcon.cached
                                    enabled: win.selectedIcon !== null && backend.ready && !backend.busy && backend.selectedCacheKey !== ""
                                    text: win.selectedIcon && win.selectedIcon.cached ? qsTr("Regenerate icon…") : qsTr("Generate icon…")
                                    onClicked: win.openConfirm("regenerate-one", win.selectedIcon, "")
                                }

                                PlainLabel {
                                    Layout.fillWidth: true
                                    font.pixelSize: 11
                                    color: theme.dimForeground
                                    text: win.selectedIcon && win.selectedIcon.cached
                                        ? qsTr("Asks before spending. Replaces the cached icon only if generation succeeds.")
                                        : qsTr("Asks before spending. Draws a bespoke icon for this app in %1.").arg(win.selectedThemeDisplay)
                                }
                            }
                        }
                    }

                    PlainLabel {
                        anchors.centerIn: parent
                        width: parent.width - 40
                        visible: win.selectedIcon === null
                        horizontalAlignment: Text.AlignHCenter
                        font.pixelSize: 12
                        color: theme.dimForeground
                        text: qsTr("Select an app from the grid to compare its original and bespoke icons.")
                    }
                }
            }
        }
    }

    // =========================================================================
    // MODAL CONFIRMATION DIALOG
    // Handles: "theme-hook", "generate-missing", "regenerate-one", "apply-cached"
    // Guards stale cache keys and preserves quit-on-decline for theme hooks.
    // =========================================================================
    Popup {
        id: confirm
        objectName: "confirmation"
        property string mode: "generate-missing"
        property bool decided: false
        property string askedKey: ""
        property string askedDesktopKey: ""
        property string askedThemeSlug: ""
        property string askedThemeName: ""
        property string askedRequestedTheme: ""
        property bool askedWasCurrent: false
        property int askedMissing: 0
        property int askedCached: 0
        property int askedDesktopCached: 0
        property int askedDesktopTotal: 0
        property string askedIconId: ""
        property string askedIconName: ""
        property url askedIconOriginal: ""
        property bool askedIconCached: false
        property bool applyAfterChoice: false

        readonly property bool selectedKeyStale: opened && (askedKey === "" || (backend.ready && backend.selectedCacheKey !== askedKey))
        readonly property bool desktopKeyStale: opened && (askedDesktopKey === "" || (backend.ready && backend.cacheKey !== askedDesktopKey))
        readonly property bool requestedThemeMoved: opened && mode === "theme-hook" && askedRequestedTheme !== "" && backend.ready && askedRequestedTheme !== backend.selectedTheme

        readonly property bool canGenerateBulk: backend.ready && !backend.busy && backend.providerError === ""
            && !selectedKeyStale && backend.selectedMissing > 0
        readonly property bool canGenerateOne: backend.ready && !backend.busy && backend.providerError === ""
            && !selectedKeyStale && askedIconId !== ""
        readonly property bool canApplyDesktop: backend.ready && !backend.busy && backend.selectedCurrent
            && backend.cached > 0 && !selectedKeyStale && !desktopKeyStale

        anchors.centerIn: Overlay.overlay
        width: Math.min(win.width - 40, 560)
        modal: true
        focus: true
        padding: 20
        closePolicy: Popup.CloseOnEscape
        background: DialogPanel {}
        Overlay.modal: Rectangle { color: Qt.alpha("black", 0.62) }

        onOpened: cancelConfirmBtn.forceActiveFocus(Qt.TabFocusReason)
        onClosed: {
            if (!decided && win.quitOnDecline && !backend.busy)
                Qt.quit()
        }

        function decide(action) {
            decided = true
            win.quitOnDecline = false
            close()
            action()
        }

        height: Math.min(win.height - 32, confirmationContent.implicitHeight + 2 * padding)
        contentItem: ScrollView {
            id: confirmationScroll
            clip: true
            contentWidth: availableWidth
            ScrollBar.horizontal.policy: ScrollBar.AlwaysOff
            ColumnLayout {
            id: confirmationContent
            width: confirmationScroll.availableWidth
            spacing: 10

            // Title row
            RowLayout {
                Layout.fillWidth: true
                spacing: 10

                Image {
                    visible: confirm.mode === "regenerate-one" && confirm.askedIconOriginal.toString() !== ""
                    Layout.preferredWidth: 30
                    Layout.preferredHeight: 30
                    sourceSize: Qt.size(60, 60)
                    fillMode: Image.PreserveAspectFit
                    asynchronous: true
                    source: confirm.askedIconOriginal
                }

                PlainLabel {
                    Layout.fillWidth: true
                    font.pixelSize: 18
                    font.bold: true
                    text: confirm.mode === "regenerate-one"
                            ? (confirm.askedIconCached
                                ? qsTr("Regenerate \"%1\"?").arg(confirm.askedIconName)
                                : qsTr("Generate \"%1\"?").arg(confirm.askedIconName))
                        : confirm.mode === "apply-cached"
                            ? qsTr("Use cached icons for %1?").arg(confirm.askedThemeName)
                        : confirm.mode === "theme-hook"
                            ? (confirm.askedThemeName !== "" ? qsTr("Theme your app icons for %1?").arg(confirm.askedThemeName) : qsTr("Theme your app icons?"))
                        : qsTr("Generate missing icons for %1?").arg(confirm.askedThemeName)
                }
            }

            // Stale-key / theme-moved warning
            Rectangle {
                visible: confirm.selectedKeyStale || confirm.requestedThemeMoved || ((confirm.mode === "apply-cached" || confirm.mode === "theme-hook") && confirm.askedWasCurrent && confirm.desktopKeyStale)
                Layout.fillWidth: true
                implicitHeight: staleWarnLabel.implicitHeight + 16
                radius: win.controlRadius
                color: win.dangerTint
                border.width: 1
                border.color: Qt.alpha(theme.danger, 0.5)

                PlainLabel {
                    id: staleWarnLabel
                    anchors.left: parent.left
                    anchors.right: parent.right
                    anchors.verticalCenter: parent.verticalCenter
                    anchors.leftMargin: 10
                    anchors.rightMargin: 10
                    font.pixelSize: 12
                    color: theme.danger
                    text: confirm.selectedKeyStale
                        ? qsTr("The selected theme changed since this dialog opened (was %1). Confirmation is disabled—close and reopen to confirm for %2.").arg(confirm.askedThemeName).arg(win.selectedThemeDisplay)
                        : confirm.requestedThemeMoved
                        ? qsTr("The desktop theme changed since this prompt was requested (requested %1, now showing %2).").arg(confirm.askedRequestedTheme).arg(win.selectedThemeDisplay)
                        : qsTr("The active desktop theme changed since this dialog opened. Close and reopen before applying.")
                }
            }

            // Key-value summary
            GridLayout {
                Layout.fillWidth: true
                columns: 2
                columnSpacing: 14
                rowSpacing: 5

                MonoLabel { text: qsTr("Theme") }
                RowLayout {
                    Layout.fillWidth: true
                    spacing: 6
                    Label {
                        Layout.fillWidth: true
                        Layout.maximumWidth: implicitWidth
                        text: confirm.askedThemeName
                        textFormat: Text.PlainText
                        font.pixelSize: 13
                        font.bold: true
                        color: theme.foreground
                        elide: Text.ElideRight
                    }
                    StatusPill {
                        text: confirm.askedWasCurrent ? qsTr("Active desktop") : qsTr("Library only")
                        accented: confirm.askedWasCurrent
                        muted: !confirm.askedWasCurrent
                    }
                    Item { Layout.fillWidth: true }
                }

                MonoLabel {
                    visible: confirm.mode === "regenerate-one"
                    text: qsTr("App ID")
                }
                MonoLabel {
                    visible: confirm.mode === "regenerate-one"
                    Layout.fillWidth: true
                    color: theme.foreground
                    elide: Text.ElideRight
                    text: confirm.askedIconId
                }

                MonoLabel {
                    visible: confirm.mode !== "apply-cached"
                    text: qsTr("AI")
                }
                PlainLabel {
                    visible: confirm.mode !== "apply-cached"
                    Layout.fillWidth: true
                    font.pixelSize: 13
                    color: backend.providerError !== "" ? theme.danger : theme.foreground
                    text: backend.providerError !== "" ? backend.providerError
                        : backend.providerChoice === "default"
                            ? qsTr("%1 (Omarchy default, through your own account)").arg(win.resolvedProviderLabel())
                            : qsTr("%1 (through your own account)").arg(win.resolvedProviderLabel())
                }

                MonoLabel { text: qsTr("Icons") }
                PlainLabel {
                    Layout.fillWidth: true
                    font.pixelSize: 13
                    text: confirm.mode === "regenerate-one"
                            ? (confirm.askedIconCached
                                ? qsTr("1 icon to regenerate (replaces cache on success only)")
                                : qsTr("1 icon to generate"))
                        : confirm.mode === "apply-cached"
                            ? qsTr("%1 cached of %2 desktop app(s)").arg(backend.cached).arg(backend.total)
                        : !backend.ready
                            ? qsTr("Looking at your apps…")
                            : qsTr("%1 to generate, %2 already cached, %3 in all")
                                .arg(backend.selectedMissing)
                                .arg(backend.selectedCached)
                                .arg(backend.selectedMissing + backend.selectedCached)
                }
            }

            // Spending / privacy / backup explanation
            PlainLabel {
                Layout.fillWidth: true
                font.pixelSize: 13
                visible: backend.ready
                text: confirm.mode === "apply-cached"
                    ? (backend.missing > 0
                        ? qsTr("Nothing is sent to AI and nothing is spent. The %1 cached icon(s) will be applied and the remaining %2 app(s) keep their originals.").arg(backend.cached).arg(backend.missing)
                        : qsTr("Every icon for this theme is already cached, so nothing is sent to AI and nothing is spent."))
                    : confirm.mode === "regenerate-one"
                    ? qsTr("Generating sends this app's name, ID, description, and original icon, with this theme's colors and a small copy of its wallpaper, to %1. It runs on your %1 account and counts against its usage or billing (1 request).").arg(win.resolvedProviderLabel())
                    : backend.selectedMissing > 0
                    ? qsTr("Generating sends each missing app's name, ID, description, and current icon, with this theme's colors and a small copy of its wallpaper, to %1. It runs on your %1 account and counts against its usage or billing: about %n request(s), which can take a while.", "", Math.ceil(backend.selectedMissing / 6)).arg(win.resolvedProviderLabel())
                    : qsTr("Every icon for this theme is already cached, so nothing is sent to AI and nothing is spent.")
            }

            PlainLabel {
                Layout.fillWidth: true
                font.pixelSize: 12
                color: theme.dimForeground
                text: confirm.askedWasCurrent
                    ? qsTr("Your original icons and launchers are backed up first and kept. Packaged files are never changed, Restore originals undoes this at any time, and icons made for other themes stay cached.")
                    : qsTr("This theme is not active on your desktop right now. Generated icons are saved to the cache only and will not change your current desktop icons.")
            }

            // Optional apply-after checkbox (ONLY when selected theme is the active desktop theme)
            ThemedCheckBox {
                id: applyAfterBox
                visible: (confirm.mode === "generate-missing" || confirm.mode === "regenerate-one") && backend.selectedCurrent
                Layout.fillWidth: true
                checked: confirm.applyAfterChoice
                onToggled: confirm.applyAfterChoice = checked
                text: confirm.mode === "regenerate-one"
                    ? qsTr("Apply to desktop after generating")
                    : qsTr("Apply to desktop when finished")
            }

            // Dialog action buttons
            Flow {
                Layout.fillWidth: true
                Layout.topMargin: 4
                spacing: 8
                layoutDirection: Qt.RightToLeft

                // Primary action: Generate missing (theme-hook)
                ActionButton {
                    visible: confirm.mode === "theme-hook" && backend.selectedMissing > 0
                    primary: true
                    enabled: confirm.canGenerateBulk && backend.selectedCurrent
                    text: qsTr("Generate %n icon(s) and apply", "", backend.selectedMissing)
                    onClicked: confirm.decide(function() {
                        backend.generateSelected(confirm.askedKey, "", backend.selectedCurrent)
                    })
                }

                // Secondary/Primary action: Use cached (theme-hook)
                ActionButton {
                    visible: confirm.mode === "theme-hook" && backend.selectedCurrent
                    primary: backend.selectedMissing === 0
                    enabled: confirm.canApplyDesktop
                    text: qsTr("Use %n cached icon(s)", "", backend.cached)
                    onClicked: confirm.decide(function() {
                        backend.applyCached(confirm.askedDesktopKey)
                    })
                }

                // Primary action: Generate missing (workspace button)
                ActionButton {
                    visible: confirm.mode === "generate-missing"
                    primary: true
                    enabled: confirm.canGenerateBulk
                    text: (backend.selectedCurrent && confirm.applyAfterChoice)
                        ? qsTr("Generate %n icon(s) and apply", "", backend.selectedMissing)
                        : qsTr("Generate %n icon(s)", "", backend.selectedMissing)
                    onClicked: confirm.decide(function() {
                        backend.generateSelected(confirm.askedKey, "", backend.selectedCurrent && confirm.applyAfterChoice)
                    })
                }

                // Primary action: Regenerate / Generate one icon (inspector)
                ActionButton {
                    visible: confirm.mode === "regenerate-one"
                    primary: true
                    enabled: confirm.canGenerateOne
                    text: confirm.askedIconCached
                        ? ((backend.selectedCurrent && confirm.applyAfterChoice) ? qsTr("Regenerate and apply") : qsTr("Regenerate icon"))
                        : ((backend.selectedCurrent && confirm.applyAfterChoice) ? qsTr("Generate and apply") : qsTr("Generate icon"))
                    onClicked: confirm.decide(function() {
                        backend.generateSelected(confirm.askedKey, confirm.askedIconId, backend.selectedCurrent && confirm.applyAfterChoice)
                    })
                }

                // Primary action: Apply cached (Use on desktop…)
                ActionButton {
                    visible: confirm.mode === "apply-cached"
                    primary: true
                    enabled: confirm.canApplyDesktop
                    text: qsTr("Use %n cached icon(s)", "", backend.cached)
                    onClicked: confirm.decide(function() {
                        backend.applyCached(confirm.askedDesktopKey)
                    })
                }

                ActionButton {
                    id: cancelConfirmBtn
                    text: confirm.mode === "theme-hook" ? qsTr("Not now") : qsTr("Cancel")
                    onClicked: confirm.close()
                }
            }
        }
        }
    }

    // =========================================================================
    // STOP & QUIT SAFEGUARD DIALOG
    // =========================================================================
    Popup {
        id: quitDialog
        anchors.centerIn: Overlay.overlay
        width: Math.min(win.width - 40, 440)
        modal: true
        focus: true
        padding: 22
        closePolicy: Popup.CloseOnEscape
        background: DialogPanel {}
        Overlay.modal: Rectangle { color: Qt.alpha("black", 0.62) }
        onOpened: keepGoingBtn.forceActiveFocus(Qt.TabFocusReason)

        contentItem: ColumnLayout {
            spacing: 12

            PlainLabel {
                Layout.fillWidth: true
                font.pixelSize: 17
                font.bold: true
                text: qsTr("Stop and quit?")
            }

            PlainLabel {
                Layout.fillWidth: true
                font.pixelSize: 13
                color: theme.dimForeground
                text: qsTr("Icons are still being worked on. Quitting stops the job; icons already generated stay cached.")
            }

            Flow {
                Layout.fillWidth: true
                Layout.topMargin: 4
                spacing: 8
                layoutDirection: Qt.RightToLeft

                ActionButton {
                    danger: true
                    text: qsTr("Stop and quit")
                    onClicked: {
                        win.quitting = true
                        backend.stop()
                        Qt.quit()
                    }
                }

                ActionButton {
                    id: keepGoingBtn
                    text: qsTr("Keep going")
                    onClicked: quitDialog.close()
                }
            }
        }
    }
}
