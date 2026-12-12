import QtQuick
import QtQuick.Layouts
import Quickshell
import Quickshell.Io
import qs.Commons
import qs.Commons as Commons
import qs.Ui
import "NetModel.js" as Model

// NetLens: Unified ZeroTier / Tailscale / NetBird / WireGuard mesh VPN, LAN interfaces,
// Wake-on-LAN, and live latency cockpit for Omarchy.
BarWidget {
  id: root

  property bool popupOpen: false
  property string activeTab: "meshes" // "meshes" | "wol" | "interfaces" | "latency"
  property bool demoMode: false

  readonly property int refreshIntervalSec: Math.max(10, Math.min(120, Number(pluginSettings.refreshIntervalSec) || 20))
  readonly property bool showBarBadge: pluginSettings.showBarBadge !== undefined ? Boolean(pluginSettings.showBarBadge) : true
  readonly property bool probePeersOnOpen: pluginSettings.probePeersOnOpen !== undefined ? Boolean(pluginSettings.probePeersOnOpen) : true

  property var meshesList: []
  property var interfacesList: []
  property var gatewayInfo: ({ ip: "", iface: "" })
  property var dnsList: []
  property var wolDevicesList: []
  property var lanNeighborsList: []
  property var probesList: []
  property var summaryInfo: ({ meshesOnline: 0, meshesTotal: 0, meshCodes: [], peersOnline: 0, hasLink: false, primaryIp: "", primaryIface: "" })

  property bool loadingSnapshot: false
  property bool probingLatency: false
  property bool wakingDevice: false
  property string lastError: ""
  property string toastText: ""
  property bool toastIsError: false

  readonly property var demoData: demoMode ? Model.buildDemoState() : null
  readonly property var effectiveMeshes: demoMode ? demoData.meshes : meshesList
  readonly property var effectiveInterfaces: demoMode ? demoData.interfaces : interfacesList
  readonly property var effectiveGateway: demoMode ? demoData.gateway : gatewayInfo
  readonly property var effectiveDns: demoMode ? demoData.dns : dnsList
  readonly property var effectiveWolDevices: demoMode ? demoData.wolDevices : wolDevicesList
  readonly property var effectiveLanNeighbors: demoMode ? demoData.lanNeighbors : lanNeighborsList
  readonly property var effectiveProbes: demoMode ? demoData.probes : probesList
  readonly property var effectiveSummary: demoMode ? demoData.summary : summaryInfo

  readonly property string healthState: Model.computeHealthState(effectiveSummary)
  readonly property string barBadgeText: Model.formatBarBadge(effectiveSummary)
  readonly property string helperPath: Qt.resolvedUrl("helpers/net_helper.py").toString().replace(/^file:\/\//, "")

  readonly property color fgCol: Commons.Color.bar.text
  readonly property color accentCol: Commons.Color.accent
  readonly property color warnCol: Commons.Color.warning
  readonly property color critCol: Commons.Color.urgent

  readonly property color indicatorColor: {
    if (healthState === "error") return critCol
    if (healthState === "warn") return warnCol
    return fgCol
  }

  Commons.Translations {
    id: strings
    directory: Qt.resolvedUrl("i18n").toString()
  }

  tooltipText: Model.buildBarTooltip(effectiveSummary, {
    title: strings.t("plugin.name"),
    meshes: strings.t("tooltip.meshes"),
    peers: strings.t("tooltip.peers"),
    primaryIp: strings.t("tooltip.primaryIp"),
    offline: strings.t("tooltip.offline"),
    hint: strings.t("tooltip.hint")
  })

  function _showToast(msg, isErr) {
    toastText = String(msg || "")
    toastIsError = Boolean(isErr)
    if (toastText) toastTimer.restart()
  }

  function open(tab) {
    if (tab) activeTab = tab
    popupOpen = true
    if (!demoMode) refreshSnapshot(probePeersOnOpen)
  }

  function close() {
    popupOpen = false
  }

  function refreshSnapshot(withProbe) {
    if (demoMode || snapshotProc.running) return
    loadingSnapshot = true
    probingLatency = Boolean(withProbe)
    snapshotProc.buf = ""
    var cmd = ["python3", "-B", helperPath, "snapshot"]
    if (withProbe) cmd.push("--probe")
    snapshotProc.command = cmd
    snapshotProc.running = true
    snapshotWatchdog.restart()
  }

  function sendWake(device) {
    if (!device) return
    var mac = Model.normalizeMac(device.mac)
    if (!mac) {
      _showToast(strings.t("error.invalidMac"), true)
      return
    }
    if (demoMode) {
      _showToast(strings.t("toast.wolSent").arg(device.name || mac), false)
      return
    }
    if (wakeProc.running) return
    wakingDevice = true
    wakeProc.buf = ""
    wakeProc.devName = String(device.name || mac)
    wakeProc.command = ["python3", "-B", helperPath, "wake", "--mac", mac]
    wakeProc.running = true
  }

  function saveWolDevice(nameVal, macVal, ipVal) {
    var mac = Model.normalizeMac(macVal)
    if (!mac) {
      lastError = strings.t("error.invalidMac")
      return
    }
    var ip = ipVal ? Model.sanitizeIpv4(ipVal) : ""
    if (demoMode) {
      _showToast(strings.t("toast.wolSaved").arg(nameVal || mac), false)
      return
    }
    if (saveWolProc.running) {
      saveWolProc.payload = ""
      saveWolProc.stdinEnabled = false
      saveWolProc.running = false
    }
    lastError = ""
    saveWolProc.buf = ""
    saveWolProc.payload = JSON.stringify({
      name: String(nameVal || mac).trim(),
      mac: mac,
      ip: ip
    })
    saveWolProc.stdinEnabled = true
    saveWolProc.command = ["python3", "-B", helperPath, "save-wol"]
    saveWolProc.running = true
  }

  function removeWolDevice(devId, devName) {
    if (!devId) return
    if (demoMode) {
      _showToast(strings.t("toast.wolRemoved").arg(devName || devId), false)
      return
    }
    if (rmWolProc.running) return
    rmWolProc.buf = ""
    rmWolProc.devName = String(devName || devId)
    rmWolProc.command = ["python3", "-B", helperPath, "remove-wol", "--id", String(devId)]
    rmWolProc.running = true
  }

  function copyValue(text) {
    var s = String(text || "").trim()
    if (!s) return
    if (demoMode) {
      _showToast(strings.t("toast.copied").arg(s), false)
      return
    }
    if (wlCopyProc.running) {
      wlCopyProc.payload = ""
      wlCopyProc.stdinEnabled = false
      wlCopyProc.running = false
    }
    wlCopyProc.copiedLabel = s
    wlCopyProc.payload = s
    wlCopyProc.stdinEnabled = true
    wlCopyProc.command = ["wl-copy"]
    wlCopyProc.running = true
  }

  Component.onCompleted: {
    if (!demoMode) refreshSnapshot(false)
  }

  Component.onDestruction: {
    snapshotWatchdog.stop()
    if (snapshotProc.running) snapshotProc.running = false
    if (saveWolProc.running) {
      saveWolProc.payload = ""
      saveWolProc.stdinEnabled = false
      saveWolProc.running = false
    }
    if (wlCopyProc.running) {
      wlCopyProc.payload = ""
      wlCopyProc.stdinEnabled = false
      wlCopyProc.running = false
    }
  }

  Timer {
    id: pollTimer
    interval: root.refreshIntervalSec * 1000
    repeat: true
    running: !root.demoMode
    onTriggered: root.refreshSnapshot(false)
  }

  Timer {
    id: snapshotWatchdog
    interval: 14000
    onTriggered: {
      if (snapshotProc.running) {
        snapshotProc.running = false
        snapshotProc.buf = ""
        root.loadingSnapshot = false
        root.probingLatency = false
        root.lastError = strings.t("error.requestFailed")
      }
    }
  }

  Timer {
    id: toastTimer
    interval: 3200
    onTriggered: {
      root.toastText = ""
      root.toastIsError = false
    }
  }

  Process {
    id: snapshotProc
    property string buf: ""
    stdout: SplitParser { onRead: function(line) { snapshotProc.buf += line } }
    onExited: function() {
      snapshotWatchdog.stop()
      root.loadingSnapshot = false
      root.probingLatency = false
      if (!snapshotProc.buf) return
      try {
        var d = JSON.parse(snapshotProc.buf)
        if (!d) return
        root.meshesList = d.meshes || []
        root.interfacesList = d.interfaces || []
        if (d.gateway) root.gatewayInfo = d.gateway
        root.dnsList = d.dns || []
        root.wolDevicesList = d.wolDevices || []
        root.lanNeighborsList = d.lanNeighbors || []
        if (d.probes && d.probes.length > 0) root.probesList = d.probes
        if (d.summary) root.summaryInfo = d.summary
        root.lastError = ""
      } catch (e) {}
    }
  }

  Process {
    id: wakeProc
    property string buf: ""
    property string devName: ""
    stdout: SplitParser { onRead: function(line) { wakeProc.buf += line } }
    onExited: function() {
      root.wakingDevice = false
      try {
        var d = JSON.parse(wakeProc.buf || "{}")
        if (d && d.ok) root._showToast(strings.t("toast.wolSent").arg(wakeProc.devName), false)
        else root._showToast((d && d.error) ? String(d.error) : strings.t("error.requestFailed"), true)
      } catch (e) {
        root._showToast(strings.t("error.requestFailed"), true)
      }
    }
  }

  Process {
    id: saveWolProc
    property string buf: ""
    property string payload: ""
    onStarted: {
      if (stdinEnabled && payload) {
        write(payload)
        payload = ""
        stdinEnabled = false
      }
    }
    stdout: SplitParser { onRead: function(line) { saveWolProc.buf += line } }
    onExited: function() {
      try {
        var d = JSON.parse(saveWolProc.buf || "{}")
        if (d && d.ok) {
          root.lastError = ""
          var lbl = (d.device && d.device.name) ? d.device.name : "device"
          root._showToast(strings.t("toast.wolSaved").arg(lbl), false)
          if (panelLoader.item) panelLoader.item.onWolSaved()
          root.refreshSnapshot(true)
        } else {
          root.lastError = (d && d.error) ? String(d.error) : strings.t("error.requestFailed")
        }
      } catch (e) {
        root.lastError = strings.t("error.requestFailed")
      }
    }
  }

  Process {
    id: rmWolProc
    property string buf: ""
    property string devName: ""
    stdout: SplitParser { onRead: function(line) { rmWolProc.buf += line } }
    onExited: function() {
      try {
        var d = JSON.parse(rmWolProc.buf || "{}")
        if (d && d.ok) {
          root._showToast(strings.t("toast.wolRemoved").arg(rmWolProc.devName), false)
          root.refreshSnapshot(false)
        }
      } catch (e) {}
    }
  }

  // Safe stdin-only clipboard copy via wl-copy (never puts copied text in argv)
  Process {
    id: wlCopyProc
    property string payload: ""
    property string copiedLabel: ""
    onStarted: {
      if (stdinEnabled && payload) {
        write(payload)
        payload = ""
        stdinEnabled = false
      }
    }
    onExited: function(code) {
      if (code === 0) root._showToast(strings.t("toast.copied").arg(wlCopyProc.copiedLabel), false)
    }
  }

  // ==================== BAR INDICATOR ====================
  Item {
    id: barItem
    implicitWidth: root.barVertical ? Style.space(24) : barRow.implicitWidth + Style.space(8)
    implicitHeight: root.barVertical ? barCol.implicitHeight + Style.space(6) : Style.space(22)

    Row {
      id: barRow
      visible: !root.barVertical
      anchors.centerIn: parent
      spacing: Style.space(5)

      Rectangle {
        visible: root.healthState === "warn" || root.healthState === "error"
        width: Style.space(6)
        height: Style.space(6)
        radius: width / 2
        color: root.healthState === "error" ? root.critCol : root.warnCol
        anchors.verticalCenter: parent.verticalCenter
      }

      NetLensIcon {
        width: Style.space(14)
        height: Style.space(14)
        iconColor: root.indicatorColor
        anchors.verticalCenter: parent.verticalCenter
      }

      PlainText {
        visible: root.showBarBadge && root.barBadgeText.length > 0
        text: root.barBadgeText
        color: root.fgCol
        font.family: Style.font.family
        font.pixelSize: Style.font.bodySmall
        font.bold: true
        anchors.verticalCenter: parent.verticalCenter
      }
    }

    Column {
      id: barCol
      visible: root.barVertical
      anchors.centerIn: parent
      spacing: Style.space(2)

      NetLensIcon {
        width: Style.space(14)
        height: Style.space(14)
        iconColor: root.indicatorColor
        anchors.horizontalCenter: parent.horizontalCenter
      }

      PlainText {
        visible: root.showBarBadge && root.barBadgeText.length > 0
        text: root.barBadgeText.split(" ")[0]
        color: root.fgCol
        font.family: Style.font.family
        font.pixelSize: Math.max(9, Style.font.caption - 1)
        font.bold: true
        anchors.horizontalCenter: parent.horizontalCenter
      }
    }

    MouseArea {
      anchors.fill: parent
      acceptedButtons: Qt.LeftButton | Qt.RightButton | Qt.MiddleButton
      cursorShape: Qt.PointingHandCursor
      onClicked: function(mouse) {
        if (mouse.button === Qt.MiddleButton) {
          root.refreshSnapshot(true)
        } else if (mouse.button === Qt.RightButton) {
          if (root.popupOpen && root.activeTab === "wol") root.close()
          else root.open("wol")
        } else {
          if (root.popupOpen) root.close()
          else root.open("meshes")
        }
      }
    }
  }

  // ==================== KEYBOARD PANEL POPUP ====================
  KeyboardPanel {
    id: panel
    open: root.popupOpen
    anchorItem: barItem
    onDismissed: root.close()

    Loader {
      id: panelLoader
      active: panel.open
      sourceComponent: NetPanelContent {
        strings: strings
        open: panel.open
        activeTab: root.activeTab
        meshesList: root.effectiveMeshes
        interfacesList: root.effectiveInterfaces
        gatewayInfo: root.effectiveGateway
        dnsList: root.effectiveDns
        wolDevicesList: root.effectiveWolDevices
        lanNeighborsList: root.effectiveLanNeighbors
        probesList: root.effectiveProbes
        summaryInfo: root.effectiveSummary
        loadingSnapshot: root.loadingSnapshot
        probingLatency: root.probingLatency
        wakingDevice: root.wakingDevice
        lastError: root.lastError
        toastText: root.toastText
        toastIsError: root.toastIsError

        onTabSelected: function(tab) { root.activeTab = tab }
        onCloseRequested: root.close()
        onRefreshRequested: function(withProbe) { root.refreshSnapshot(withProbe) }
        onWakeRequested: function(dev) { root.sendWake(dev) }
        onSaveWolRequested: function(nm, mc, ip) { root.saveWolDevice(nm, mc, ip) }
        onRemoveWolRequested: function(id, nm) { root.removeWolDevice(id, nm) }
        onCopyRequested: function(txt) { root.copyValue(txt) }
      }
    }
  }
}
