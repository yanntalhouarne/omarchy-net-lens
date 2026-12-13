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

  readonly property int refreshIntervalSec: Math.max(10, Math.min(120, Math.round(Number(setting("refreshIntervalSec", 20)) || 20)))
  readonly property bool showBarBadge: setting("showBarBadge", false) === true
  readonly property bool probePeersOnOpen: setting("probePeersOnOpen", true) !== false
  readonly property bool allowPublicFallbackProbes: setting("allowPublicFallbackProbes", false) === true

  property var meshesList: []
  property var interfacesList: []
  property var gatewayInfo: ({ ip: "", iface: "" })
  property var dnsList: []
  property var wolDevicesList: []
  property var lanNeighborsList: []
  property var probesList: []
  property var summaryInfo: ({ meshesOnline: 0, meshesTotal: 0, unauthMeshes: 0, meshCodes: [], peersOnline: 0, hasLink: false, primaryIp: "", primaryIface: "" })
  property var vpnControlInfo: ({ ztCli: false, ztServiceReachable: false, ztControlReady: false, ztNeedsAuthToken: false, ztLocalTokenConfigured: false, ztNodeId: "", ztVersion: "", tsCli: false, nbCli: false, nmCli: false, wgProfiles: [] })

  property bool loadingSnapshot: false
  property bool probingLatency: false
  property bool wakingDevice: false
  property bool vpnBusy: false
  property bool savingZtLocalToken: false
  property string vpnAuthUrl: ""
  property string vpnAuthProvider: ""
  property bool ztTokenConfigured: false
  property bool ztSuppressed: false
  property bool savingZtToken: false
  property string pastedZtToken: ""
  property string lastError: ""
  property string toastText: ""
  property bool toastIsError: false

  readonly property var demoData: demoMode ? Model.buildDemoState() : null
  readonly property var effectiveMeshes: (demoMode && demoData) ? demoData.meshes : meshesList
  readonly property var effectiveInterfaces: (demoMode && demoData) ? demoData.interfaces : interfacesList
  readonly property var effectiveGateway: (demoMode && demoData) ? demoData.gateway : gatewayInfo
  readonly property var effectiveDns: (demoMode && demoData) ? demoData.dns : dnsList
  readonly property var effectiveWolDevices: (demoMode && demoData) ? demoData.wolDevices : wolDevicesList
  readonly property var effectiveLanNeighbors: (demoMode && demoData) ? demoData.lanNeighbors : lanNeighborsList
  readonly property var effectiveProbes: (demoMode && demoData) ? demoData.probes : probesList
  readonly property var effectiveSummary: (demoMode && demoData) ? demoData.summary : summaryInfo
  readonly property var effectiveVpnControl: (demoMode && demoData && demoData.vpnControl) ? demoData.vpnControl : vpnControlInfo

  readonly property string healthState: Model.computeHealthState(effectiveSummary)
  readonly property string barBadgeText: Model.formatBarBadge(effectiveSummary)
  readonly property int meshesOnline: (effectiveSummary && Number(effectiveSummary.meshesOnline)) ? Number(effectiveSummary.meshesOnline) : 0
  readonly property string pluginDir: {
    var u = String(Qt.resolvedUrl("."))
    if (u.indexOf("file://") === 0) u = u.slice(7)
    return u.replace(/\/+$/, "")
  }
  readonly property string helperPath: pluginDir + "/helpers/net_helper.py"

  implicitWidth: button.implicitWidth
  implicitHeight: button.implicitHeight

  Commons.Translations {
    id: strings
    directory: Qt.resolvedUrl("i18n").toString()
  }

  function _showToast(msg, isErr) {
    toastText = String(msg || "")
    toastIsError = Boolean(isErr)
    if (toastText) toastTimer.restart()
  }

  function _persistPatch(patch) {
    var next = Model.mergeInlineSettings(root.settings, patch)
    next.id = root.moduleName
    root.settings = next
    if (root.bar && root.bar.shell && typeof root.bar.shell.updateEntryInline === "function") {
      root.bar.shell.updateEntryInline(root.moduleName, next)
    }
  }

  function togglePublicFallback() {
    var nextVal = !allowPublicFallbackProbes
    if (!demoMode) {
      _persistPatch({ allowPublicFallbackProbes: nextVal })
      refreshSnapshot(true, nextVal)
    }
  }

  function open(tab) {
    if (tab) activeTab = tab
    popupOpen = true
    if (!demoMode) refreshSnapshot(probePeersOnOpen)
  }

  function close() {
    popupOpen = false
    panel.clearSecretInputs()
  }

  function refreshSnapshot(withProbe, forcePublicFallback) {
    if (demoMode || snapshotProc.running) return
    loadingSnapshot = true
    probingLatency = Boolean(withProbe)
    snapshotProc.buf = ""
    var usePublicFallback = forcePublicFallback !== undefined ? Boolean(forcePublicFallback) : allowPublicFallbackProbes
    var cmd = ["python3", "-B", helperPath, "snapshot"]
    if (ztSuppressed) cmd.push("--no-zt")
    if (withProbe) {
      cmd.push("--probe")
      if (usePublicFallback) cmd.push("--allow-public-fallback")
    }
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
    if (saveZtProc.running) {
      saveZtProc.payload = ""
      saveZtProc.stdinEnabled = false
      saveZtProc.running = false
    }
    if (saveZtLocalProc.running) {
      saveZtLocalProc.payload = ""
      saveZtLocalProc.stdinEnabled = false
      saveZtLocalProc.running = false
    }
    if (clearZtLocalProc.running) clearZtLocalProc.running = false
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

  function pasteClipboard(kind) {
    if (demoMode || pasteZtProc.running) return
    var k = String(kind || "zt-token")
    lastError = ""
    pasteZtProc.buf = ""
    pasteZtProc.reqKind = k
    pasteZtProc.command = ["python3", "-B", helperPath, "read-clipboard", "--kind", k]
    pasteZtProc.running = true
    pasteZtWatchdog.restart()
  }

  function pasteZtToken() {
    pasteClipboard("zt-token")
  }

  function runVpnAction(action, payloadObj) {
    var act = String(action || "").trim()
    if (!act) return
    if (demoMode) {
      _showToast(strings.t("toast.vpnDone"), false)
      return
    }
    if (vpnBusy || vpnProc.running) return
    vpnBusy = true
    lastError = ""
    vpnAuthUrl = ""
    vpnAuthProvider = ""
    vpnProc.buf = ""
    vpnProc.reqAction = act
    var hasBody = act !== "vpn-ts-down" && act !== "vpn-nb-down"
    if (hasBody) {
      vpnProc.payload = JSON.stringify(payloadObj || {})
      vpnProc.stdinEnabled = true
    } else {
      vpnProc.payload = ""
      vpnProc.stdinEnabled = false
    }
    vpnProc.command = ["python3", "-B", helperPath, act]
    vpnProc.running = true
    vpnWatchdog.restart()
  }

  function openAuthUrl(rawUrl) {
    var safe = Model.sanitizeHttpsUrl(rawUrl)
    if (!safe) return
    if (demoMode) {
      _showToast(safe, false)
      return
    }
    Quickshell.execDetached(["xdg-open", safe])
  }

  function saveZtToken(rawTok) {
    var tok = String(rawTok || "").trim()
    if (!tok) {
      lastError = strings.t("error.invalidZtToken")
      return
    }
    if (demoMode) {
      _showToast(strings.t("toast.ztSaved"), false)
      return
    }
    if (saveZtProc.running) {
      saveZtProc.payload = ""
      saveZtProc.stdinEnabled = false
      saveZtProc.running = false
    }
    if (saveZtLocalProc.running) {
      saveZtLocalProc.payload = ""
      saveZtLocalProc.stdinEnabled = false
      saveZtLocalProc.running = false
    }
    if (clearZtLocalProc.running) clearZtLocalProc.running = false
    savingZtToken = true
    lastError = ""
    saveZtProc.buf = ""
    saveZtProc.payload = tok
    saveZtProc.stdinEnabled = true
    saveZtProc.command = ["python3", "-B", helperPath, "save-zt-token"]
    saveZtProc.running = true
  }

  function clearZtToken() {
    if (demoMode || clearZtProc.running) return
    clearZtProc.buf = ""
    clearZtProc.command = ["python3", "-B", helperPath, "clear-zt-token"]
    clearZtProc.running = true
  }

  function saveZtLocalToken(rawTok) {
    var tok = String(rawTok || "").trim()
    if (!tok) {
      lastError = strings.t("error.invalidZtLocalToken")
      return
    }
    if (demoMode) {
      _showToast(strings.t("toast.ztLocalSaved"), false)
      return
    }
    if (saveZtLocalProc.running) {
      saveZtLocalProc.payload = ""
      saveZtLocalProc.stdinEnabled = false
      saveZtLocalProc.running = false
    }
    savingZtLocalToken = true
    lastError = ""
    saveZtLocalProc.buf = ""
    saveZtLocalProc.payload = tok
    saveZtLocalProc.stdinEnabled = true
    saveZtLocalProc.command = ["python3", "-B", helperPath, "save-zt-local-token"]
    saveZtLocalProc.running = true
  }

  function clearZtLocalToken() {
    if (demoMode || clearZtLocalProc.running) return
    clearZtLocalProc.buf = ""
    clearZtLocalProc.command = ["python3", "-B", helperPath, "clear-zt-local-token"]
    clearZtLocalProc.running = true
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
    pasteZtWatchdog.stop()
    vpnWatchdog.stop()
    postVpnRefreshTimer.stop()
    if (snapshotProc.running) snapshotProc.running = false
    if (pasteZtProc.running) pasteZtProc.running = false
    if (vpnProc.running) {
      vpnProc.payload = ""
      vpnProc.stdinEnabled = false
      vpnProc.running = false
    }
    if (saveWolProc.running) {
      saveWolProc.payload = ""
      saveWolProc.stdinEnabled = false
      saveWolProc.running = false
    }
    if (saveZtProc.running) {
      saveZtProc.payload = ""
      saveZtProc.stdinEnabled = false
      saveZtProc.running = false
    }
    if (saveZtLocalProc.running) {
      saveZtLocalProc.payload = ""
      saveZtLocalProc.stdinEnabled = false
      saveZtLocalProc.running = false
    }
    if (clearZtLocalProc.running) clearZtLocalProc.running = false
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
        if (d.vpnControl) root.vpnControlInfo = d.vpnControl
        root.ztTokenConfigured = Boolean(d.ztTokenConfigured)
        root.lastError = String(d.ztError || "")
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
          panel.onWolSaved()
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

  Timer {
    id: pasteZtWatchdog
    interval: 4000
    onTriggered: {
      if (pasteZtProc.running) {
        pasteZtProc.running = false
        pasteZtProc.buf = ""
        root.lastError = strings.t("error.requestFailed")
      }
    }
  }

  Process {
    id: pasteZtProc
    property string buf: ""
    property string reqKind: "zt-token"
    stdout: SplitParser { onRead: function(line) { pasteZtProc.buf += line } }
    onExited: function(code) {
      pasteZtWatchdog.stop()
      var d = null
      try { d = JSON.parse(pasteZtProc.buf || "{}") } catch (e) {}
      var val = d ? String(d.value || d.token || "") : ""
      if (code === 0 && d && d.ok && val) {
        root.lastError = ""
        if (pasteZtProc.reqKind === "zt-token") {
          root.pastedZtToken = ""
          root.pastedZtToken = val
        }
        panel.applyPastedClipboard(pasteZtProc.reqKind, val)
      } else {
        root.lastError = (d && d.error) ? String(d.error) : strings.t("error.invalidZtToken")
      }
    }
  }

  Timer {
    id: vpnWatchdog
    interval: 14000
    onTriggered: {
      if (vpnProc.running) {
        vpnProc.payload = ""
        vpnProc.stdinEnabled = false
        vpnProc.running = false
        vpnProc.buf = ""
        root.vpnBusy = false
        root.lastError = strings.t("error.requestFailed")
      }
    }
  }

  Timer {
    id: postVpnRefreshTimer
    interval: 2200
    onTriggered: root.refreshSnapshot(false)
  }

  Process {
    id: vpnProc
    property string buf: ""
    property string payload: ""
    property string reqAction: ""
    onStarted: {
      if (stdinEnabled && payload) {
        write(payload)
        payload = ""
        stdinEnabled = false
      }
    }
    stdout: SplitParser { onRead: function(line) { vpnProc.buf += line } }
    onExited: function(code) {
      vpnWatchdog.stop()
      root.vpnBusy = false
      var raw = vpnProc.buf
      vpnProc.buf = ""
      var d = null
      try { d = JSON.parse(raw || "{}") } catch (e) {}
      if (code === 0 && d && d.ok) {
        root.lastError = ""
        var safeUrl = Model.sanitizeHttpsUrl(d.authUrl || "")
        if (safeUrl) {
          root.vpnAuthUrl = safeUrl
          root.vpnAuthProvider = String(d.provider || "")
        }
        var act = vpnProc.reqAction
        var ast = String(d.authStatus || "")
        if (act === "vpn-join-zt") {
          if (ast === "authorized") root._showToast(strings.t("toast.ztJoinedAuth").arg(d.name || d.networkId || ""), false)
          else if (ast === "unauthorized") root._showToast(strings.t("toast.ztJoinedUnauth").arg(d.networkId || ""), true)
          else root._showToast(strings.t("toast.ztJoinedPending").arg(d.networkId || ""), false)
        } else if (act === "vpn-leave-zt") {
          root._showToast(strings.t("toast.ztLeft").arg(d.networkId || ""), false)
        } else if (act === "vpn-set-zt") {
          if (d.key === "allowManaged") {
            root._showToast(d.value ? strings.t("toast.ztResumed") : strings.t("toast.ztPaused"), false)
          } else {
            root._showToast(strings.t("toast.ztOptionUpdated"), false)
          }
        } else if (ast === "authorized") {
          root._showToast(strings.t("toast.vpnConnected"), false)
        } else if (ast === "needs_login") {
          root._showToast(strings.t("toast.vpnNeedsLogin"), true)
        } else if (ast === "unauthorized") {
          root._showToast(strings.t("toast.vpnUnauth"), true)
        } else if (ast === "disconnected") {
          root._showToast(strings.t("toast.vpnDisconnected"), false)
        } else if (act === "vpn-ts-down" || act === "vpn-nb-down" || act === "vpn-wg-down") {
          root._showToast(strings.t("toast.vpnDone"), false)
        } else {
          root._showToast(strings.t("toast.vpnConnecting"), false)
        }
        panel.onVpnActionCompleted(act, d)
        root.refreshSnapshot(false)
        if (act === "vpn-join-zt" || act === "vpn-set-zt" || act === "vpn-ts-up" || act === "vpn-nb-up" || act === "vpn-wg-up") {
          postVpnRefreshTimer.restart()
        }
      } else {
        var msg = (d && d.error) ? String(d.error) : strings.t("error.requestFailed")
        root.lastError = msg
        root._showToast(msg, true)
      }
    }
  }

  Process {
    id: saveZtProc
    property string buf: ""
    property string payload: ""
    onStarted: {
      if (stdinEnabled && payload) {
        write(payload)
        payload = ""
        stdinEnabled = false
      }
    }
    stdout: SplitParser { onRead: function(line) { saveZtProc.buf += line } }
    onExited: function() {
      root.savingZtToken = false
      try {
        var d = JSON.parse(saveZtProc.buf || "{}")
        if (d && d.ok) {
          root.ztTokenConfigured = true
          root.ztSuppressed = false
          root.lastError = ""
          root._showToast(strings.t("toast.ztSaved"), false)
          panel.onZtTokenSaved()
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
    id: clearZtProc
    property string buf: ""
    stdout: SplitParser { onRead: function(line) { clearZtProc.buf += line } }
    onExited: function(code) {
      var d = null
      try { d = JSON.parse(clearZtProc.buf || "{}") } catch (e) {}
      if (code === 0 && d && d.ok) {
        root.ztTokenConfigured = false
        root.ztSuppressed = false
        root.lastError = ""
        root._showToast(strings.t("toast.ztCleared"), false)
        root.refreshSnapshot(false)
      } else {
        root.ztSuppressed = true
        if (d && d.ztTokenConfigured !== undefined) {
          root.ztTokenConfigured = Boolean(d.ztTokenConfigured)
        }
        root.lastError = (d && d.error) ? String(d.error) : strings.t("error.requestFailed")
      }
    }
  }

  Process {
    id: saveZtLocalProc
    property string buf: ""
    property string payload: ""
    onStarted: {
      if (stdinEnabled && payload) {
        write(payload)
        payload = ""
        stdinEnabled = false
      }
    }
    stdout: SplitParser { onRead: function(line) { saveZtLocalProc.buf += line } }
    onExited: function() {
      root.savingZtLocalToken = false
      try {
        var d = JSON.parse(saveZtLocalProc.buf || "{}")
        if (d && d.ok) {
          root.lastError = ""
          root._showToast(strings.t("toast.ztLocalSaved"), false)
          panel.onZtLocalTokenSaved()
          root.refreshSnapshot(false)
        } else {
          root.lastError = (d && d.error) ? String(d.error) : strings.t("error.invalidZtLocalToken")
        }
      } catch (e) {
        root.lastError = strings.t("error.requestFailed")
      }
    }
  }

  Process {
    id: clearZtLocalProc
    property string buf: ""
    stdout: SplitParser { onRead: function(line) { clearZtLocalProc.buf += line } }
    onExited: function(code) {
      var d = null
      try { d = JSON.parse(clearZtLocalProc.buf || "{}") } catch (e) {}
      if (code === 0 && d && d.ok) {
        root.lastError = ""
        root._showToast(strings.t("toast.ztLocalCleared"), false)
        root.refreshSnapshot(false)
      } else {
        root.lastError = (d && d.error) ? String(d.error) : strings.t("error.requestFailed")
      }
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

  // ==================== COMPACT BAR INDICATOR ====================
  WidgetButton {
    id: button
    bar: root.bar
    text: ""
    labelVisible: false
    hasVisualContent: true
    fixedWidth: root.vertical ? -1 : Math.ceil(barRow.implicitWidth + Style.spaceReal(9))
    fixedHeight: root.vertical ? Math.ceil(barRow.implicitHeight + Style.spaceReal(7)) : -1
    tooltipText: Model.buildBarTooltip(root.effectiveSummary, {
      title: strings.t("plugin.name"),
      meshes: strings.t("tooltip.meshes"),
      peers: strings.t("tooltip.peers"),
      primaryIp: strings.t("tooltip.primaryIp"),
      offline: strings.t("tooltip.offline"),
      hint: strings.t("tooltip.hint")
    })

    onPressed: function(mouseButton) {
      if (mouseButton === Qt.MiddleButton) {
        root.refreshSnapshot(true)
      } else if (mouseButton === Qt.RightButton) {
        if (root.popupOpen && root.activeTab === "wol") root.close()
        else root.open("wol")
      } else {
        if (root.popupOpen) root.close()
        else root.open("meshes")
      }
    }

    Row {
      id: barRow
      anchors.centerIn: parent
      spacing: Style.space(5)

      NetLensIcon {
        id: barIcon
        width: Math.max(15, Math.round(Style.font.body + 2))
        height: width
        anchors.verticalCenter: parent.verticalCenter
        iconColor: {
          if (root.healthState === "error") return Commons.Color.urgent
          if (root.healthState === "warn") return Commons.Color.warning
          if (root.meshesOnline > 0) return Commons.Color.accent
          return root.bar ? root.bar.barForeground : Commons.Color.foreground
        }
      }

      PlainText {
        visible: root.showBarBadge && !root.vertical && root.barBadgeText.length > 0
        text: root.barBadgeText
        color: root.bar ? root.bar.barForeground : Commons.Color.foreground
        font.family: root.bar ? root.bar.fontFamily : Style.font.family
        font.pixelSize: Math.max(10, Math.round(Style.font.bodySmall))
        font.bold: true
        anchors.verticalCenter: parent.verticalCenter
      }
    }
  }

  // ==================== KEYBOARD PANEL POPUP ====================
  KeyboardPanel {
    id: popup
    anchorItem: root
    bar: root.bar
    owner: root
    open: root.popupOpen
    focusTarget: panel.defaultFocusTarget
    contentWidth: popup.fittedContentWidth(Style.space(544))
    contentHeight: popup.fittedContentHeight(panel.implicitHeight)

    NetPanelContent {
      id: panel
      width: parent.width
      strings: strings
      open: root.popupOpen
      activeTab: root.activeTab
      allowPublicFallbackProbes: root.allowPublicFallbackProbes
      meshesList: root.effectiveMeshes
      interfacesList: root.effectiveInterfaces
      gatewayInfo: root.effectiveGateway
      dnsList: root.effectiveDns
      wolDevicesList: root.effectiveWolDevices
      lanNeighborsList: root.effectiveLanNeighbors
      probesList: root.effectiveProbes
      summaryInfo: root.effectiveSummary
      vpnControlInfo: root.effectiveVpnControl
      loadingSnapshot: root.loadingSnapshot
      probingLatency: root.probingLatency
      wakingDevice: root.wakingDevice
      vpnBusy: root.vpnBusy
      savingZtLocalToken: root.savingZtLocalToken
      vpnAuthUrl: root.vpnAuthUrl
      vpnAuthProvider: root.vpnAuthProvider
      ztTokenConfigured: root.ztTokenConfigured
      savingZtToken: root.savingZtToken
      pastedZtToken: root.pastedZtToken
      lastError: root.lastError
      toastText: root.toastText
      toastIsError: root.toastIsError

      onTabSelected: function(tab) { root.activeTab = tab }
      onCloseRequested: root.close()
      onRefreshRequested: function(withProbe) { root.refreshSnapshot(withProbe) }
      onTogglePublicFallbackRequested: root.togglePublicFallback()
      onWakeRequested: function(dev) { root.sendWake(dev) }
      onSaveWolRequested: function(nm, mc, ip) { root.saveWolDevice(nm, mc, ip) }
      onRemoveWolRequested: function(id, nm) { root.removeWolDevice(id, nm) }
      onPasteZtTokenRequested: root.pasteZtToken()
      onPasteClipboardRequested: function(kind) { root.pasteClipboard(kind) }
      onSaveZtTokenRequested: function(tok) { root.saveZtToken(tok) }
      onClearZtTokenRequested: root.clearZtToken()
      onSaveZtLocalTokenRequested: function(tok) { root.saveZtLocalToken(tok) }
      onClearZtLocalTokenRequested: root.clearZtLocalToken()
      onVpnActionRequested: function(act, payload) { root.runVpnAction(act, payload) }
      onOpenAuthUrlRequested: function(u) { root.openAuthUrl(u) }
      onCopyRequested: function(txt) { root.copyValue(txt) }
    }
  }
}
