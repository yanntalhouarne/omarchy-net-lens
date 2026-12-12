import QtQuick
import QtQuick.Layouts
import qs.Commons
import qs.Commons as Commons
import qs.Ui
import "NetModel.js" as Model

// 4-tab Mesh VPN, Wake-on-LAN, Interfaces & Latency cockpit hosted inside KeyboardPanel.
Item {
  id: popup

  required property var strings
  property bool open: false
  property string activeTab: "meshes"
  property bool allowPublicFallbackProbes: false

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
  property bool ztTokenConfigured: false
  property bool savingZtToken: false
  property string pastedZtToken: ""
  property string lastError: ""
  property string toastText: ""
  property bool toastIsError: false

  // Local state
  property bool showAddWol: false
  property bool showZtTokenBox: false
  property string armedKey: ""

  signal tabSelected(string tab)
  signal closeRequested()
  signal refreshRequested(bool withProbe)
  signal togglePublicFallbackRequested()
  signal wakeRequested(var device)
  signal saveWolRequested(string nameVal, string macVal, string ipVal)
  signal removeWolRequested(string devId, string devName)
  signal pasteZtTokenRequested()
  signal saveZtTokenRequested(string tokenVal)
  signal clearZtTokenRequested()
  signal copyRequested(string text)

  implicitWidth: Style.space(544)
  implicitHeight: mainCol.implicitHeight
  readonly property alias defaultFocusTarget: keySink

  readonly property color fg: Commons.Color.popups.text
  readonly property color muted: Commons.Color.muted
  readonly property color accent: Commons.Color.accent
  readonly property color warnCol: Commons.Color.warning
  readonly property color critCol: Commons.Color.urgent
  readonly property color okCol: "#34d399"
  readonly property color cardBg: Qt.rgba(fg.r, fg.g, fg.b, 0.04)
  readonly property color cardBorder: Qt.rgba(fg.r, fg.g, fg.b, 0.11)
  readonly property color inputBg: Qt.rgba(fg.r, fg.g, fg.b, 0.06)

  function _cardRadius() {
    var cr = Style.cornerRadius
    if (cr <= 0) return Style.space(4)
    return Math.min(cr, Style.space(8))
  }

  function _latencyColor(ms) {
    var tier = Model.latencyTier(ms)
    if (tier === "good") return popup.okCol
    if (tier === "warn") return popup.warnCol
    if (tier === "bad") return popup.critCol
    return popup.muted
  }

  function _ifaceGlyph(kind) {
    if (kind === "wifi") return "󰖩"
    if (kind === "ethernet") return "󰈀"
    return "󰖂"
  }

  function _armAction(key, callback) {
    if (armedKey === key) {
      armedKey = ""
      armTimer.stop()
      callback()
    } else {
      armedKey = key
      armTimer.restart()
    }
  }

  function onWolSaved() {
    showAddWol = false
    wolNameInput.text = ""
    wolMacInput.text = ""
    wolIpInput.text = ""
  }

  function onZtTokenSaved() {
    showZtTokenBox = false
    ztTokenInput.text = ""
  }

  onPastedZtTokenChanged: {
    if (pastedZtToken) ztTokenInput.text = pastedZtToken
  }

  Timer {
    id: armTimer
    interval: 4500
    onTriggered: popup.armedKey = ""
  }

  onOpenChanged: {
    if (open) keySink.forceActiveFocus()
    else {
      armedKey = ""
      armTimer.stop()
    }
  }

  Item {
    id: keySink
    focus: true
    Keys.onPressed: function(event) {
      if (event.key === Qt.Key_Escape) {
        if (popup.showZtTokenBox) {
          popup.showZtTokenBox = false
        } else if (popup.showAddWol) {
          popup.showAddWol = false
        } else if (popup.armedKey) {
          popup.armedKey = ""
        } else {
          popup.closeRequested()
        }
        event.accepted = true
        return
      }
      if (wolNameInput.activeFocus || wolMacInput.activeFocus || wolIpInput.activeFocus || ztTokenInput.activeFocus) return
      if (event.key === Qt.Key_R) {
        popup.refreshRequested(true)
        event.accepted = true
      } else if (event.key === Qt.Key_1) {
        popup.tabSelected("meshes")
        event.accepted = true
      } else if (event.key === Qt.Key_2) {
        popup.tabSelected("wol")
        event.accepted = true
      } else if (event.key === Qt.Key_3) {
        popup.tabSelected("interfaces")
        event.accepted = true
      } else if (event.key === Qt.Key_4) {
        popup.tabSelected("latency")
        event.accepted = true
      }
    }
  }

  Column {
    id: mainCol
    width: parent.width
    spacing: Style.space(8)

    // ===================== HEADER =====================
    RowLayout {
      width: parent.width
      spacing: Style.space(8)

      Row {
        spacing: Style.space(7)
        Layout.alignment: Qt.AlignVCenter

        NetLensIcon {
          width: Style.space(18)
          height: Style.space(18)
          iconColor: popup.accent
          anchors.verticalCenter: parent.verticalCenter
        }

        Column {
          spacing: 1
          anchors.verticalCenter: parent.verticalCenter

          PlainText {
            text: strings.t("plugin.name")
            color: popup.fg
            font.family: Style.font.family
            font.pixelSize: Style.font.subtitle
            font.bold: true
          }

          PlainText {
            text: (Number(popup.summaryInfo.meshesOnline) || 0) > 0
              ? strings.t("header.subtitle")
                  .arg(Number(popup.summaryInfo.meshesOnline) || 0)
                  .arg(Number(popup.summaryInfo.peersOnline) || 0)
              : (popup.summaryInfo.hasLink
                  ? strings.t("header.lanOnly").arg(popup.summaryInfo.primaryIp || "")
                  : strings.t("header.offline"))
            color: popup.muted
            font.family: Style.font.family
            font.pixelSize: Math.max(9, Style.font.caption - 1)
          }
        }
      }

      Item { Layout.fillWidth: true }

      // 4-tab pill switcher
      Rectangle {
        radius: popup._cardRadius()
        color: popup.cardBg
        border.width: Style.spacing.hairline
        border.color: popup.cardBorder
        implicitWidth: tabRow.implicitWidth + Style.space(6)
        implicitHeight: Style.space(26)

        Row {
          id: tabRow
          anchors.centerIn: parent
          spacing: Style.space(2)

          Repeater {
            model: [
              { id: "meshes",     icon: "󰖂", label: strings.t("tab.meshes") },
              { id: "wol",        icon: "󰐥", label: strings.t("tab.wol") },
              { id: "interfaces", icon: "󰈀", label: strings.t("tab.interfaces") },
              { id: "latency",    icon: "󰓅", label: strings.t("tab.latency") }
            ]
            delegate: Rectangle {
              id: tBtn
              required property var modelData
              readonly property bool active: popup.activeTab === modelData.id
              radius: Math.max(2, popup._cardRadius() - 2)
              color: active
                ? Qt.rgba(popup.accent.r, popup.accent.g, popup.accent.b, 0.24)
                : (tHover.hovered ? Qt.rgba(popup.fg.r, popup.fg.g, popup.fg.b, 0.08) : "transparent")
              implicitWidth: tInner.implicitWidth + Style.space(11)
              implicitHeight: Style.space(20)

              HoverHandler { id: tHover }
              MouseArea {
                anchors.fill: parent
                cursorShape: Qt.PointingHandCursor
                onClicked: popup.tabSelected(tBtn.modelData.id)
              }

              Row {
                id: tInner
                anchors.centerIn: parent
                spacing: Style.space(4)
                PlainText {
                  text: tBtn.modelData.icon
                  color: tBtn.active ? popup.accent : popup.muted
                  font.family: Style.font.family
                  font.pixelSize: Math.max(9, Style.font.caption - 1)
                  anchors.verticalCenter: parent.verticalCenter
                }
                PlainText {
                  text: tBtn.modelData.label
                  color: tBtn.active ? popup.fg : popup.muted
                  font.family: Style.font.family
                  font.pixelSize: Math.max(9, Style.font.caption - 1)
                  font.bold: tBtn.active
                  anchors.verticalCenter: parent.verticalCenter
                }
              }
            }
          }
        }
      }

      Button {
        iconText: "󰑐"
        iconSize: Style.font.bodySmall
        tooltipText: Model.neutralizeMarkup(strings.t("action.refresh"), 48)
        horizontalPadding: Style.space(5)
        verticalPadding: Style.space(4)
        foreground: popup.loadingSnapshot ? popup.accent : popup.muted
        onClicked: popup.refreshRequested(true)
      }
    }

    // Toast / Error Banner
    Rectangle {
      visible: popup.toastText.length > 0 || (popup.lastError.length > 0 && popup.activeTab !== "wol")
      width: parent.width
      implicitHeight: visible ? Style.space(26) : 0
      radius: popup._cardRadius()
      color: (popup.toastText ? popup.toastIsError : true)
        ? Qt.rgba(popup.critCol.r, popup.critCol.g, popup.critCol.b, 0.16)
        : Qt.rgba(popup.okCol.r, popup.okCol.g, popup.okCol.b, 0.14)
      border.width: Style.spacing.hairline
      border.color: (popup.toastText ? popup.toastIsError : true)
        ? Qt.rgba(popup.critCol.r, popup.critCol.g, popup.critCol.b, 0.45)
        : Qt.rgba(popup.okCol.r, popup.okCol.g, popup.okCol.b, 0.40)

      PlainText {
        anchors.left: parent.left
        anchors.right: parent.right
        anchors.verticalCenter: parent.verticalCenter
        anchors.leftMargin: Style.space(10)
        anchors.rightMargin: Style.space(10)
        elide: Text.ElideRight
        text: popup.toastText || popup.lastError
        color: (popup.toastText ? popup.toastIsError : true) ? popup.critCol : popup.fg
        font.family: Style.font.family
        font.pixelSize: Style.font.caption
      }
    }

    // ===================== TAB 1: MESHES =====================
    Column {
      visible: popup.activeTab === "meshes"
      width: parent.width
      spacing: Style.space(6)

      // Inline opt-in ZeroTier Central API token card (resolves ZeroTier member hostnames)
      Rectangle {
        visible: popup.showZtTokenBox
        width: parent.width
        implicitHeight: ztTokCol.implicitHeight + Style.space(14)
        radius: popup._cardRadius()
        color: Qt.rgba(popup.accent.r, popup.accent.g, popup.accent.b, 0.08)
        border.width: Style.spacing.hairline
        border.color: Qt.rgba(popup.accent.r, popup.accent.g, popup.accent.b, 0.40)

        Column {
          id: ztTokCol
          anchors.left: parent.left
          anchors.right: parent.right
          anchors.top: parent.top
          anchors.margins: Style.space(8)
          spacing: Style.space(6)

          PlainText {
            width: parent.width
            wrapMode: Text.WordWrap
            text: strings.t("meshes.ztTokenHint")
            color: popup.muted
            font.family: Style.font.family
            font.pixelSize: Math.max(9, Style.font.caption - 1)
          }

          RowLayout {
            width: parent.width
            spacing: Style.space(6)

            Rectangle {
              Layout.fillWidth: true
              implicitHeight: Style.space(26)
              radius: Style.space(4)
              color: popup.inputBg
              border.width: Style.spacing.hairline
              border.color: ztTokenInput.activeFocus ? popup.accent : popup.cardBorder

              TextInput {
                id: ztTokenInput
                anchors.fill: parent
                anchors.leftMargin: Style.space(7)
                anchors.rightMargin: Style.space(7)
                verticalAlignment: TextInput.AlignVCenter
                echoMode: TextInput.Password
                maximumLength: 128
                color: popup.fg
                font.family: Style.font.family
                font.pixelSize: Style.font.caption
                clip: true
                onAccepted: if (!popup.savingZtToken) popup.saveZtTokenRequested(text)
                // Route all keyboard paste shortcuts through the bounded Python helper instead of native Qt clipboard read
                Keys.onShortcutOverride: function(event) {
                  if (event.matches(StandardKey.Paste)
                      || (event.key === Qt.Key_V && (event.modifiers & Qt.ControlModifier))
                      || (event.key === Qt.Key_Insert && (event.modifiers & Qt.ShiftModifier))) {
                    event.accepted = true
                  }
                }
                Keys.onPressed: function(event) {
                  if (event.matches(StandardKey.Paste)
                      || (event.key === Qt.Key_V && (event.modifiers & Qt.ControlModifier))
                      || (event.key === Qt.Key_Insert && (event.modifiers & Qt.ShiftModifier))) {
                    event.accepted = true
                    popup.pasteZtTokenRequested()
                  }
                }
                // Block middle-click primary-selection paste & right-click context paste on the secret field
                MouseArea {
                  anchors.fill: parent
                  acceptedButtons: Qt.MiddleButton | Qt.RightButton
                  onPressed: function(mouse) {
                    mouse.accepted = true
                    if (mouse.button === Qt.MiddleButton) popup.pasteZtTokenRequested()
                  }
                }
                PlainText {
                  visible: ztTokenInput.text.length === 0
                  anchors.verticalCenter: parent.verticalCenter
                  text: strings.t("meshes.ztTokenPlaceholder")
                  color: popup.muted
                  font.family: Style.font.family
                  font.pixelSize: Math.max(9, Style.font.caption - 1)
                }
              }
            }

            Button {
              text: strings.t("action.paste")
              fontSize: Math.max(9, Style.font.caption - 1)
              bordered: true
              horizontalPadding: Style.space(7)
              verticalPadding: Style.space(2)
              foreground: popup.fg
              accent: popup.accent
              onClicked: popup.pasteZtTokenRequested()
            }

            Button {
              text: popup.savingZtToken ? "…" : strings.t("action.save")
              fontSize: Math.max(9, Style.font.caption - 1)
              bordered: true
              horizontalPadding: Style.space(8)
              verticalPadding: Style.space(2)
              foreground: popup.accent
              accent: popup.accent
              onClicked: if (!popup.savingZtToken) popup.saveZtTokenRequested(ztTokenInput.text)
            }

            Button {
              visible: popup.ztTokenConfigured
              text: strings.t("action.remove")
              fontSize: Math.max(9, Style.font.caption - 1)
              bordered: true
              horizontalPadding: Style.space(7)
              verticalPadding: Style.space(2)
              foreground: popup.critCol
              accent: popup.critCol
              onClicked: {
                popup.showZtTokenBox = false
                popup.clearZtTokenRequested()
              }
            }
          }
        }
      }

      Rectangle {
        width: parent.width
        implicitHeight: Math.min(Style.space(356), Math.max(Style.space(120), meshCol.implicitHeight + Style.space(14)))
        radius: popup._cardRadius()
        color: popup.cardBg
        border.width: Style.spacing.hairline
        border.color: popup.cardBorder
        clip: true

        PlainText {
          visible: Model.toArray(popup.meshesList).length === 0
          anchors.centerIn: parent
          width: parent.width - Style.space(36)
          horizontalAlignment: Text.AlignHCenter
          wrapMode: Text.WordWrap
          text: strings.t("meshes.empty")
          color: popup.muted
          font.family: Style.font.family
          font.pixelSize: Style.font.bodySmall
        }

        Flickable {
          anchors.fill: parent
          anchors.margins: Style.space(6)
          contentWidth: width
          contentHeight: meshCol.implicitHeight
          clip: true
          interactive: contentHeight > height
          boundsBehavior: Flickable.StopAtBounds

          Column {
            id: meshCol
            width: parent.width
            spacing: Style.space(6)

            Repeater {
              model: Model.toArray(popup.meshesList)
              delegate: Rectangle {
                id: mCard
                required property var modelData
                readonly property var peerList: Model.toArray(modelData.peers)

                width: meshCol.width
                implicitHeight: mInnerCol.implicitHeight + Style.space(16)
                radius: Math.max(2, popup._cardRadius() - 2)
                color: Qt.rgba(popup.fg.r, popup.fg.g, popup.fg.b, 0.03)
                border.width: Style.spacing.hairline
                border.color: mCard.modelData.online ? popup.cardBorder : Qt.rgba(popup.warnCol.r, popup.warnCol.g, popup.warnCol.b, 0.45)

                Column {
                  id: mInnerCol
                  anchors.left: parent.left
                  anchors.right: parent.right
                  anchors.top: parent.top
                  anchors.margins: Style.space(8)
                  spacing: Style.space(6)

                  // Mesh header row
                  RowLayout {
                    width: parent.width
                    spacing: Style.space(7)

                    Rectangle {
                      Layout.preferredWidth: 8
                      Layout.preferredHeight: 8
                      radius: 4
                      color: mCard.modelData.online ? popup.okCol : popup.warnCol
                    }

                    Rectangle {
                      radius: Style.space(3)
                      color: Qt.rgba(popup.accent.r, popup.accent.g, popup.accent.b, 0.20)
                      implicitWidth: mCodeLbl.implicitWidth + Style.space(8)
                      implicitHeight: Style.space(16)
                      PlainText {
                        id: mCodeLbl
                        anchors.centerIn: parent
                        text: mCard.modelData.code
                        color: popup.accent
                        font.family: Style.font.family
                        font.pixelSize: Math.max(8, Style.font.caption - 1)
                        font.bold: true
                      }
                    }

                    PlainText {
                      text: mCard.modelData.name
                      color: popup.fg
                      font.family: Style.font.family
                      font.pixelSize: Style.font.bodySmall
                      font.bold: true
                    }

                    PlainText {
                      text: strings.t("meshes.peersCount").arg(mCard.peerList.length)
                      color: popup.muted
                      font.family: Style.font.family
                      font.pixelSize: Math.max(9, Style.font.caption - 1)
                      Layout.fillWidth: true
                    }

                    // Opt-in ZeroTier Central member-name API toggle
                    Button {
                      visible: mCard.modelData.kind === "zerotier"
                      text: popup.ztTokenConfigured ? strings.t("meshes.ztNamesOn") : strings.t("meshes.ztNames")
                      fontSize: Math.max(9, Style.font.caption - 1)
                      bordered: true
                      horizontalPadding: Style.space(6)
                      verticalPadding: Style.space(1)
                      foreground: popup.ztTokenConfigured ? popup.accent : popup.muted
                      accent: popup.accent
                      onClicked: {
                        popup.showZtTokenBox = !popup.showZtTokenBox
                        if (popup.showZtTokenBox) Qt.callLater(function() { ztTokenInput.forceActiveFocus() })
                      }
                    }

                    // Clickable local mesh IP badge
                    Rectangle {
                      visible: Boolean(mCard.modelData.localIp)
                      radius: Style.space(4)
                      color: locIpHover.hovered
                        ? Qt.rgba(popup.accent.r, popup.accent.g, popup.accent.b, 0.24)
                        : Qt.rgba(popup.fg.r, popup.fg.g, popup.fg.b, 0.06)
                      border.width: Style.spacing.hairline
                      border.color: popup.cardBorder
                      implicitWidth: locIpRow.implicitWidth + Style.space(10)
                      implicitHeight: Style.space(20)

                      HoverHandler { id: locIpHover }
                      MouseArea {
                        anchors.fill: parent
                        cursorShape: Qt.PointingHandCursor
                        onClicked: popup.copyRequested(mCard.modelData.localIp)
                      }
                      Row {
                        id: locIpRow
                        anchors.centerIn: parent
                        spacing: Style.space(4)
                        PlainText { text: mCard.modelData.localIp; color: popup.fg; font.family: Style.font.family; font.pixelSize: Math.max(9, Style.font.caption - 1); font.bold: true; anchors.verticalCenter: parent.verticalCenter }
                        PlainText { text: "󰆏"; color: popup.muted; font.family: Style.font.family; font.pixelSize: Math.max(9, Style.font.caption - 1); anchors.verticalCenter: parent.verticalCenter }
                      }
                    }
                  }

                  PlainText {
                    visible: mCard.peerList.length === 0
                    width: parent.width
                    text: strings.t("meshes.noPeers")
                    color: popup.muted
                    font.family: Style.font.family
                    font.pixelSize: Math.max(9, Style.font.caption - 1)
                  }

                  // Peer list inside mesh
                  Column {
                    visible: mCard.peerList.length > 0
                    width: parent.width
                    spacing: Style.space(3)

                    Repeater {
                      model: mCard.peerList.slice(0, 12)
                      delegate: Rectangle {
                        id: pRow
                        required property var modelData
                        width: parent.width
                        height: Style.space(26)
                        radius: Style.space(4)
                        color: pRowHover.hovered ? Qt.rgba(popup.fg.r, popup.fg.g, popup.fg.b, 0.07) : Qt.rgba(popup.fg.r, popup.fg.g, popup.fg.b, 0.02)

                        HoverHandler { id: pRowHover }
                        MouseArea {
                          anchors.fill: parent
                          cursorShape: Qt.PointingHandCursor
                          onClicked: popup.copyRequested(pRow.modelData.ip)
                        }

                        RowLayout {
                          anchors.fill: parent
                          anchors.leftMargin: Style.space(8)
                          anchors.rightMargin: Style.space(8)
                          spacing: Style.space(7)

                          Rectangle {
                            Layout.preferredWidth: 6
                            Layout.preferredHeight: 6
                            radius: 3
                            color: pRow.modelData.online ? popup.okCol : popup.muted
                          }

                          PlainText {
                            text: pRow.modelData.name
                            color: popup.fg
                            font.family: Style.font.family
                            font.pixelSize: Style.font.caption
                            font.bold: true
                            elide: Text.ElideRight
                            Layout.fillWidth: true
                          }

                          PlainText {
                            visible: pRow.modelData.name !== pRow.modelData.ip
                            text: pRow.modelData.ip
                            color: popup.muted
                            font.family: Style.font.family
                            font.pixelSize: Math.max(9, Style.font.caption - 1)
                          }

                          // Latency pill when probed
                          Rectangle {
                            visible: Number(pRow.modelData.latencyMs) >= 0
                            radius: Style.space(3)
                            color: Qt.rgba(popup._latencyColor(pRow.modelData.latencyMs).r, popup._latencyColor(pRow.modelData.latencyMs).g, popup._latencyColor(pRow.modelData.latencyMs).b, 0.16)
                            implicitWidth: latTxt.implicitWidth + Style.space(8)
                            implicitHeight: Style.space(16)
                            PlainText {
                              id: latTxt
                              anchors.centerIn: parent
                              text: pRow.modelData.latencyMs + " ms"
                              color: popup._latencyColor(pRow.modelData.latencyMs)
                              font.family: Style.font.family
                              font.pixelSize: Math.max(8, Style.font.caption - 1)
                              font.bold: true
                            }
                          }

                          PlainText {
                            text: "󰆏"
                            color: pRowHover.hovered ? popup.accent : popup.muted
                            font.family: Style.font.family
                            font.pixelSize: Math.max(9, Style.font.caption - 1)
                          }
                        }
                      }
                    }
                  }
                }
              }
            }
          }
        }
      }
    }

    // ===================== TAB 2: WAKE-ON-LAN =====================
    Column {
      visible: popup.activeTab === "wol"
      width: parent.width
      spacing: Style.space(7)

      Rectangle {
        width: parent.width
        implicitHeight: wolCol.implicitHeight + Style.space(16)
        radius: popup._cardRadius()
        color: popup.cardBg
        border.width: Style.spacing.hairline
        border.color: popup.cardBorder

        Column {
          id: wolCol
          anchors.left: parent.left
          anchors.right: parent.right
          anchors.top: parent.top
          anchors.margins: Style.space(8)
          spacing: Style.space(6)

          RowLayout {
            width: parent.width
            PlainText {
              text: strings.t("wol.savedTitle")
              color: popup.muted
              font.family: Style.font.family
              font.pixelSize: Math.max(9, Style.font.caption - 1)
              font.bold: true
              Layout.fillWidth: true
            }
            Button {
              text: strings.t("action.addWol")
              iconText: "󰐕"
              fontSize: Math.max(9, Style.font.caption - 1)
              iconSize: Style.font.caption
              bordered: true
              horizontalPadding: Style.space(7)
              verticalPadding: Style.space(2)
              foreground: popup.fg
              accent: popup.accent
              onClicked: {
                popup.showAddWol = !popup.showAddWol
                if (popup.showAddWol) Qt.callLater(function() { wolNameInput.forceActiveFocus() })
              }
            }
          }

          PlainText {
            visible: Model.toArray(popup.wolDevicesList).length === 0 && !popup.showAddWol
            width: parent.width
            wrapMode: Text.WordWrap
            text: strings.t("wol.empty")
            color: popup.muted
            font.family: Style.font.family
            font.pixelSize: Style.font.caption
          }

          Repeater {
            model: Model.toArray(popup.wolDevicesList)
            delegate: Rectangle {
              id: wCard
              required property var modelData
              readonly property string rmKey: "rmwol:" + modelData.id
              width: wolCol.width
              height: Style.space(40)
              radius: Math.max(2, popup._cardRadius() - 2)
              color: Qt.rgba(popup.fg.r, popup.fg.g, popup.fg.b, 0.025)
              border.width: Style.spacing.hairline
              border.color: Qt.rgba(popup.fg.r, popup.fg.g, popup.fg.b, 0.08)

              RowLayout {
                anchors.fill: parent
                anchors.leftMargin: Style.space(9)
                anchors.rightMargin: Style.space(7)
                spacing: Style.space(7)

                Rectangle {
                  Layout.preferredWidth: 8
                  Layout.preferredHeight: 8
                  radius: 4
                  color: wCard.modelData.online ? popup.okCol : Qt.rgba(popup.muted.r, popup.muted.g, popup.muted.b, 0.45)
                }

                Column {
                  Layout.fillWidth: true
                  spacing: 1
                  PlainText {
                    text: wCard.modelData.name
                    color: popup.fg
                    font.family: Style.font.family
                    font.pixelSize: Style.font.bodySmall
                    font.bold: true
                  }
                  PlainText {
                    width: parent.width
                    elide: Text.ElideRight
                    text: wCard.modelData.mac + (wCard.modelData.ip ? (" · " + wCard.modelData.ip) : "") + " · " + (wCard.modelData.online ? strings.t("wol.online") : strings.t("wol.sleeping"))
                    color: popup.muted
                    font.family: Style.font.family
                    font.pixelSize: Math.max(9, Style.font.caption - 1)
                  }
                }

                Button {
                  text: popup.armedKey === wCard.rmKey ? strings.t("action.confirm") : ""
                  iconText: "󰆴"
                  fontSize: Math.max(9, Style.font.caption - 1)
                  iconSize: Style.font.caption
                  tooltipText: Model.neutralizeMarkup(strings.t("action.remove"), 32)
                  horizontalPadding: Style.space(4)
                  verticalPadding: Style.space(2)
                  foreground: popup.armedKey === wCard.rmKey ? popup.critCol : popup.muted
                  onClicked: popup._armAction(wCard.rmKey, function() { popup.removeWolRequested(wCard.modelData.id, wCard.modelData.name) })
                }

                Button {
                  text: strings.t("action.wake")
                  iconText: "󰐥"
                  fontSize: Style.font.caption
                  iconSize: Style.font.caption
                  bordered: true
                  horizontalPadding: Style.space(8)
                  verticalPadding: Style.space(2)
                  foreground: popup.okCol
                  accent: popup.okCol
                  onClicked: popup.wakeRequested(wCard.modelData)
                }
              }
            }
          }

          // Inline Add WoL Device Form + LAN Neighbor quick-picks
          Rectangle {
            visible: popup.showAddWol
            width: parent.width
            implicitHeight: visible ? addWolCol.implicitHeight + Style.space(16) : 0
            radius: Math.max(2, popup._cardRadius() - 2)
            color: Qt.rgba(popup.fg.r, popup.fg.g, popup.fg.b, 0.03)
            border.width: Style.spacing.hairline
            border.color: Qt.rgba(popup.accent.r, popup.accent.g, popup.accent.b, 0.45)

            Column {
              id: addWolCol
              anchors.left: parent.left
              anchors.right: parent.right
              anchors.top: parent.top
              anchors.margins: Style.space(8)
              spacing: Style.space(6)

              PlainText {
                text: strings.t("wol.addTitle")
                color: popup.fg
                font.family: Style.font.family
                font.pixelSize: Style.font.caption
                font.bold: true
              }

              Flow {
                visible: Model.toArray(popup.lanNeighborsList).length > 0
                width: parent.width
                spacing: Style.space(4)

                PlainText {
                  text: strings.t("wol.lanPicks")
                  color: popup.muted
                  font.family: Style.font.family
                  font.pixelSize: Math.max(9, Style.font.caption - 1)
                }

                Repeater {
                  model: Model.toArray(popup.lanNeighborsList).slice(0, 6)
                  delegate: Rectangle {
                    id: nbChip
                    required property var modelData
                    radius: Style.space(3)
                    color: Qt.rgba(popup.accent.r, popup.accent.g, popup.accent.b, 0.14)
                    border.width: Style.spacing.hairline
                    border.color: Qt.rgba(popup.accent.r, popup.accent.g, popup.accent.b, 0.35)
                    implicitWidth: nbTxt.implicitWidth + Style.space(10)
                    implicitHeight: Style.space(18)
                    PlainText {
                      id: nbTxt
                      anchors.centerIn: parent
                      text: (nbChip.modelData.name && nbChip.modelData.name !== nbChip.modelData.ip)
                        ? (nbChip.modelData.name + " · " + nbChip.modelData.ip)
                        : nbChip.modelData.ip
                      color: popup.fg
                      font.family: Style.font.family
                      font.pixelSize: Math.max(9, Style.font.caption - 1)
                    }
                    MouseArea {
                      anchors.fill: parent
                      cursorShape: Qt.PointingHandCursor
                      onClicked: {
                        wolNameInput.text = nbChip.modelData.name
                        wolMacInput.text = nbChip.modelData.mac
                        wolIpInput.text = nbChip.modelData.ip
                      }
                    }
                  }
                }
              }

              RowLayout {
                width: parent.width
                spacing: Style.space(6)
                Rectangle {
                  Layout.fillWidth: true
                  Layout.preferredWidth: 1
                  implicitHeight: Style.space(26)
                  radius: Style.space(4)
                  color: popup.inputBg
                  border.width: Style.spacing.hairline
                  border.color: wolNameInput.activeFocus ? popup.accent : popup.cardBorder
                  TextInput {
                    id: wolNameInput
                    anchors.fill: parent
                    anchors.leftMargin: Style.space(7)
                    anchors.rightMargin: Style.space(7)
                    verticalAlignment: TextInput.AlignVCenter
                    color: popup.fg
                    font.family: Style.font.family
                    font.pixelSize: Style.font.caption
                    clip: true
                    PlainText { visible: wolNameInput.text.length === 0; anchors.verticalCenter: parent.verticalCenter; text: strings.t("wol.namePlaceholder"); color: popup.muted; font.family: Style.font.family; font.pixelSize: Math.max(9, Style.font.caption - 1) }
                  }
                }
                Rectangle {
                  Layout.fillWidth: true
                  Layout.preferredWidth: 1.2
                  implicitHeight: Style.space(26)
                  radius: Style.space(4)
                  color: popup.inputBg
                  border.width: Style.spacing.hairline
                  border.color: wolMacInput.activeFocus ? popup.accent : popup.cardBorder
                  TextInput {
                    id: wolMacInput
                    anchors.fill: parent
                    anchors.leftMargin: Style.space(7)
                    anchors.rightMargin: Style.space(7)
                    verticalAlignment: TextInput.AlignVCenter
                    color: popup.fg
                    font.family: Style.font.family
                    font.pixelSize: Style.font.caption
                    clip: true
                    PlainText { visible: wolMacInput.text.length === 0; anchors.verticalCenter: parent.verticalCenter; text: strings.t("wol.macPlaceholder"); color: popup.muted; font.family: Style.font.family; font.pixelSize: Math.max(9, Style.font.caption - 1) }
                  }
                }
              }

              RowLayout {
                width: parent.width
                spacing: Style.space(6)
                Rectangle {
                  Layout.fillWidth: true
                  implicitHeight: Style.space(26)
                  radius: Style.space(4)
                  color: popup.inputBg
                  border.width: Style.spacing.hairline
                  border.color: wolIpInput.activeFocus ? popup.accent : popup.cardBorder
                  TextInput {
                    id: wolIpInput
                    anchors.fill: parent
                    anchors.leftMargin: Style.space(7)
                    anchors.rightMargin: Style.space(7)
                    verticalAlignment: TextInput.AlignVCenter
                    color: popup.fg
                    font.family: Style.font.family
                    font.pixelSize: Style.font.caption
                    clip: true
                    PlainText { visible: wolIpInput.text.length === 0; anchors.verticalCenter: parent.verticalCenter; text: strings.t("wol.ipPlaceholder"); color: popup.muted; font.family: Style.font.family; font.pixelSize: Math.max(9, Style.font.caption - 1) }
                  }
                }
                Button {
                  text: strings.t("action.cancel")
                  fontSize: Style.font.caption
                  horizontalPadding: Style.space(8)
                  verticalPadding: Style.space(3)
                  foreground: popup.muted
                  onClicked: popup.showAddWol = false
                }
                Button {
                  text: strings.t("action.save")
                  fontSize: Style.font.caption
                  bordered: true
                  horizontalPadding: Style.space(10)
                  verticalPadding: Style.space(3)
                  foreground: popup.fg
                  accent: popup.accent
                  onClicked: popup.saveWolRequested(wolNameInput.text, wolMacInput.text, wolIpInput.text)
                }
              }

              PlainText {
                visible: popup.lastError.length > 0
                width: parent.width
                wrapMode: Text.WordWrap
                text: popup.lastError
                color: popup.critCol
                font.family: Style.font.family
                font.pixelSize: Math.max(9, Style.font.caption - 1)
              }
            }
          }
        }
      }
    }

    // ===================== TAB 3: INTERFACES =====================
    Column {
      visible: popup.activeTab === "interfaces"
      width: parent.width
      spacing: Style.space(7)

      // Gateway & DNS card
      Rectangle {
        width: parent.width
        implicitHeight: Style.space(34)
        radius: popup._cardRadius()
        color: popup.cardBg
        border.width: Style.spacing.hairline
        border.color: popup.cardBorder

        RowLayout {
          anchors.fill: parent
          anchors.leftMargin: Style.space(10)
          anchors.rightMargin: Style.space(10)
          spacing: Style.space(10)

          PlainText { text: strings.t("iface.gateway"); color: popup.muted; font.family: Style.font.family; font.pixelSize: Math.max(9, Style.font.caption - 1); font.bold: true }
          PlainText { text: popup.gatewayInfo.ip || strings.t("iface.none"); color: popup.fg; font.family: Style.font.family; font.pixelSize: Style.font.caption; font.bold: true }
          Rectangle { Layout.preferredWidth: Style.spacing.hairline; Layout.preferredHeight: Style.space(12); color: popup.cardBorder }
          PlainText { text: strings.t("iface.dns"); color: popup.muted; font.family: Style.font.family; font.pixelSize: Math.max(9, Style.font.caption - 1); font.bold: true }
          PlainText {
            Layout.fillWidth: true
            elide: Text.ElideRight
            text: Model.toArray(popup.dnsList).length > 0 ? Model.toArray(popup.dnsList).join(", ") : strings.t("iface.none")
            color: popup.fg
            font.family: Style.font.family
            font.pixelSize: Style.font.caption
          }
        }
      }

      // Interfaces list
      Rectangle {
        width: parent.width
        implicitHeight: Math.min(Style.space(290), Math.max(Style.space(96), ifCol.implicitHeight + Style.space(14)))
        radius: popup._cardRadius()
        color: popup.cardBg
        border.width: Style.spacing.hairline
        border.color: popup.cardBorder
        clip: true

        PlainText {
          visible: Model.toArray(popup.interfacesList).length === 0
          anchors.centerIn: parent
          text: strings.t("iface.empty")
          color: popup.muted
          font.family: Style.font.family
          font.pixelSize: Style.font.bodySmall
        }

        Column {
          id: ifCol
          anchors.left: parent.left
          anchors.right: parent.right
          anchors.top: parent.top
          anchors.margins: Style.space(6)
          spacing: Style.space(4)

          Repeater {
            model: Model.toArray(popup.interfacesList).slice(0, 6)
            delegate: Rectangle {
              id: iRow
              required property var modelData
              width: ifCol.width
              height: Style.space(44)
              radius: Math.max(2, popup._cardRadius() - 2)
              color: iHover.hovered ? Qt.rgba(popup.fg.r, popup.fg.g, popup.fg.b, 0.06) : Qt.rgba(popup.fg.r, popup.fg.g, popup.fg.b, 0.025)
              border.width: Style.spacing.hairline
              border.color: Qt.rgba(popup.fg.r, popup.fg.g, popup.fg.b, 0.08)

              HoverHandler { id: iHover }
              MouseArea {
                anchors.fill: parent
                cursorShape: iRow.modelData.ipv4 ? Qt.PointingHandCursor : Qt.ArrowCursor
                onClicked: if (iRow.modelData.ipv4) popup.copyRequested(iRow.modelData.ipv4)
              }

              RowLayout {
                anchors.fill: parent
                anchors.leftMargin: Style.space(9)
                anchors.rightMargin: Style.space(9)
                spacing: Style.space(8)

                PlainText {
                  text: popup._ifaceGlyph(iRow.modelData.kind)
                  color: iRow.modelData.up ? popup.accent : popup.muted
                  font.family: Style.font.family
                  font.pixelSize: Style.font.bodySmall
                }

                Column {
                  Layout.fillWidth: true
                  spacing: 1
                  Row {
                    spacing: Style.space(6)
                    PlainText { text: iRow.modelData.name; color: popup.fg; font.family: Style.font.family; font.pixelSize: Style.font.bodySmall; font.bold: true }
                    PlainText { visible: Boolean(iRow.modelData.ipv4); text: iRow.modelData.ipv4; color: popup.accent; font.family: Style.font.family; font.pixelSize: Style.font.caption; font.bold: true; anchors.verticalCenter: parent.verticalCenter }
                  }
                  PlainText {
                    width: parent.width
                    elide: Text.ElideRight
                    text: (iRow.modelData.mac ? (iRow.modelData.mac + " · ") : "") + strings.t("iface.rxTx").arg(Model.formatBytes(iRow.modelData.rxBytes)).arg(Model.formatBytes(iRow.modelData.txBytes))
                    color: popup.muted
                    font.family: Style.font.family
                    font.pixelSize: Math.max(9, Style.font.caption - 1)
                  }
                }

                PlainText {
                  visible: Boolean(iRow.modelData.ipv4)
                  text: "󰆏"
                  color: iHover.hovered ? popup.accent : popup.muted
                  font.family: Style.font.family
                  font.pixelSize: Style.font.caption
                }
              }
            }
          }
        }
      }
    }

    // ===================== TAB 4: LATENCY =====================
    Column {
      visible: popup.activeTab === "latency"
      width: parent.width
      spacing: Style.space(7)

      Rectangle {
        width: parent.width
        implicitHeight: Math.max(Style.space(120), latCol.implicitHeight + Style.space(16))
        radius: popup._cardRadius()
        color: popup.cardBg
        border.width: Style.spacing.hairline
        border.color: popup.cardBorder

        Column {
          id: latCol
          anchors.left: parent.left
          anchors.right: parent.right
          anchors.top: parent.top
          anchors.margins: Style.space(8)
          spacing: Style.space(6)

          RowLayout {
            width: parent.width
            PlainText {
              text: strings.t("latency.title")
              color: popup.muted
              font.family: Style.font.family
              font.pixelSize: Math.max(9, Style.font.caption - 1)
              font.bold: true
              Layout.fillWidth: true
            }
            Button {
              text: popup.probingLatency ? strings.t("action.probing") : strings.t("action.runProbe")
              iconText: "󰓅"
              fontSize: Math.max(9, Style.font.caption - 1)
              iconSize: Style.font.caption
              bordered: true
              horizontalPadding: Style.space(8)
              verticalPadding: Style.space(2)
              foreground: popup.fg
              accent: popup.accent
              onClicked: popup.refreshRequested(true)
            }
          }

          // Explicit opt-in for third-party public DNS fallback probes (off by default)
          Rectangle {
            width: parent.width
            implicitHeight: Math.max(Style.space(28), optInRow.implicitHeight + Style.space(8))
            radius: Math.max(2, popup._cardRadius() - 2)
            color: Qt.rgba(popup.fg.r, popup.fg.g, popup.fg.b, 0.03)
            border.width: Style.spacing.hairline
            border.color: popup.allowPublicFallbackProbes
              ? Qt.rgba(popup.accent.r, popup.accent.g, popup.accent.b, 0.35)
              : Qt.rgba(popup.fg.r, popup.fg.g, popup.fg.b, 0.09)

            RowLayout {
              id: optInRow
              anchors.left: parent.left
              anchors.right: parent.right
              anchors.verticalCenter: parent.verticalCenter
              anchors.leftMargin: Style.space(8)
              anchors.rightMargin: Style.space(6)
              spacing: Style.space(8)

              PlainText {
                Layout.fillWidth: true
                elide: Text.ElideRight
                text: strings.t("latency.publicFallback")
                color: popup.muted
                font.family: Style.font.family
                font.pixelSize: Math.max(9, Style.font.caption - 1)
              }

              Rectangle {
                implicitWidth: optBtnTxt.implicitWidth + Style.space(14)
                implicitHeight: Style.space(20)
                radius: height / 2
                color: popup.allowPublicFallbackProbes
                  ? Qt.rgba(popup.accent.r, popup.accent.g, popup.accent.b, 0.20)
                  : Qt.rgba(popup.fg.r, popup.fg.g, popup.fg.b, 0.08)
                border.width: Style.spacing.hairline
                border.color: popup.allowPublicFallbackProbes
                  ? Qt.rgba(popup.accent.r, popup.accent.g, popup.accent.b, 0.55)
                  : Qt.rgba(popup.fg.r, popup.fg.g, popup.fg.b, 0.16)

                PlainText {
                  id: optBtnTxt
                  anchors.centerIn: parent
                  text: popup.allowPublicFallbackProbes ? strings.t("latency.publicFallbackOn") : strings.t("latency.publicFallbackOff")
                  color: popup.allowPublicFallbackProbes ? popup.accent : popup.muted
                  font.family: Style.font.family
                  font.pixelSize: Math.max(9, Style.font.caption - 1)
                  font.bold: true
                }

                MouseArea {
                  anchors.fill: parent
                  cursorShape: Qt.PointingHandCursor
                  onClicked: popup.togglePublicFallbackRequested()
                }
              }
            }
          }

          PlainText {
            visible: Model.toArray(popup.probesList).length === 0
            width: parent.width
            wrapMode: Text.WordWrap
            text: strings.t("latency.empty")
            color: popup.muted
            font.family: Style.font.family
            font.pixelSize: Style.font.caption
          }

          Repeater {
            model: Model.toArray(popup.probesList).slice(0, 8)
            delegate: RowLayout {
              id: prRow
              required property var modelData
              width: latCol.width
              spacing: Style.space(8)

              PlainText {
                Layout.preferredWidth: Style.space(112)
                elide: Text.ElideRight
                text: prRow.modelData.label
                color: popup.fg
                font.family: Style.font.family
                font.pixelSize: Style.font.caption
                font.bold: true
              }

              PlainText {
                Layout.preferredWidth: Style.space(98)
                elide: Text.ElideRight
                text: prRow.modelData.ip
                color: popup.muted
                font.family: Style.font.family
                font.pixelSize: Math.max(9, Style.font.caption - 1)
              }

              Rectangle {
                Layout.fillWidth: true
                implicitHeight: Style.space(6)
                radius: Style.space(3)
                color: Qt.rgba(popup.fg.r, popup.fg.g, popup.fg.b, 0.10)
                Rectangle {
                  width: prRow.modelData.reachable ? parent.width * Model.latencyBarFraction(prRow.modelData.latencyMs) : 0
                  height: parent.height
                  radius: parent.radius
                  color: popup._latencyColor(prRow.modelData.latencyMs)
                }
              }

              PlainText {
                Layout.preferredWidth: Style.space(52)
                horizontalAlignment: Text.AlignRight
                text: prRow.modelData.reachable ? (prRow.modelData.latencyMs + " ms") : strings.t("latency.unreachable")
                color: popup._latencyColor(prRow.modelData.latencyMs)
                font.family: Style.font.family
                font.pixelSize: Style.font.caption
                font.bold: true
              }
            }
          }
        }
      }
    }
  }
}
