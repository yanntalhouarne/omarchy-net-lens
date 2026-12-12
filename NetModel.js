.pragma library

var MAC_RE = /^([0-9A-Fa-f]{2})[:-]([0-9A-Fa-f]{2})[:-]([0-9A-Fa-f]{2})[:-]([0-9A-Fa-f]{2})[:-]([0-9A-Fa-f]{2})[:-]([0-9A-Fa-f]{2})$/
var IPV4_RE = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/

function isList(v) {
  return Array.isArray(v) || Boolean(v && typeof v === "object" && typeof v.length === "number")
}

function toArray(v) {
  if (!isList(v)) return []
  var out = []
  for (var i = 0; i < v.length; i++) out.push(v[i])
  return out
}

function truncateText(raw, maxLen) {
  var limit = maxLen > 0 ? maxLen : 120
  var s = String(raw === undefined || raw === null ? "" : raw)
    .replace(/[\x00-\x1f\x7f]+/g, " ")
    .trim()
  if (s.length <= limit) return s
  return s.slice(0, Math.max(1, limit - 1)) + "…"
}

function neutralizeMarkup(raw, maxLen) {
  var clean = truncateText(raw, maxLen || 160)
  return clean
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;")
}

function normalizeMac(raw) {
  var s = String(raw || "").trim()
  var m = MAC_RE.exec(s)
  if (!m) return ""
  var norm = [m[1], m[2], m[3], m[4], m[5], m[6]].join(":").toUpperCase()
  if (norm === "00:00:00:00:00:00" || norm === "FF:FF:FF:FF:FF:FF") return ""
  return norm
}

function sanitizeIpv4(raw) {
  var s = String(raw || "").trim()
  var m = IPV4_RE.exec(s)
  if (!m) return ""
  for (var i = 1; i <= 4; i++) {
    var oct = Number(m[i])
    if (oct < 0 || oct > 255) return ""
  }
  return s
}

function formatBytes(bytes) {
  var b = Number(bytes) || 0
  if (b <= 0) return "0 B"
  var units = ["B", "KB", "MB", "GB", "TB", "PB"]
  var idx = 0
  var val = b
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024
    idx++
  }
  return (val >= 100 || idx === 0 ? Math.round(val) : val.toFixed(1)) + " " + units[idx]
}

function latencyTier(ms) {
  var n = Number(ms)
  if (!isFinite(n) || n < 0) return "timeout"
  if (n <= 35) return "good"
  if (n <= 120) return "warn"
  return "bad"
}

function latencyBarFraction(ms) {
  var n = Number(ms)
  if (!isFinite(n) || n < 0) return 0
  return Math.max(0.06, Math.min(1.0, n / 150.0))
}

function formatBarBadge(summary) {
  var s = summary || {}
  var codes = toArray(s.meshCodes)
  if (codes.length > 0) {
    var head = codes.slice(0, 2).join("+")
    var peers = Number(s.peersOnline) || 0
    return peers > 0 ? (head + " " + peers) : head
  }
  return s.hasLink ? "LAN" : ""
}

function computeHealthState(summary) {
  var s = summary || {}
  if (!s.hasLink && (Number(s.meshesOnline) || 0) === 0) return "error"
  if ((Number(s.meshesTotal) || 0) > (Number(s.meshesOnline) || 0)) return "warn"
  return "ok"
}

function mergeInlineSettings(existing, patch) {
  var next = {}
  if (existing && typeof existing === "object") {
    var keys = Object.keys(existing)
    for (var i = 0; i < keys.length; i++) next[keys[i]] = existing[keys[i]]
  }
  if (patch && typeof patch === "object") {
    var pkeys = Object.keys(patch)
    for (var j = 0; j < pkeys.length; j++) next[pkeys[j]] = patch[pkeys[j]]
  }
  return next
}

function buildBarTooltip(summary, labels) {
  var s = summary || {}
  var L = labels || {}
  var lines = [neutralizeMarkup(L.title || "NetLens", 48)]
  if (!s.hasLink && (Number(s.meshesOnline) || 0) === 0) {
    lines.push(neutralizeMarkup(L.offline || "No active network link", 96))
  } else {
    var codes = toArray(s.meshCodes)
    if (codes.length > 0) {
      lines.push(neutralizeMarkup(
        String(L.meshes || "%1 active mesh(es): %2")
          .replace("%1", String(Number(s.meshesOnline) || 0))
          .replace("%2", codes.join(", ")),
        96
      ))
      lines.push(neutralizeMarkup(
        String(L.peers || "%1 online peer(s)").replace("%1", String(Number(s.peersOnline) || 0)),
        96
      ))
    }
    if (s.primaryIp) {
      lines.push(neutralizeMarkup(
        String(L.primaryIp || "Primary IP: %1").replace("%1", String(s.primaryIp)),
        96
      ))
    }
  }
  if (L.hint) lines.push(neutralizeMarkup(L.hint, 120))
  return lines.join("\n")
}

function buildDemoState() {
  var meshes = [
    {
      id: "mesh-zt0", kind: "zerotier", code: "ZT", name: "ZeroTier (homelab)", iface: "ztrfygvgqj",
      online: true, localIp: "10.243.219.151",
      peers: [
        { name: "pve-condo", ip: "10.243.223.105", online: true, latencyMs: 14 },
        { name: "pve-home", ip: "10.243.104.185", online: true, latencyMs: 38 },
        { name: "ha-coap-pi", ip: "10.243.120.130", online: true, latencyMs: 22 }
      ]
    },
    {
      id: "mesh-ts0", kind: "tailscale", code: "TS", name: "Tailscale", iface: "tailscale0",
      online: true, localIp: "100.88.1.4",
      peers: [
        { name: "build-box", ip: "100.88.14.22", online: true, latencyMs: 19 },
        { name: "edge-vps", ip: "100.88.20.9", online: true, latencyMs: 64 }
      ]
    }
  ]

  var wolDevices = [
    { id: "wol-1", name: "yann-machine", mac: "70:85:C2:41:9A:10", ip: "10.0.0.43", online: true, latencyMs: 3 },
    { id: "wol-2", name: "yann-itx", mac: "BC:FC:E7:E9:19:B8", ip: "10.0.0.116", online: false, latencyMs: -1 },
    { id: "wol-3", name: "nas-backup", mac: "68:1D:EF:5D:55:A8", ip: "10.0.0.30", online: false, latencyMs: -1 }
  ]

  var interfaces = [
    { name: "ztrfygvgqj", kind: "zerotier", up: true, ipv4: "10.243.219.151", ipv6: "", mac: "82:B5:D1:82:91:24", rxBytes: 6312369969, txBytes: 674480560, isDefault: false },
    { name: "tailscale0", kind: "tailscale", up: true, ipv4: "100.88.1.4", ipv6: "", mac: "", rxBytes: 1420000000, txBytes: 318000000, isDefault: false },
    { name: "wlP4p1s0", kind: "wifi", up: true, ipv4: "10.0.0.175", ipv6: "2601:447:d000::eacf", mac: "70:26:61:00:42:C2", rxBytes: 10361468713, txBytes: 2819375692, isDefault: true }
  ]

  var probes = [
    { label: "Gateway", ip: "10.0.0.1", kind: "gateway", latencyMs: 4, reachable: true },
    { label: "Cloudflare DNS", ip: "1.1.1.1", kind: "dns", latencyMs: 18, reachable: true },
    { label: "pve-condo", ip: "10.243.223.105", kind: "peer", latencyMs: 14, reachable: true },
    { label: "pve-home", ip: "10.243.104.185", kind: "peer", latencyMs: 38, reachable: true },
    { label: "edge-vps", ip: "100.88.20.9", kind: "peer", latencyMs: 64, reachable: true }
  ]

  return {
    meshes: meshes,
    interfaces: interfaces,
    gateway: { ip: "10.0.0.1", iface: "wlP4p1s0" },
    dns: ["1.1.1.1", "9.9.9.9"],
    wolDevices: wolDevices,
    lanNeighbors: [
      { name: "yann-itx", ip: "10.0.0.116", mac: "BC:FC:E7:E9:19:B8", iface: "wlP4p1s0", online: true },
      { name: "nas-backup", ip: "10.0.0.30", mac: "68:1D:EF:5D:55:A8", iface: "wlP4p1s0", online: true }
    ],
    probes: probes,
    summary: {
      meshesOnline: 2,
      meshesTotal: 2,
      meshCodes: ["ZT", "TS"],
      peersOnline: 5,
      hasLink: true,
      primaryIp: "10.0.0.175",
      primaryIface: "wlP4p1s0"
    }
  }
}
