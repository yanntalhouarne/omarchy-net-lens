import test from "node:test"
import assert from "node:assert/strict"
import fs from "node:fs"
import path from "node:path"
import vm from "node:vm"
import { fileURLToPath } from "node:url"

const __dirname = path.dirname(fileURLToPath(import.meta.url))
const repoRoot = path.resolve(__dirname, "..")

function loadModel() {
  const src = fs.readFileSync(path.join(repoRoot, "NetModel.js"), "utf8").replace(/^\.pragma\s+library\s*/m, "")
  const ctx = vm.createContext({ Math, Date, Number, String, Boolean, Array, Object, JSON, encodeURIComponent, isFinite })
  vm.runInContext(src, ctx, { filename: "NetModel.js" })
  return ctx
}

const M = loadModel()

test("MAC, IPv4, latency, badge, and tooltip helpers work safely", () => {
  assert.equal(M.normalizeMac("aa-bb-cc-dd-ee-ff"), "AA:BB:CC:DD:EE:FF")
  assert.equal(M.normalizeMac("00:00:00:00:00:00"), "")
  assert.equal(M.normalizeMac("not-a-mac"), "")
  assert.equal(M.sanitizeIpv4("10.243.10.2"), "10.243.10.2")
  assert.equal(M.sanitizeIpv4("999.1.1.1"), "")

  assert.equal(M.latencyTier(12), "good")
  assert.equal(M.latencyTier(65), "warn")
  assert.equal(M.latencyTier(180), "bad")
  assert.equal(M.latencyTier(-1), "timeout")

  const demo = M.buildDemoState()
  assert.equal(M.formatBarBadge(demo.summary), "ZT+TS 5")
  assert.equal(M.computeHealthState(demo.summary), "warn") // 1 unauthorized ZeroTier network in demo
  assert.equal(demo.vpnControl.ztNodeId, "a1b2c3d4e5")
  assert.equal(demo.vpnControl.ztLocalTokenConfigured, true)
  assert.equal(demo.meshes[0].canConfigure, true)
  assert.equal(demo.meshes[0].allowManaged, true)
  assert.equal(M.computeHealthState({ hasLink: true, meshesOnline: 2, meshesTotal: 2, unauthMeshes: 0 }), "ok")
  assert.equal(M.computeHealthState({ hasLink: false, meshesOnline: 0 }), "error")
  assert.equal(M.computeHealthState({ hasLink: true, meshesOnline: 1, meshesTotal: 2 }), "warn")

  // VPN ID, HTTPS auth URL, confirmation key, and auth badge helpers
  assert.equal(M.normalizeZtNetworkId("8056C2E21C000001"), "8056c2e21c000001")
  assert.equal(M.normalizeZtNetworkId("not-a-network-id"), "")
  assert.equal(M.sanitizeHttpsUrl("https://my.zerotier.com/network/8056c2e21c000001"), "https://my.zerotier.com/network/8056c2e21c000001")
  assert.equal(M.sanitizeHttpsUrl("http://my.zerotier.com/network/8056c2e21c000001"), "")
  assert.equal(M.sanitizeHttpsUrl("https://user:pass@evil.example/"), "")
  assert.equal(M.sanitizeHttpsUrl("https://example.com/../etc"), "")
  const leaveKey = M.vpnActionConfirmKey("zerotier", "8056c2e21c000001", "leave")
  assert.equal(leaveKey, "vpn:zerotier:8056c2e21c000001:leave")
  assert.equal(M.isArmedVpnKeyValid(leaveKey, demo.meshes), true)
  assert.equal(M.isArmedVpnKeyValid("vpn:zerotier:0000000000000000:leave", demo.meshes), false)
  assert.equal(M.authStatusLabelKey("authorized"), "vpn.statusAuthorized")
  assert.equal(M.authStatusLabelKey("unauthorized"), "vpn.statusUnauthorized")
  assert.equal(M.authStatusTier("unauthorized"), "warn")
  assert.equal(M.authStatusTier("authorized"), "ok")

  const tip = M.buildBarTooltip(demo.summary, { title: "<b>NetLens</b>" })
  assert.equal(tip.includes("<b>"), false)
  assert.equal(tip.includes("&lt;b&gt;"), true)
})

test("static QML safety audit: PlainText, neutralized tooltips, no Array.isArray, no sh -c", () => {
  const qmlFiles = ["BarWidget.qml", "NetPanelContent.qml", "NetLensIcon.qml", "PlainText.qml"]
  for (const file of qmlFiles) {
    const content = fs.readFileSync(path.join(repoRoot, file), "utf8")
    if (file !== "PlainText.qml") {
      assert.equal(/\bText\s*\{/.test(content), false, `${file} must use PlainText instead of raw Text`)
      assert.equal(/Array\.isArray\s*\(/.test(content), false, `${file} must use Model.toArray instead of Array.isArray`)
    } else {
      assert.equal(content.includes("textFormat: Text.PlainText"), true)
    }
    for (const match of content.matchAll(/tooltipText\s*:\s*([^\n]+)/g)) {
      const expr = match[1]
      assert.equal(
        expr.includes("Model.neutralizeMarkup(") || expr.includes("Model.buildBarTooltip("),
        true,
        `${file} tooltipText must neutralize markup: ${expr}`
      )
    }
    assert.equal(/["']sh["']\s*,\s*["']-c["']/.test(content), false, `${file} must not invoke sh -c`)
  }
})

test("i18n parity audit across all 7 locales and QML strings.t keys", () => {
  const i18nDir = path.join(repoRoot, "i18n")
  const en = JSON.parse(fs.readFileSync(path.join(i18nDir, "en.json"), "utf8"))
  const enKeys = Object.keys(en).sort()

  for (const file of ["BarWidget.qml", "NetPanelContent.qml"]) {
    const content = fs.readFileSync(path.join(repoRoot, file), "utf8")
    for (const match of content.matchAll(/strings\.t\(\s*"([^"]+)"\s*\)/g)) {
      assert.equal(Object.prototype.hasOwnProperty.call(en, match[1]), true, `Missing key '${match[1]}' in en.json (${file})`)
    }
  }

  const localeFiles = fs.readdirSync(i18nDir).filter((f) => f.endsWith(".json"))
  assert.ok(localeFiles.length >= 7, "should ship at least 7 locale catalogs")
  for (const lf of localeFiles) {
    const cat = JSON.parse(fs.readFileSync(path.join(i18nDir, lf), "utf8"))
    assert.deepEqual(Object.keys(cat).sort(), enKeys, `${lf} keys must match en.json`)
  }
})
