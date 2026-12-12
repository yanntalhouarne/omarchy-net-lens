import QtQuick

// Procedural monochrome mesh-network constellation emblem that scales crisply
// at any HiDPI bar size and follows Omarchy theme colors live.
Canvas {
  id: root
  property color iconColor: "#ffffff"

  implicitWidth: 16
  implicitHeight: 16
  antialiasing: true
  renderStrategy: Canvas.Cooperative

  onIconColorChanged: requestPaint()
  onWidthChanged: requestPaint()
  onHeightChanged: requestPaint()

  onPaint: {
    var ctx = getContext("2d")
    ctx.reset()
    var w = width
    var h = height
    if (w <= 0 || h <= 0) return

    var s = Math.min(w, h)
    var ox = (w - s) / 2
    var oy = (h - s) / 2
    var cx = ox + s * 0.50
    var cy = oy + s * 0.50
    var lw = Math.max(1.2, s * 0.085)

    // Outer subtle mesh ring
    ctx.strokeStyle = iconColor
    ctx.globalAlpha = 0.38
    ctx.lineWidth = Math.max(1.0, s * 0.065)
    ctx.beginPath()
    ctx.arc(cx, cy, s * 0.37, 0, Math.PI * 2)
    ctx.stroke()

    // 3 outer mesh nodes
    var nodes = [
      { x: ox + s * 0.50, y: oy + s * 0.14 },
      { x: ox + s * 0.18, y: oy + s * 0.72 },
      { x: ox + s * 0.82, y: oy + s * 0.72 }
    ]

    // Connecting spokes from center to outer nodes
    ctx.globalAlpha = 0.85
    ctx.lineWidth = lw
    ctx.lineCap = "round"
    for (var i = 0; i < nodes.length; i++) {
      ctx.beginPath()
      ctx.moveTo(cx, cy)
      ctx.lineTo(nodes[i].x, nodes[i].y)
      ctx.stroke()
    }

    // Center hub + outer nodes
    ctx.globalAlpha = 1.0
    ctx.fillStyle = iconColor
    ctx.beginPath()
    ctx.arc(cx, cy, s * 0.14, 0, Math.PI * 2)
    ctx.fill()

    for (var j = 0; j < nodes.length; j++) {
      ctx.beginPath()
      ctx.arc(nodes[j].x, nodes[j].y, s * 0.105, 0, Math.PI * 2)
      ctx.fill()
    }
  }
}
