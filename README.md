# NetLens — Mesh VPN, LAN & Wake-on-LAN Cockpit for Omarchy

![NetLens Preview](preview.png)

A native, unprivileged network cockpit for `omarchy-shell` that unifies **ZeroTier**, **Tailscale / Headscale**, **NetBird**, and **WireGuard** meshes with **local interfaces & DNS**, **1-click Wake-on-LAN**, and **live round-trip latency probes**.

## Features

- **Unified Bar Badge** — custom monochrome constellation emblem with active mesh pill (`ZT 5`, `ZT+TS 5`, or `LAN`) and automatic amber/red link indicators.
- **Multi-Mesh VPN View & Hostnames** — auto-discovers ZeroTier (`zt*`), Tailscale/Headscale, NetBird, and WireGuard interfaces alongside local mesh IPs (1-click copy via `wl-copy` stdin) and online peers with live hostnames (resolved from `/etc/hosts`, `~/.ssh/config`, saved Wake-on-LAN labels, local mDNS via `avahi-browse`, reverse DNS, plus an optional ZeroTier Central API token) and ms latency pills.
- **1-Click Wake-on-LAN** — discovers LAN neighbors with MAC addresses from kernel neighbor tables so you can save homelab machines in one click and transmit pure-UDP magic packets without external tools.
- **Interfaces & DNS Telemetry** — displays active Wi-Fi, Ethernet, and VPN interfaces with IPv4/IPv6 copy, MAC address, live RX/TX byte counters, default gateway, and DNS resolvers.
- **Live Latency Diagnostics** — measures round-trip latency to your default gateway, configured non-loopback DNS resolvers, and active mesh peers using bounded non-privileged probes with color-coded bars. Public DNS fallback probes (Cloudflare `1.1.1.1` / Google `8.8.8.8`) are **off by default** and require explicit opt-in from the Latency tab or plugin settings.
- **Keyboard-First & Multilingual** — native Wayland `KeyboardPanel` (`1`–`4` tabs, `R` refresh/probe, `Esc` close) and 7 built-in languages (`en`, `da`, `de`, `es`, `fr`, `ja`, `pt-BR`).

## Requirements

- **Omarchy** (`omarchy-shell`)
- **Python 3** (standard library only — zero external packages)
- Standard Linux networking (`ip` from `iproute2`, `/sys/class/net`, `/etc/resolv.conf`)
- Optional: `wl-copy` (clipboard copy), `tailscale` / `netbird` CLIs if installed

## Installation

Install directly from the Omarchy Plugin Marketplace or via the CLI:

```bash
omarchy plugin install https://github.com/yanntalhouarne/omarchy-net-lens
```

Then enable **NetLens** in your Omarchy bar settings.

## Removal

```bash
omarchy plugin remove io.github.yanntalhouarne.net-lens
```

Optional cleanup of saved Wake-on-LAN device list:

```bash
rm -rf ~/.config/omarchy/net-lens
```

## Security & Privacy

- **Unprivileged & opt-in external queries** — requires zero elevated privileges and never mutates network configuration. Both public DNS fallback latency probes (`1.1.1.1` / `8.8.8.8`) and ZeroTier Central member-name lookups (`api.zerotier.com`) are strictly **off by default** and require explicit user opt-in. Opening the panel can perform bounded reverse-DNS (`PTR`) lookups for unknown LAN and mesh peer addresses through your system's configured DNS resolver, independently of the public fallback latency probe setting.
- **Hardened local storage** — `~/.config/omarchy/net-lens/wol.json` and the optional `zerotier.token` are read with `O_NOFOLLOW | O_NONBLOCK` + uid/mode `0600` verification (auto-tightening permissive legacy files) and written atomically via `tempfile.mkstemp`. ZeroTier API requests refuse redirects and enforce strict TLS + wall-clock deadlines; token removal verifies deletion before reporting success and suppresses further API use on failure.
- **Bounded probes & safe UI** — every subprocess and socket probe enforces strict deadlines plus a `BarWidget.qml` watchdog timer; all dynamic strings render through `Text.PlainText` with neutralized tooltips and stdin-only clipboard copies.

## License

MIT — see [LICENSE](LICENSE).
