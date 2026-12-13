# NetLens — Mesh VPN, LAN & Wake-on-LAN Cockpit for Omarchy

![NetLens Preview](preview.png)

A native, unprivileged network cockpit for `omarchy-shell` that unifies **ZeroTier**, **Tailscale / Headscale**, **NetBird**, and **WireGuard** meshes with **local interfaces & DNS**, **1-click Wake-on-LAN**, and **live round-trip latency probes**.

## Features

- **Unified Bar Badge** — custom monochrome constellation emblem with active mesh pill (`ZT 5`, `ZT+TS 5`, or `LAN`) and automatic amber/red link indicators.
- **Multi-Mesh VPN Control & Authorization Status (`v1.1.0`)** — auto-discovers **ZeroTier**, **Tailscale / Headscale**, **NetBird**, and **WireGuard** meshes alongside live authorization badges (**Authorized**, **Not Authorized**, **Login Required**, **Connecting…**, **Disconnected**), local mesh IPs (1-click copy via `wl-copy` stdin), online peers with hostnames, and ms latency pills. Click **+ Connect VPN** right inside the Meshes tab to:
  - **ZeroTier:** Full unprivileged ZeroTier Central client — copy your 10-character **Node ID** in one click, paste your local ZeroTier authtoken right inside the panel (saved privately at `~/.config/omarchy/net-lens/zerotier-local.token` `0600`, or use `~/.zeroTierOneAuthToken`), join any 16-character Network ID, immediately see **Authorized (`OK`)** vs **Not Authorized (`ACCESS_DENIED`)** with a 1-click **Authorize ↗** link to ZeroTier Central, soft pause/resume (`allowManaged`), toggle per-network **Managed / DNS / Default Route / Global** options inline, or leave with 2-click confirmation. *(Talks directly to the local loopback ZeroTier service `127.0.0.1:9993` with `zerotier-cli` fallback.)*
  - **Tailscale / Headscale:** Connect (`tailscale up`, optional `https://` Headscale login server), open browser authorization links (`NeedsLogin`), monitor machine approval (`NeedsMachineAuth`), or disconnect with 2-click confirmation. *(Uses Tailscale's unprivileged operator mode.)*
  - **NetBird:** Connect (`netbird up`, optional masked Setup Key passed strictly via child environment `NB_SETUP_KEY` — never process `argv` — and optional `https://` management URL), open SSO login URLs, or disconnect with 2-click confirmation.
  - **WireGuard:** Toggle saved **NetworkManager** WireGuard profiles via unprivileged `nmcli` (verified strictly as `type=wireguard` before toggling — never touches Wi-Fi/Ethernet profiles).
- **1-Click Wake-on-LAN** — discovers LAN neighbors with MAC addresses from kernel neighbor tables so you can save homelab machines in one click and transmit pure-UDP magic packets without external tools.
- **Interfaces & DNS Telemetry** — displays active Wi-Fi, Ethernet, and VPN interfaces with IPv4/IPv6 copy, MAC address, live RX/TX byte counters, default gateway, and DNS resolvers.
- **Live Latency Diagnostics** — measures round-trip latency to your default gateway, configured non-loopback DNS resolvers, and active mesh peers using bounded non-privileged probes with color-coded bars. Public DNS fallback probes (Cloudflare `1.1.1.1` / Google `8.8.8.8`) are **off by default** and require explicit opt-in from the Latency tab or plugin settings.
- **Keyboard-First & Multilingual** — native Wayland `KeyboardPanel` (`1`–`4` tabs, `R` refresh/probe, `Esc` close) and 7 built-in languages (`en`, `da`, `de`, `es`, `fr`, `ja`, `pt-BR`).

## Requirements

- **Omarchy** (`omarchy-shell`)
- **Python 3** (standard library only — zero external packages)
- Standard Linux networking (`ip` from `iproute2`, `/sys/class/net`, `/etc/resolv.conf`)
- Optional: `wl-copy` / `wl-paste` (clipboard), local ZeroTier daemon (`127.0.0.1:9993` + authtoken) or `zerotier-cli`, `tailscale` (Tailscale operator mode), `netbird`, `nmcli` (NetworkManager WireGuard profiles)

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

- **Unprivileged & opt-in external queries** — requires zero elevated privileges and never invokes privilege escalation tools. All VPN actions run strictly unprivileged through native user-mode paths (loopback `127.0.0.1:9993` ZeroTier service API / `zerotier-cli`, `tailscale` operator mode, `netbird`, and `nmcli` strictly verified against `type=wireguard` UUIDs), with 2-click confirmation on every Leave / Disconnect action. Both public DNS fallback latency probes (`1.1.1.1` / `8.8.8.8`) and ZeroTier Central member-name lookups (`api.zerotier.com`) are strictly **off by default** and require explicit user opt-in. Opening the panel can perform bounded reverse-DNS (`PTR`) lookups for unknown LAN and mesh peer addresses through your system's configured DNS resolver, independently of the public fallback latency probe setting.
- **Hardened local storage** — `~/.config/omarchy/net-lens/wol.json` and the optional `zerotier.token` / `zerotier-local.token` files are read with `O_NOFOLLOW | O_NONBLOCK` + uid/mode `0600` verification (auto-tightening permissive legacy files) and written atomically via `tempfile.mkstemp`. ZeroTier API requests refuse redirects and enforce strict TLS (for `api.zerotier.com`) or strict loopback `127.0.0.1:9993` (for local daemon control) plus wall-clock deadlines; token removal verifies deletion before reporting success and suppresses further API use on failure.
- **Bounded probes & safe UI** — every subprocess and socket probe enforces strict deadlines plus a `BarWidget.qml` watchdog timer; all dynamic strings render through `Text.PlainText` with neutralized tooltips and stdin-only clipboard copies.

## License

MIT — see [LICENSE](LICENSE).
