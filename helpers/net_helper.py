#!/usr/bin/env python3
"""
NetLens helper for Omarchy.

Pure Python 3 stdlib only. Unprivileged multi-mesh VPN & LAN cockpit covering
ZeroTier, Tailscale/Headscale, NetBird, WireGuard, local interfaces & DNS,
pure-UDP Wake-on-LAN magic packets, and bounded round-trip latency probes.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import errno
import ipaddress
import json
import os
import re
import selectors
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import time
from typing import Any

CONFIG_DIR = os.path.expanduser("~/.config/omarchy/net-lens")
WOL_PATH = os.path.join(CONFIG_DIR, "wol.json")

MAX_WOL_DEVICES = 24
MAX_PEERS_PER_MESH = 32
MAX_PROBES = 12
PROBE_TOTAL_DEADLINE_SEC = 3.2

MAC_RE = re.compile(r"^([0-9A-Fa-f]{2})[:-]([0-9A-Fa-f]{2})[:-]([0-9A-Fa-f]{2})[:-]([0-9A-Fa-f]{2})[:-]([0-9A-Fa-f]{2})[:-]([0-9A-Fa-f]{2})$")
DEV_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,47}$")
IFACE_SKIP_PREFIXES = ("lo", "docker", "veth", "br-", "virbr", "podman", "cni-", "flannel", "cali")


def clean_text(raw: Any, max_len: int = 80) -> str:
    s = re.sub(r"[\x00-\x1f\x7f]+", " ", str("" if raw is None else raw)).strip()
    if len(s) > max_len:
        return s[: max(1, max_len - 1)] + "…"
    return s


def normalize_mac(raw: Any) -> str:
    s = str(raw or "").strip()
    m = MAC_RE.match(s)
    if not m:
        return ""
    norm = ":".join(g.upper() for g in m.groups())
    if norm in ("00:00:00:00:00:00", "FF:FF:FF:FF:FF:FF"):
        return ""
    return norm


def normalize_ipv4(raw: Any) -> str:
    s = str(raw or "").strip().split("/", 1)[0]
    if not s:
        return ""
    try:
        addr = ipaddress.ip_address(s)
        if addr.version == 4 and not addr.is_unspecified and not addr.is_multicast:
            return str(addr)
    except ValueError:
        pass
    return ""


def build_wol_packet(mac: str) -> bytes:
    norm = normalize_mac(mac)
    if not norm:
        raise ValueError("Invalid MAC address.")
    raw = bytes.fromhex(norm.replace(":", ""))
    return b"\xff" * 6 + raw * 16


def _terminate_and_reap(proc: subprocess.Popen[bytes]) -> None:
    try:
        proc.kill()
    except OSError:
        pass
    try:
        proc.wait(timeout=2.0)
    except (subprocess.TimeoutExpired, OSError):
        pass


def _run_cmd(argv: list[str], timeout: float = 2.5, max_bytes: int = 524288) -> tuple[int, str]:
    """Stream stdout with strict byte cap and wall-clock deadline; terminate & reap on overflow/timeout."""
    try:
        proc = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    except OSError:
        return 1, ""
    assert proc.stdout is not None
    sel = selectors.DefaultSelector()
    fd = proc.stdout.fileno()
    os.set_blocking(fd, False)
    sel.register(fd, selectors.EVENT_READ)
    chunks: list[bytes] = []
    total = 0
    deadline = time.monotonic() + max(0.3, float(timeout))
    try:
        while sel.get_map():
            rem = deadline - time.monotonic()
            if rem <= 0:
                _terminate_and_reap(proc)
                return 124, ""
            events = sel.select(timeout=min(0.2, rem))
            if not events:
                if proc.poll() is not None:
                    events = sel.select(timeout=0)
                    if not events:
                        break
                else:
                    continue
            for key, _ in events:
                try:
                    part = os.read(key.fileobj, 16384)
                except BlockingIOError:
                    continue
                except OSError:
                    part = b""
                if not part:
                    sel.unregister(key.fileobj)
                    continue
                if total + len(part) > max_bytes:
                    _terminate_and_reap(proc)
                    return 122, ""
                chunks.append(part)
                total += len(part)
        rem = max(0.2, deadline - time.monotonic())
        try:
            rc = proc.wait(timeout=rem)
        except subprocess.TimeoutExpired:
            _terminate_and_reap(proc)
            return 124, ""
        return rc, b"".join(chunks).decode("utf-8", errors="replace")
    finally:
        sel.close()
        try:
            proc.stdout.close()
        except OSError:
            pass
        if proc.poll() is None:
            _terminate_and_reap(proc)


def _read_etc_hosts(path: str = "/etc/hosts") -> dict[str, str]:
    out: dict[str, str] = {}
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh.read(65536).splitlines():
                line = line.split("#", 1)[0].strip()
                if not line:
                    continue
                parts = line.split()
                if len(parts) < 2:
                    continue
                ip = normalize_ipv4(parts[0])
                if ip and ip not in out:
                    out[ip] = clean_text(parts[1], 48)
    except OSError:
        pass
    return out


def parse_resolv_conf(text: str) -> list[str]:
    servers: list[str] = []
    seen: set[str] = set()
    for line in (text or "").splitlines():
        line = line.split("#", 1)[0].strip()
        parts = line.split()
        if len(parts) >= 2 and parts[0].lower() == "nameserver":
            ns = clean_text(parts[1], 64)
            if ns and ns not in seen:
                seen.add(ns)
                servers.append(ns)
                if len(servers) >= 4:
                    break
    return servers


def classify_interface(ifname: str) -> str:
    low = (ifname or "").lower()
    if low.startswith("zt"):
        return "zerotier"
    if low.startswith("tailscale") or low.startswith("ts"):
        return "tailscale"
    if low == "wt0" or low.startswith("nb"):
        return "netbird"
    if low.startswith("wg"):
        return "wireguard"
    if low.startswith("wl"):
        return "wifi"
    if low.startswith("en") or low.startswith("eth"):
        return "ethernet"
    return "other"


def _read_sys_int(path: str) -> int:
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return max(0, int(fh.read(64).strip()))
    except (OSError, ValueError):
        return 0


def parse_interfaces_and_routes(
    addr_json: str,
    route_json: str,
    sys_net_root: str = "/sys/class/net",
) -> tuple[list[dict[str, Any]], dict[str, str], set[str]]:
    self_ips: set[str] = {"127.0.0.1", "::1"}
    gateway = {"ip": "", "iface": ""}
    try:
        routes = json.loads(route_json or "[]")
        if isinstance(routes, list):
            for r in routes:
                if isinstance(r, dict) and r.get("dst") == "default" and r.get("gateway"):
                    gw = normalize_ipv4(r.get("gateway"))
                    if gw:
                        gateway = {"ip": gw, "iface": clean_text(r.get("dev", ""), 32)}
                        break
    except ValueError:
        pass

    interfaces: list[dict[str, Any]] = []
    try:
        arr = json.loads(addr_json or "[]")
    except ValueError:
        arr = []
    if not isinstance(arr, list):
        arr = []

    for item in arr:
        if not isinstance(item, dict):
            continue
        ifname = clean_text(item.get("ifname", ""), 32)
        if not ifname:
            continue
        low = ifname.lower()
        if any(low == p or low.startswith(p) for p in IFACE_SKIP_PREFIXES):
            continue
        ipv4s: list[str] = []
        ipv6s: list[str] = []
        broadcasts: list[str] = []
        for ai in item.get("addr_info") or []:
            if not isinstance(ai, dict) or not ai.get("local"):
                continue
            loc = str(ai["local"])
            self_ips.add(loc)
            fam = ai.get("family")
            if fam == "inet":
                ipv4s.append(loc)
                if ai.get("broadcast"):
                    b = normalize_ipv4(ai["broadcast"])
                    if b:
                        broadcasts.append(b)
            elif fam == "inet6" and not loc.startswith("fe80:"):
                ipv6s.append(loc)

        flags = item.get("flags") or []
        oper = str(item.get("operstate") or "").upper()
        is_up = (oper == "UP") or ("UP" in flags and bool(ipv4s or ipv6s))
        kind = classify_interface(ifname)
        if not is_up and kind == "other":
            continue

        rx_bytes = _read_sys_int(os.path.join(sys_net_root, ifname, "statistics", "rx_bytes"))
        tx_bytes = _read_sys_int(os.path.join(sys_net_root, ifname, "statistics", "tx_bytes"))
        mac = normalize_mac(item.get("address") or "")

        interfaces.append({
            "name": ifname,
            "kind": kind,
            "up": is_up,
            "ipv4": ipv4s[0] if ipv4s else "",
            "ipv4All": ipv4s,
            "ipv6": ipv6s[0] if ipv6s else "",
            "mac": mac,
            "broadcast": broadcasts[0] if broadcasts else "",
            "rxBytes": rx_bytes,
            "txBytes": tx_bytes,
            "isDefault": ifname == gateway["iface"],
        })

    kind_order = {"zerotier": 0, "tailscale": 1, "netbird": 2, "wireguard": 3, "ethernet": 4, "wifi": 5, "other": 6}
    interfaces.sort(key=lambda x: (0 if x["up"] else 1, kind_order.get(x["kind"], 9), x["name"]))
    return interfaces, gateway, self_ips


def parse_neighbors(
    neigh_json: str,
    self_ips: set[str],
    hosts_map: dict[str, str],
) -> tuple[dict[str, list[dict[str, Any]]], list[dict[str, Any]]]:
    """Split kernel neighbors into mesh peers (by iface) and LAN WoL candidates (with MAC)."""
    mesh_peers: dict[str, list[dict[str, Any]]] = {}
    lan_devices: list[dict[str, Any]] = []
    seen_lan: set[str] = set()
    try:
        arr = json.loads(neigh_json or "[]")
    except ValueError:
        arr = []
    if not isinstance(arr, list):
        return mesh_peers, lan_devices

    for entry in arr:
        if not isinstance(entry, dict):
            continue
        ip = normalize_ipv4(entry.get("dst"))
        dev = clean_text(entry.get("dev", ""), 32)
        if not ip or not dev or ip in self_ips:
            continue
        states = [str(s).upper() for s in (entry.get("state") or [])]
        if "FAILED" in states or "INCOMPLETE" in states:
            continue
        mac = normalize_mac(entry.get("lladdr") or "")
        kind = classify_interface(dev)
        label = hosts_map.get(ip, "") or ip
        if kind in ("zerotier", "tailscale", "netbird", "wireguard"):
            mesh_peers.setdefault(dev, []).append({
                "name": label,
                "ip": ip,
                "mac": mac,
                "online": "REACHABLE" in states or "DELAY" in states or "PROBE" in states or "STALE" in states,
                "latencyMs": -1,
            })
        elif kind in ("wifi", "ethernet") and mac and mac not in seen_lan:
            seen_lan.add(mac)
            lan_devices.append({
                "name": hosts_map.get(ip, "") or ip,
                "ip": ip,
                "mac": mac,
                "iface": dev,
                "online": "REACHABLE" in states or "DELAY" in states,
            })
    return mesh_peers, lan_devices[:16]


def parse_tailscale_mesh(ts_json: str, self_ips: set[str]) -> dict[str, Any] | None:
    try:
        obj = json.loads(ts_json or "{}")
    except ValueError:
        return None
    if not isinstance(obj, dict) or not obj.get("Self"):
        return None
    self_obj = obj.get("Self") or {}
    state = str(obj.get("BackendState") or "")
    local_ips = [normalize_ipv4(x) for x in (self_obj.get("TailscaleIPs") or []) if normalize_ipv4(x)]
    peers_out: list[dict[str, Any]] = []
    for peer in (obj.get("Peer") or {}).values():
        if not isinstance(peer, dict) or not peer.get("Online"):
            continue
        pips = [normalize_ipv4(x) for x in (peer.get("TailscaleIPs") or []) if normalize_ipv4(x)]
        if not pips or pips[0] in self_ips:
            continue
        name = clean_text(peer.get("HostName") or str(peer.get("DNSName") or "").split(".", 1)[0] or pips[0], 48)
        peers_out.append({
            "name": name,
            "ip": pips[0],
            "os": clean_text(peer.get("OS") or "", 20),
            "online": True,
            "latencyMs": -1,
        })
    peers_out.sort(key=lambda p: p["name"].lower())
    return {
        "id": "mesh-tailscale",
        "kind": "tailscale",
        "code": "TS",
        "name": "Tailscale",
        "iface": "tailscale0",
        "online": state == "Running" and bool(local_ips),
        "localIp": local_ips[0] if local_ips else "",
        "peers": peers_out[:MAX_PEERS_PER_MESH],
    }


def parse_netbird_mesh(nb_json: str, self_ips: set[str]) -> dict[str, Any] | None:
    try:
        obj = json.loads(nb_json or "{}")
    except ValueError:
        return None
    if not isinstance(obj, dict) or not obj.get("netbirdIp"):
        return None
    local_ip = normalize_ipv4(obj.get("netbirdIp"))
    if not local_ip:
        return None
    details = (obj.get("peers") or {}).get("details") or []
    peers_out: list[dict[str, Any]] = []
    for p in details:
        if not isinstance(p, dict) or str(p.get("status") or "").lower() != "connected":
            continue
        pip = normalize_ipv4(p.get("netbirdIp"))
        if not pip or pip in self_ips or pip == local_ip:
            continue
        fqdn = str(p.get("fqdn") or "").split(".", 1)[0]
        peers_out.append({
            "name": clean_text(fqdn or pip, 48),
            "ip": pip,
            "os": clean_text(p.get("connectionType") or "", 20),
            "online": True,
            "latencyMs": -1,
        })
    peers_out.sort(key=lambda p: p["name"].lower())
    return {
        "id": "mesh-netbird",
        "kind": "netbird",
        "code": "NB",
        "name": "NetBird",
        "iface": "wt0",
        "online": True,
        "localIp": local_ip,
        "peers": peers_out[:MAX_PEERS_PER_MESH],
    }


def probe_tcp_rtt_ms(ip: str, ports: tuple[int, ...] = (22, 443, 80, 53), timeout: float = 0.65) -> int:
    """
    Pure-Python non-privileged round-trip latency probe.
    Both an accepted connection and an immediate ECONNREFUSED/RST prove live reachability
    and measure accurate network RTT without requiring ICMP capabilities.
    """
    clean_ip = normalize_ipv4(ip)
    if not clean_ip:
        return -1
    deadline = time.monotonic() + max(0.25, float(timeout))
    for port in ports:
        rem = deadline - time.monotonic()
        if rem <= 0.05:
            break
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(min(rem, 0.45))
        t0 = time.monotonic()
        try:
            err = s.connect_ex((clean_ip, port))
            dt_ms = max(1, int(round((time.monotonic() - t0) * 1000.0)))
            if err in (0, errno.ECONNREFUSED):
                return dt_ms
        except OSError:
            pass
        finally:
            try:
                s.close()
            except OSError:
                pass
    return -1


def _read_wol_devices(wol_path: str = WOL_PATH) -> list[dict[str, Any]]:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(wol_path, flags)
    except OSError:
        return []
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or st.st_size > 32768:
            return []
        if (st.st_mode & 0o077) != 0:
            try:
                os.fchmod(fd, 0o600)
            except OSError:
                pass
            return []
        with os.fdopen(fd, "r", encoding="utf-8") as fh:
            fd = -1
            data = json.load(fh)
        if not isinstance(data, dict) or not isinstance(data.get("devices"), list):
            return []
    except (OSError, ValueError):
        return []
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass

    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for item in data["devices"][:MAX_WOL_DEVICES]:
        if not isinstance(item, dict):
            continue
        mac = normalize_mac(item.get("mac"))
        if not mac:
            continue
        name = clean_text(item.get("name") or mac, 40)
        ip = normalize_ipv4(item.get("ip"))
        did = str(item.get("id") or "").strip()
        if not did or not DEV_ID_RE.match(did) or did in seen:
            did = "wol-" + mac.replace(":", "").lower()
        seen.add(did)
        out.append({"id": did, "name": name, "mac": mac, "ip": ip, "online": False, "latencyMs": -1})
    return out


def _write_wol_devices(devices: list[dict[str, Any]], wol_path: str = WOL_PATH) -> None:
    parent = os.path.dirname(wol_path) or "."
    if os.path.islink(parent):
        raise OSError("Refusing to write Wake-on-LAN devices into a symlinked directory.")
    os.makedirs(parent, mode=0o700, exist_ok=True)
    pst = os.lstat(parent)
    if not stat.S_ISDIR(pst.st_mode) or pst.st_uid != os.getuid():
        raise OSError("Refusing to write Wake-on-LAN devices into an untrusted directory.")
    try:
        os.chmod(parent, 0o700)
    except OSError:
        pass
    clean_recs = [
        {"id": d["id"], "name": d["name"], "mac": d["mac"], "ip": d.get("ip", "")}
        for d in devices[:MAX_WOL_DEVICES]
    ]
    fd, tmp = tempfile.mkstemp(prefix=".wol-", suffix=".tmp", dir=parent)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fd = -1
            json.dump({"version": 1, "devices": clean_recs}, fh, indent=2)
            fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, wol_path)
    except Exception:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


PUBLIC_FALLBACK_DNS = (
    ("Cloudflare DNS", "1.1.1.1"),
    ("Google DNS", "8.8.8.8"),
)


def build_probe_targets(
    gateway: dict[str, Any],
    dns_servers: list[str],
    meshes: list[dict[str, Any]],
    wol_devices: list[dict[str, Any]],
    allow_public_fallback: bool = False,
) -> list[tuple[str, str, str, tuple[int, ...]]]:
    targets: list[tuple[str, str, str, tuple[int, ...]]] = []
    seen_probe_ips: set[str] = set()

    def add_probe(label: str, ip: str, kind: str, ports: tuple[int, ...]) -> None:
        cip = normalize_ipv4(ip)
        if cip and cip not in seen_probe_ips and len(targets) < MAX_PROBES:
            seen_probe_ips.add(cip)
            targets.append((label, cip, kind, ports))

    gw_ip = str((gateway or {}).get("ip") or "")
    if gw_ip:
        add_probe("Gateway", gw_ip, "gateway", (53, 80, 443, 22))
    for ns in (dns_servers or [])[:2]:
        if normalize_ipv4(ns) and not str(ns).startswith("127."):
            add_probe(f"DNS {ns}", ns, "dns", (53, 443, 80))
    if allow_public_fallback and not any(t[2] == "dns" for t in targets):
        for label, pub_ip in PUBLIC_FALLBACK_DNS:
            add_probe(label, pub_ip, "dns", (443, 53))

    for m in meshes or []:
        for p in (m.get("peers") or [])[:4]:
            add_probe(str(p.get("name") or p.get("ip") or ""), str(p.get("ip") or ""), "peer", (22, 8006, 443, 80))
    for d in (wol_devices or [])[:4]:
        if d.get("ip"):
            add_probe(str(d.get("name") or d.get("ip") or ""), str(d.get("ip") or ""), "peer", (22, 445, 47989, 80, 443))

    return targets


def cmd_snapshot(
    probe: bool = False,
    allow_public_fallback: bool = False,
    wol_path: str = WOL_PATH,
) -> dict[str, Any]:
    ip_bin = shutil.which("ip")
    addr_json = _run_cmd([ip_bin, "-j", "addr", "show"], 1.5)[1] if ip_bin else "[]"
    route_json = _run_cmd([ip_bin, "-j", "route", "show"], 1.5)[1] if ip_bin else "[]"
    neigh_json = _run_cmd([ip_bin, "-j", "neigh", "show"], 1.5)[1] if ip_bin else "[]"

    hosts_map = _read_etc_hosts()
    interfaces, gateway, self_ips = parse_interfaces_and_routes(addr_json, route_json)
    mesh_peers_by_dev, lan_neighbors = parse_neighbors(neigh_json, self_ips, hosts_map)

    try:
        with open("/etc/resolv.conf", "r", encoding="utf-8", errors="replace") as fh:
            dns_servers = parse_resolv_conf(fh.read(8192))
    except OSError:
        dns_servers = []

    meshes: list[dict[str, Any]] = []
    have_ts = False
    have_nb = False

    # Optional Tailscale / NetBird CLI rich status
    ts_bin = shutil.which("tailscale")
    if ts_bin:
        rc, out = _run_cmd([ts_bin, "status", "--json"], 2.0)
        if rc == 0:
            m = parse_tailscale_mesh(out, self_ips)
            if m is not None:
                meshes.append(m)
                have_ts = True

    nb_bin = shutil.which("netbird")
    if nb_bin:
        rc, out = _run_cmd([nb_bin, "status", "--json"], 2.0)
        if rc == 0:
            m = parse_netbird_mesh(out, self_ips)
            if m is not None:
                meshes.append(m)
                have_nb = True

    # Interface-derived ZeroTier / WireGuard / fallback meshes
    for iface in interfaces:
        k = iface["kind"]
        if k == "zerotier":
            peers = mesh_peers_by_dev.get(iface["name"], [])
            meshes.append({
                "id": f"mesh-{iface['name']}",
                "kind": "zerotier",
                "code": "ZT",
                "name": f"ZeroTier ({iface['name']})",
                "iface": iface["name"],
                "online": iface["up"] and bool(iface["ipv4"]),
                "localIp": iface["ipv4"],
                "peers": peers[:MAX_PEERS_PER_MESH],
            })
        elif k == "wireguard":
            wg_peers: list[dict[str, Any]] = list(mesh_peers_by_dev.get(iface["name"], []))
            if ip_bin and not wg_peers:
                rc, r_out = _run_cmd([ip_bin, "-j", "route", "show", "dev", iface["name"]], 1.5)
                if rc == 0:
                    try:
                        for rt in json.loads(r_out or "[]"):
                            dst = str(rt.get("dst") or "")
                            if "/" not in dst or dst.endswith("/32"):
                                pip = normalize_ipv4(dst)
                                if pip and pip not in self_ips:
                                    wg_peers.append({"name": hosts_map.get(pip, pip), "ip": pip, "online": True, "latencyMs": -1})
                    except ValueError:
                        pass
            meshes.append({
                "id": f"mesh-{iface['name']}",
                "kind": "wireguard",
                "code": "WG",
                "name": f"WireGuard ({iface['name']})",
                "iface": iface["name"],
                "online": iface["up"] and bool(iface["ipv4"]),
                "localIp": iface["ipv4"],
                "peers": wg_peers[:MAX_PEERS_PER_MESH],
            })
        elif k == "tailscale" and not have_ts:
            meshes.append({
                "id": f"mesh-{iface['name']}",
                "kind": "tailscale",
                "code": "TS",
                "name": "Tailscale",
                "iface": iface["name"],
                "online": iface["up"] and bool(iface["ipv4"]),
                "localIp": iface["ipv4"],
                "peers": mesh_peers_by_dev.get(iface["name"], [])[:MAX_PEERS_PER_MESH],
            })
        elif k == "netbird" and not have_nb:
            meshes.append({
                "id": f"mesh-{iface['name']}",
                "kind": "netbird",
                "code": "NB",
                "name": "NetBird",
                "iface": iface["name"],
                "online": iface["up"] and bool(iface["ipv4"]),
                "localIp": iface["ipv4"],
                "peers": mesh_peers_by_dev.get(iface["name"], [])[:MAX_PEERS_PER_MESH],
            })

    wol_devices = _read_wol_devices(wol_path)
    probes: list[dict[str, Any]] = []

    if probe:
        targets = build_probe_targets(
            gateway=gateway,
            dns_servers=dns_servers,
            meshes=meshes,
            wol_devices=wol_devices,
            allow_public_fallback=allow_public_fallback,
        )

        rtt_by_ip: dict[str, int] = {}
        if targets:
            ex = concurrent.futures.ThreadPoolExecutor(max_workers=min(len(targets), 8))
            fmap = {ex.submit(probe_tcp_rtt_ms, ip, ports, 0.9): (lbl, ip, kind) for lbl, ip, kind, ports in targets}
            done, _ = concurrent.futures.wait(fmap.keys(), timeout=PROBE_TOTAL_DEADLINE_SEC)
            for fut, (lbl, ip, kind) in fmap.items():
                ms = -1
                if fut in done:
                    try:
                        ms = int(fut.result())
                    except Exception:
                        ms = -1
                else:
                    fut.cancel()
                rtt_by_ip[ip] = ms
                probes.append({"label": lbl, "ip": ip, "kind": kind, "latencyMs": ms, "reachable": ms >= 0})
            ex.shutdown(wait=False, cancel_futures=True)

        for m in meshes:
            for p in m["peers"]:
                if p["ip"] in rtt_by_ip:
                    p["latencyMs"] = rtt_by_ip[p["ip"]]
                    if rtt_by_ip[p["ip"]] >= 0:
                        p["online"] = True
        for d in wol_devices:
            if d["ip"] and d["ip"] in rtt_by_ip:
                d["latencyMs"] = rtt_by_ip[d["ip"]]
                d["online"] = rtt_by_ip[d["ip"]] >= 0

    online_meshes = [m for m in meshes if m["online"]]
    total_peers = sum(len(m["peers"]) for m in online_meshes)
    primary_iface = next((i for i in interfaces if i["isDefault"] and i["up"]), None) or next((i for i in interfaces if i["up"]), None)

    return {
        "ok": True,
        "meshes": meshes,
        "interfaces": interfaces,
        "gateway": gateway,
        "dns": dns_servers,
        "wolDevices": wol_devices,
        "lanNeighbors": lan_neighbors,
        "probes": probes,
        "summary": {
            "meshesOnline": len(online_meshes),
            "meshesTotal": len(meshes),
            "meshCodes": [m["code"] for m in online_meshes],
            "peersOnline": total_peers,
            "hasLink": bool(primary_iface),
            "primaryIp": primary_iface["ipv4"] if primary_iface else "",
            "primaryIface": primary_iface["name"] if primary_iface else "",
        },
    }


def cmd_wake(mac: str, broadcasts: list[str] | None = None) -> dict[str, Any]:
    norm = normalize_mac(mac)
    if not norm:
        return {"ok": False, "error": "Invalid MAC address."}
    pkt = build_wol_packet(norm)
    dests: list[str] = ["255.255.255.255"]
    if broadcasts:
        for b in broadcasts:
            cb = normalize_ipv4(b)
            if cb and cb not in dests:
                dests.append(cb)
    else:
        ip_bin = shutil.which("ip")
        if ip_bin:
            rc, out = _run_cmd([ip_bin, "-j", "addr", "show"], 1.5)
            if rc == 0:
                ifaces, _, _ = parse_interfaces_and_routes(out, "[]")
                for iface in ifaces:
                    if iface["kind"] in ("wifi", "ethernet") and iface["up"] and iface["broadcast"]:
                        if iface["broadcast"] not in dests:
                            dests.append(iface["broadcast"])
    sent = 0
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        for dest in dests:
            try:
                s.sendto(pkt, (dest, 9))
                sent += 1
            except OSError:
                pass
    finally:
        s.close()
    if sent == 0:
        return {"ok": False, "error": "Could not transmit Wake-on-LAN packet."}
    return {"ok": True, "mac": norm, "sent": sent}


def cmd_save_wol(raw_stdin: str, wol_path: str = WOL_PATH) -> dict[str, Any]:
    try:
        payload = json.loads(raw_stdin or "{}")
    except ValueError:
        return {"ok": False, "error": "Invalid JSON payload."}
    if not isinstance(payload, dict):
        return {"ok": False, "error": "Invalid payload."}

    mac = normalize_mac(payload.get("mac"))
    if not mac:
        return {"ok": False, "error": "Enter a valid MAC address (AA:BB:CC:DD:EE:FF)."}
    name = clean_text(payload.get("name") or mac, 40)
    ip = normalize_ipv4(payload.get("ip"))

    devices = _read_wol_devices(wol_path)
    did = "wol-" + mac.replace(":", "").lower()
    existing = next((d for d in devices if d["id"] == did or d["mac"] == mac), None)
    if existing is None and len(devices) >= MAX_WOL_DEVICES:
        return {"ok": False, "error": f"Maximum of {MAX_WOL_DEVICES} Wake-on-LAN devices reached."}

    rec = {"id": did, "name": name, "mac": mac, "ip": ip}
    updated = [rec if (d["id"] == did or d["mac"] == mac) else d for d in devices] if existing else (devices + [rec])
    try:
        _write_wol_devices(updated, wol_path)
    except OSError as exc:
        return {"ok": False, "error": clean_text(str(exc), 140)}
    return {"ok": True, "device": rec}


def cmd_remove_wol(dev_id: str, wol_path: str = WOL_PATH) -> dict[str, Any]:
    devices = _read_wol_devices(wol_path)
    remaining = [d for d in devices if d["id"] != dev_id]
    if len(remaining) == len(devices):
        return {"ok": False, "error": "Device not found."}
    try:
        _write_wol_devices(remaining, wol_path)
    except OSError as exc:
        return {"ok": False, "error": clean_text(str(exc), 140)}
    return {"ok": True, "removed": dev_id}


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="net_helper.py", add_help=False)
    sub = parser.add_subparsers(dest="cmd")

    p_snap = sub.add_parser("snapshot")
    p_snap.add_argument("--probe", action="store_true")
    p_snap.add_argument("--allow-public-fallback", action="store_true")

    p_wake = sub.add_parser("wake")
    p_wake.add_argument("--mac", required=True)

    sub.add_parser("save-wol")

    p_rm = sub.add_parser("remove-wol")
    p_rm.add_argument("--id", required=True)

    try:
        ns = parser.parse_args(argv)
    except SystemExit:
        print(json.dumps({"ok": False, "error": "Invalid arguments."}))
        return 1

    if ns.cmd == "snapshot":
        res = cmd_snapshot(probe=ns.probe, allow_public_fallback=ns.allow_public_fallback)
    elif ns.cmd == "wake":
        res = cmd_wake(ns.mac)
    elif ns.cmd == "save-wol":
        res = cmd_save_wol(sys.stdin.read(8192))
    elif ns.cmd == "remove-wol":
        res = cmd_remove_wol(ns.id)
    else:
        res = {"ok": False, "error": "Unknown command."}

    print(json.dumps(res, ensure_ascii=False))
    return 0 if res.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
