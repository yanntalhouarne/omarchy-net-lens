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
import http.client
import ipaddress
import json
import os
import re
import selectors
import shutil
import signal
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import time
from typing import Any

CONFIG_DIR = os.path.expanduser("~/.config/omarchy/net-lens")
WOL_PATH = os.path.join(CONFIG_DIR, "wol.json")
ZT_TOKEN_PATH = os.path.join(CONFIG_DIR, "zerotier.token")
ZT_LOCAL_TOKEN_PATH = os.path.join(CONFIG_DIR, "zerotier-local.token")
ZT_USER_HOME_TOKEN_PATH = os.path.expanduser("~/.zeroTierOneAuthToken")
ZT_LOCAL_HOST = "127.0.0.1"
ZT_LOCAL_PORT = 9993
ZT_API_HOST = "api.zerotier.com"
MAX_ZT_RESPONSE_BYTES = 1024 * 1024
ZT_ALLOWED_OPTIONS = {"allowManaged", "allowDNS", "allowDefault", "allowGlobal"}

MAX_WOL_DEVICES = 24
MAX_PEERS_PER_MESH = 32
MAX_PROBES = 12
PROBE_TOTAL_DEADLINE_SEC = 3.2

MAC_RE = re.compile(r"^([0-9A-Fa-f]{2})[:-]([0-9A-Fa-f]{2})[:-]([0-9A-Fa-f]{2})[:-]([0-9A-Fa-f]{2})[:-]([0-9A-Fa-f]{2})[:-]([0-9A-Fa-f]{2})$")
DEV_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,47}$")
ZT_TOKEN_RE = re.compile(r"^[A-Za-z0-9]{20,128}$")
ZT_LOCAL_TOKEN_RE = re.compile(r"^[A-Za-z0-9._-]{16,128}$")
ZT_NODEID_RE = re.compile(r"^[0-9a-fA-F]{10}$")
ZT_NETID_RE = re.compile(r"^[0-9a-fA-F]{16}$")
NB_SETUP_KEY_RE = re.compile(r"^[A-Za-z0-9_-]{8,128}$")
NM_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
SAFE_HTTPS_URL_RE = re.compile(r"^https://[A-Za-z0-9][A-Za-z0-9.-]{0,127}(?::\d{1,5})?(?:/[A-Za-z0-9._~:/?%#&=+-]{0,512})?$")
UUID_OR_HEX_RE = re.compile(r"^(?:[0-9a-fA-F]{12,}|[0-9a-fA-F]{8}-[0-9a-fA-F-]{13,})$")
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


def sanitize_https_url(raw: Any) -> str:
    s = str(raw or "").strip()
    if not s or len(s) > 640 or "@" in s or ".." in s or any(ch.isspace() for ch in s):
        return ""
    if not SAFE_HTTPS_URL_RE.match(s):
        return ""
    return s


def _terminate_and_reap(proc: subprocess.Popen[bytes]) -> None:
    pgid = proc.pid
    if pgid and pgid > 0:
        try:
            os.killpg(pgid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        except OSError:
            try:
                proc.kill()
            except OSError:
                pass
    else:
        try:
            proc.kill()
        except OSError:
            pass
    try:
        proc.wait(timeout=2.0)
    except (subprocess.TimeoutExpired, OSError):
        pass


def _run_cmd(
    argv: list[str],
    timeout: float = 2.5,
    max_bytes: int = 524288,
    merge_stderr: bool = False,
    extra_env: dict[str, str] | None = None,
) -> tuple[int, str]:
    """Stream stdout (optionally merged stderr) with strict byte cap, process-group kill, and deadline."""
    env = None
    if extra_env:
        env = dict(os.environ)
        env.update(extra_env)
    try:
        proc = subprocess.Popen(
            argv,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT if merge_stderr else subprocess.DEVNULL,
            start_new_session=True,
            env=env,
        )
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


def parse_ssh_config_hosts(text: str) -> dict[str, str]:
    """Map IPv4 HostName entries in ~/.ssh/config back to their human-readable Host alias."""
    out: dict[str, str] = {}
    cur_aliases: list[str] = []
    for raw_line in (text or "").splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split(None, 1)
        if len(parts) < 2:
            continue
        key = parts[0].lower()
        val = parts[1].strip()
        if key == "host":
            cur_aliases = [
                clean_text(tok, 48)
                for tok in val.split()
                if tok and "*" not in tok and "?" not in tok and not tok.startswith("!")
            ]
        elif key == "hostname" and cur_aliases:
            ip = normalize_ipv4(val)
            if ip and ip not in out:
                out[ip] = cur_aliases[0]
    return out


def _read_ssh_config_hosts(path: str | None = None) -> dict[str, str]:
    target = path or os.path.expanduser("~/.ssh/config")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(target, flags)
    except OSError:
        return {}
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > 131072:
            return {}
        with os.fdopen(fd, "r", encoding="utf-8", errors="replace") as fh:
            fd = -1
            return parse_ssh_config_hosts(fh.read(131072))
    except OSError:
        return {}
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass


def _is_friendly_hostname(raw: str) -> bool:
    s = (raw or "").strip()
    if not s or len(s) < 2 or len(s) > 48 or s.startswith("_"):
        return False
    if normalize_ipv4(s):
        return False
    if UUID_OR_HEX_RE.match(s):
        return False
    return True


def parse_avahi_browse_hosts(text: str) -> dict[str, str]:
    """Extract clean IPv4 -> short hostname mappings from `avahi-browse -a -r -p -t`."""
    out: dict[str, str] = {}
    for line in (text or "").splitlines():
        if not line.startswith("="):
            continue
        parts = line.split(";")
        if len(parts) < 8 or parts[2] != "IPv4":
            continue
        ip = normalize_ipv4(parts[7])
        if not ip:
            continue
        host = parts[6].strip()
        if host.lower().endswith(".local"):
            host = host[:-6]
        host = clean_text(host, 48)
        if _is_friendly_hostname(host) and ip not in out:
            out[ip] = host
    return out


def _discover_mdns_hosts() -> dict[str, str]:
    avahi_bin = shutil.which("avahi-browse")
    if not avahi_bin:
        return {}
    rc, out = _run_cmd([avahi_bin, "-a", "-r", "-p", "-t"], timeout=1.5, max_bytes=262144)
    if rc != 0 or not out:
        return {}
    return parse_avahi_browse_hosts(out)


def _reverse_dns_hosts(ips: list[str], timeout: float = 0.8) -> dict[str, str]:
    """Bounded parallel reverse-DNS / NSS lookup for private IPs lacking a known hostname."""
    targets = [ip for ip in ips if normalize_ipv4(ip)][:16]
    if not targets:
        return {}

    def lookup(ip: str) -> tuple[str, str]:
        try:
            host, _, _ = socket.gethostbyaddr(ip)
            short = clean_text(str(host or "").split(".", 1)[0], 48)
            if _is_friendly_hostname(short):
                return ip, short
        except OSError:
            pass
        return ip, ""

    out: dict[str, str] = {}
    ex = concurrent.futures.ThreadPoolExecutor(max_workers=min(len(targets), 6))
    futs = [ex.submit(lookup, ip) for ip in targets]
    done, _ = concurrent.futures.wait(futs, timeout=timeout)
    for fut in done:
        try:
            ip, name = fut.result()
            if name:
                out[ip] = name
        except Exception:
            pass
    ex.shutdown(wait=False, cancel_futures=True)
    return out


def _read_private_secret(path: str, pattern: re.Pattern[str]) -> str:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
    except OSError:
        return ""
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or st.st_size > 4096:
            return ""
        if (st.st_mode & 0o077) != 0:
            try:
                os.fchmod(fd, 0o600)
            except OSError:
                pass
            return ""
        with os.fdopen(fd, "r", encoding="utf-8") as fh:
            fd = -1
            tok = fh.read(256).strip()
            return tok if pattern.match(tok) else ""
    except OSError:
        return ""
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass


def _read_zt_token(token_path: str = ZT_TOKEN_PATH) -> str:
    return _read_private_secret(token_path, ZT_TOKEN_RE)


def _read_zt_local_token(
    local_token_path: str = ZT_LOCAL_TOKEN_PATH,
    home_token_path: str = ZT_USER_HOME_TOKEN_PATH,
) -> tuple[str, bool]:
    """Return (token, saved_in_plugin_config) from plugin 0600 file or ~/.zeroTierOneAuthToken."""
    saved = _read_private_secret(local_token_path, ZT_LOCAL_TOKEN_RE)
    if saved:
        return saved, True
    if home_token_path:
        home_tok = _read_private_secret(home_token_path, ZT_LOCAL_TOKEN_RE)
        if home_tok:
            return home_tok, False
    return "", False


def _zt_local_request(
    method: str,
    path: str,
    token: str,
    body_obj: dict[str, Any] | None = None,
    timeout: float = 2.5,
    port: int = ZT_LOCAL_PORT,
) -> tuple[int, Any, str]:
    """Hardcoded loopback-only HTTP request to local ZeroTier daemon (127.0.0.1:9993) with X-ZT1-Auth."""
    if not path.startswith("/"):
        return 0, None, "Invalid ZeroTier local API path."
    deadline = time.monotonic() + max(0.3, float(timeout))
    conn: http.client.HTTPConnection | None = None
    try:
        conn = http.client.HTTPConnection(ZT_LOCAL_HOST, int(port), timeout=max(0.2, deadline - time.monotonic()))
        conn.connect()
        if conn.sock is not None:
            conn.sock.settimeout(max(0.05, deadline - time.monotonic()))
        headers = {
            "X-ZT1-Auth": token,
            "Accept": "application/json",
            "User-Agent": "NetLens/1.1",
        }
        payload: bytes | None = None
        if body_obj is not None:
            payload = json.dumps(body_obj).encode("utf-8")
            headers["Content-Type"] = "application/json"
        conn.request(method, path, body=payload, headers=headers)
        if conn.sock is not None:
            conn.sock.settimeout(max(0.05, deadline - time.monotonic()))
        resp = conn.getresponse()
        if resp.status in (301, 302, 303, 307, 308):
            return resp.status, None, "Unexpected redirect from local ZeroTier service."
        chunks: list[bytes] = []
        total = 0
        while True:
            rem = deadline - time.monotonic()
            if rem <= 0:
                return 0, None, "Local ZeroTier service timed out."
            if conn.sock is not None:
                conn.sock.settimeout(max(0.05, rem))
            want = min(16384, 524288 + 1 - total)
            part = resp.read1(want) if hasattr(resp, "read1") else resp.read(want)
            if not part:
                break
            total += len(part)
            if total > 524288:
                return resp.status, None, "Local ZeroTier response exceeded safety size limit."
            chunks.append(part)
        text = b"".join(chunks).decode("utf-8", errors="replace").strip()
        parsed: Any = {}
        if text:
            try:
                parsed = json.loads(text)
            except ValueError:
                parsed = text
        if resp.status in (401, 403):
            return resp.status, None, "Local ZeroTier auth token rejected (401)."
        if resp.status < 200 or resp.status >= 300:
            return resp.status, None, f"Local ZeroTier service HTTP {resp.status}."
        return resp.status, parsed, ""
    except (socket.timeout, TimeoutError):
        return 0, None, "Local ZeroTier service timed out."
    except (OSError, http.client.HTTPException):
        return 0, None, "Local ZeroTier service (127.0.0.1:9993) is not reachable."
    finally:
        if conn is not None:
            try:
                conn.close()
            except OSError:
                pass


def _probe_zt_local_port(port: int = ZT_LOCAL_PORT, timeout: float = 0.25) -> bool:
    try:
        with socket.create_connection((ZT_LOCAL_HOST, int(port)), timeout=timeout):
            return True
    except OSError:
        return False


def _write_zt_token(token: str, token_path: str = ZT_TOKEN_PATH) -> None:
    parent = os.path.dirname(token_path) or "."
    if os.path.islink(parent):
        raise OSError("Refusing to write token into a symlinked directory.")
    os.makedirs(parent, mode=0o700, exist_ok=True)
    pst = os.lstat(parent)
    if not stat.S_ISDIR(pst.st_mode) or pst.st_uid != os.getuid():
        raise OSError("Refusing to write token into an untrusted directory.")
    try:
        os.chmod(parent, 0o700)
    except OSError:
        pass
    fd, tmp = tempfile.mkstemp(prefix=".zt-tok-", suffix=".tmp", dir=parent)
    try:
        os.fchmod(fd, 0o600)
        os.write(fd, (token + "\n").encode("utf-8"))
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.replace(tmp, token_path)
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


def _zt_api_get_json(path: str, token: str, timeout: float = 4.0) -> tuple[Any, str]:
    """Fixed HTTPS GET against api.zerotier.com with strict TLS, no redirects, and total deadline."""
    if not path.startswith("/api/v1/"):
        return None, "Invalid ZeroTier API path."
    deadline = time.monotonic() + max(0.5, float(timeout))
    conn: http.client.HTTPSConnection | None = None
    try:
        ctx = ssl.create_default_context()
        rem = max(0.2, deadline - time.monotonic())
        conn = http.client.HTTPSConnection(ZT_API_HOST, 443, timeout=rem, context=ctx)
        conn.connect()
        if conn.sock is not None:
            conn.sock.settimeout(max(0.05, deadline - time.monotonic()))
        conn.request(
            "GET",
            path,
            headers={
                "Authorization": f"token {token}",
                "Accept": "application/json",
                "User-Agent": "NetLens/1.0",
            },
        )
        if conn.sock is not None:
            conn.sock.settimeout(max(0.05, deadline - time.monotonic()))
        resp = conn.getresponse()
        if resp.status in (301, 302, 303, 307, 308):
            return None, "ZeroTier API redirect refused for token safety."
        if resp.status in (401, 403):
            return None, "ZeroTier API token rejected (check my.zerotier.com)."
        if resp.status < 200 or resp.status >= 300:
            return None, f"ZeroTier API HTTP {resp.status}."
        chunks: list[bytes] = []
        total = 0
        while True:
            rem = deadline - time.monotonic()
            if rem <= 0:
                return None, "ZeroTier API request timed out."
            if conn.sock is not None:
                conn.sock.settimeout(max(0.05, rem))
            want = min(16384, MAX_ZT_RESPONSE_BYTES + 1 - total)
            part = resp.read1(want) if hasattr(resp, "read1") else resp.read(want)
            if not part:
                break
            total += len(part)
            if total > MAX_ZT_RESPONSE_BYTES:
                return None, "ZeroTier API response exceeded size limit."
            chunks.append(part)
        return json.loads(b"".join(chunks).decode("utf-8", errors="replace")), ""
    except (socket.timeout, TimeoutError):
        return None, "ZeroTier API request timed out."
    except (OSError, http.client.HTTPException):
        return None, "Could not reach api.zerotier.com."
    except ValueError:
        return None, "Invalid JSON from ZeroTier API."
    finally:
        if conn is not None:
            try:
                conn.close()
            except OSError:
                pass


def parse_zt_central_members(
    networks: list[Any],
    members_by_net: dict[str, list[Any]],
    self_ips: set[str],
    now_ms: int | None = None,
) -> tuple[dict[str, str], dict[str, str], list[dict[str, Any]]]:
    """
    Extract (ip_to_name, ip_to_netname, online_members) from ZeroTier Central API data.
    Only authorized members are included; online status checks `online` or recent `lastOnline`.
    """
    ip_names: dict[str, str] = {}
    ip_netnames: dict[str, str] = {}
    online_members: list[dict[str, Any]] = []
    ref_ms = int(time.time() * 1000) if now_ms is None else now_ms

    net_names: dict[str, str] = {}
    for net in networks or []:
        if not isinstance(net, dict):
            continue
        nid = str(net.get("id") or "").strip()
        cfg = net.get("config") if isinstance(net.get("config"), dict) else {}
        nname = clean_text(cfg.get("name") or nid, 40)
        if nid:
            net_names[nid] = nname

    for nid, members in (members_by_net or {}).items():
        nname = net_names.get(nid, nid)
        for m in members or []:
            if not isinstance(m, dict):
                continue
            cfg = m.get("config") if isinstance(m.get("config"), dict) else {}
            if not cfg.get("authorized", False):
                continue
            mname = clean_text(m.get("name") or "", 48)
            is_online = bool(m.get("online", False))
            last_online = int(m.get("lastOnline") or 0)
            clock_ms = int(m.get("clock") or ref_ms)
            if not is_online and last_online > 0 and (clock_ms - last_online) <= 180_000:
                is_online = True
            for raw_ip in cfg.get("ipAssignments") or []:
                ip = normalize_ipv4(raw_ip)
                if not ip:
                    continue
                ip_netnames[ip] = nname
                if mname:
                    ip_names[ip] = mname
                if is_online and ip not in self_ips:
                    online_members.append({
                        "name": mname or ip,
                        "ip": ip,
                        "mac": "",
                        "online": True,
                        "latencyMs": -1,
                    })
    return ip_names, ip_netnames, online_members


def _fetch_zt_central_directory(token: str, self_ips: set[str]) -> tuple[dict[str, str], dict[str, str], list[dict[str, Any]], str]:
    nets, err = _zt_api_get_json("/api/v1/network", token, timeout=3.5)
    if err or not isinstance(nets, list):
        return {}, {}, [], err
    net_ids = [
        str(n.get("id") or "").strip()
        for n in nets[:4]
        if isinstance(n, dict) and ZT_NETID_RE.match(str(n.get("id") or "").strip())
    ]
    members_by_net: dict[str, list[Any]] = {}
    if net_ids:
        ex = concurrent.futures.ThreadPoolExecutor(max_workers=min(len(net_ids), 4))
        fmap = {ex.submit(_zt_api_get_json, f"/api/v1/network/{nid}/member", token, 3.5): nid for nid in net_ids}
        done, _ = concurrent.futures.wait(fmap.keys(), timeout=4.0)
        for fut in done:
            nid = fmap[fut]
            try:
                data, merr = fut.result()
                if not merr and isinstance(data, list):
                    members_by_net[nid] = data
            except Exception:
                pass
        ex.shutdown(wait=False, cancel_futures=True)
    ip_names, ip_netnames, online_members = parse_zt_central_members(nets, members_by_net, self_ips)
    return ip_names, ip_netnames, online_members, ""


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


def extract_https_url(text: str) -> str:
    """Extract the first validated HTTPS URL (e.g. Tailscale/NetBird SSO login URL) from CLI output."""
    for m in re.finditer(r"https://[^\s\"'<>]+", str(text or "")):
        cand = m.group(0).rstrip(".,);]")
        safe = sanitize_https_url(cand)
        if safe:
            return safe
    return ""


def _map_zt_auth_status(raw_status: Any) -> str:
    st = str(raw_status or "").strip().upper()
    if st == "OK":
        return "authorized"
    if st == "ACCESS_DENIED":
        return "unauthorized"
    if st == "REQUESTING_CONFIGURATION":
        return "pending"
    return "error" if st else ""


def parse_zerotier_networks(zt_json: Any) -> list[dict[str, Any]]:
    """Parse ZeroTier local `/network` or `zerotier-cli -j listnetworks` into normalized records."""
    if isinstance(zt_json, list):
        arr = zt_json
    else:
        try:
            arr = json.loads(str(zt_json or "[]"))
        except ValueError:
            return []
    if not isinstance(arr, list):
        return []
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for item in arr[:16]:
        if not isinstance(item, dict):
            continue
        nwid = str(item.get("id") or item.get("nwid") or "").strip().lower()
        if not ZT_NETID_RE.match(nwid) or nwid in seen:
            continue
        seen.add(nwid)
        raw_status = clean_text(item.get("status") or "", 32).upper()
        allow_managed = bool(item.get("allowManaged", True))
        allow_dns = bool(item.get("allowDNS", False))
        allow_default = bool(item.get("allowDefault", False))
        allow_global = bool(item.get("allowGlobal", False))
        auth_status = _map_zt_auth_status(raw_status)
        if auth_status == "authorized" and not allow_managed:
            auth_status = "disconnected"
        name = clean_text(item.get("name") or "", 40)
        iface = clean_text(item.get("portDeviceName") or "", 32)
        ips = [normalize_ipv4(a) for a in (item.get("assignedAddresses") or []) if normalize_ipv4(a)]
        out.append({
            "networkId": nwid,
            "name": name,
            "status": raw_status,
            "authStatus": auth_status,
            "iface": iface,
            "localIp": ips[0] if ips else "",
            "netType": clean_text(item.get("type") or "", 16).upper(),
            "allowManaged": allow_managed,
            "allowDNS": allow_dns,
            "allowDefault": allow_default,
            "allowGlobal": allow_global,
            "authUrl": f"https://my.zerotier.com/network/{nwid}" if auth_status == "unauthorized" else "",
        })
    return out


def parse_zerotier_status(status_obj: Any) -> tuple[str, str]:
    """Extract validated (10-hex nodeId, version) from ZeroTier `/status` or `zerotier-cli -j info`."""
    obj = status_obj
    if isinstance(status_obj, str):
        try:
            obj = json.loads(status_obj or "{}")
        except ValueError:
            return "", ""
    if not isinstance(obj, dict):
        return "", ""
    raw_addr = str(obj.get("address") or "").strip().lower()
    node_id = raw_addr if ZT_NODEID_RE.match(raw_addr) else ""
    version = clean_text(obj.get("version") or "", 24)
    return node_id, version


def parse_nm_wireguard_profiles(text: str) -> list[dict[str, Any]]:
    """Parse `nmcli -t -f NAME,UUID,TYPE,STATE,DEVICE connection show` strictly for WireGuard profiles."""
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for raw_line in (text or "").splitlines():
        if not raw_line.strip():
            continue
        parts = [p.replace("\\:", ":") for p in re.split(r"(?<!\\):", raw_line)]
        if len(parts) < 5:
            continue
        name = clean_text(parts[0], 48)
        uuid = parts[1].strip().lower()
        ctype = parts[2].strip().lower()
        state = parts[3].strip().lower()
        device = clean_text(parts[4], 32)
        if ctype != "wireguard" or not NM_UUID_RE.match(uuid) or uuid in seen:
            continue
        seen.add(uuid)
        active = state == "activated"
        out.append({
            "name": name or uuid[:8],
            "uuid": uuid,
            "state": state,
            "device": device if device != "--" else "",
            "active": active,
        })
        if len(out) >= 16:
            break
    out.sort(key=lambda p: (0 if p["active"] else 1, p["name"].lower()))
    return out


def parse_tailscale_mesh(ts_json: str, self_ips: set[str]) -> dict[str, Any] | None:
    try:
        obj = json.loads(ts_json or "{}")
    except ValueError:
        return None
    if not isinstance(obj, dict) or not (obj.get("BackendState") or obj.get("Self")):
        return None
    self_obj = obj.get("Self") if isinstance(obj.get("Self"), dict) else {}
    state = clean_text(obj.get("BackendState") or "", 32)
    local_ips = [normalize_ipv4(x) for x in (self_obj.get("TailscaleIPs") or []) if normalize_ipv4(x)]
    auth_url = sanitize_https_url(obj.get("AuthURL") or "")
    if state == "Running" and local_ips:
        auth_status = "authorized"
    elif state == "NeedsLogin":
        auth_status = "needs_login"
    elif state == "NeedsMachineAuth":
        auth_status = "unauthorized"
    elif state == "Starting":
        auth_status = "pending"
    elif state in ("Stopped", "NoState"):
        auth_status = "disconnected"
    else:
        auth_status = "pending" if state else "disconnected"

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
        "authStatus": auth_status,
        "authLabel": state,
        "authUrl": auth_url,
        "targetId": "tailscale",
        "canConnect": state in ("Stopped", "NoState", "NeedsLogin"),
        "canDisconnect": state in ("Running", "NeedsMachineAuth", "Starting"),
        "peers": peers_out[:MAX_PEERS_PER_MESH],
    }


def parse_netbird_mesh(nb_json: str, self_ips: set[str]) -> dict[str, Any] | None:
    try:
        obj = json.loads(nb_json or "{}")
    except ValueError:
        return None
    if not isinstance(obj, dict):
        return None
    mgmt = obj.get("management") if isinstance(obj.get("management"), dict) else {}
    local_ip = normalize_ipv4(obj.get("netbirdIp"))
    mgmt_connected = bool(mgmt.get("connected"))
    if not local_ip and not mgmt and "peers" not in obj:
        return None
    auth_url = sanitize_https_url(obj.get("loginUrl") or mgmt.get("loginUrl") or "")
    online = bool(local_ip) and (mgmt_connected or not mgmt)
    if online:
        auth_status = "authorized"
    elif auth_url or (mgmt and not mgmt_connected and str(mgmt.get("error") or "").lower().find("login") >= 0):
        auth_status = "needs_login"
    else:
        auth_status = "disconnected"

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
        "online": online,
        "localIp": local_ip,
        "authStatus": auth_status,
        "authLabel": "Connected" if online else ("NeedsLogin" if auth_status == "needs_login" else "Disconnected"),
        "authUrl": auth_url,
        "targetId": "netbird",
        "canConnect": not online,
        "canDisconnect": online,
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
    zt_token_path: str = ZT_TOKEN_PATH,
    disable_zt: bool = False,
) -> dict[str, Any]:
    ip_bin = shutil.which("ip")
    addr_json = _run_cmd([ip_bin, "-j", "addr", "show"], 1.5)[1] if ip_bin else "[]"
    route_json = _run_cmd([ip_bin, "-j", "route", "show"], 1.5)[1] if ip_bin else "[]"
    neigh_json = _run_cmd([ip_bin, "-j", "neigh", "show"], 1.5)[1] if ip_bin else "[]"

    wol_devices = _read_wol_devices(wol_path)
    interfaces, gateway, self_ips = parse_interfaces_and_routes(addr_json, route_json)

    # Multi-source local hostname resolution (zero external requests by default):
    # priority lowest -> highest: reverse-DNS < mDNS < ~/.ssh/config < /etc/hosts < saved WoL < opt-in ZeroTier API
    hosts_map: dict[str, str] = {}
    if probe:
        for ip, name in _discover_mdns_hosts().items():
            hosts_map[ip] = name
    for ip, name in _read_ssh_config_hosts().items():
        hosts_map[ip] = name
    for ip, name in _read_etc_hosts().items():
        hosts_map[ip] = name
    for d in wol_devices:
        if d.get("ip") and d.get("name") and d["name"] != d["ip"]:
            hosts_map[d["ip"]] = d["name"]

    zt_token = "" if disable_zt else _read_zt_token(zt_token_path)
    zt_ip_names: dict[str, str] = {}
    zt_ip_netnames: dict[str, str] = {}
    zt_online_members: list[dict[str, Any]] = []
    zt_error = ""
    has_zt_iface = any(i["kind"] == "zerotier" for i in interfaces)
    if zt_token and has_zt_iface:
        zt_ip_names, zt_ip_netnames, zt_online_members, zt_error = _fetch_zt_central_directory(zt_token, self_ips)
        for ip, name in zt_ip_names.items():
            hosts_map[ip] = name

    mesh_peers_by_dev, lan_neighbors = parse_neighbors(neigh_json, self_ips, hosts_map)

    # Bounded local reverse-DNS lookup for any remaining unnamed peers/neighbors when popup is open
    if probe:
        unnamed = [
            p["ip"]
            for plist in mesh_peers_by_dev.values()
            for p in plist
            if p["name"] == p["ip"]
        ] + [n["ip"] for n in lan_neighbors if n["name"] == n["ip"]]
        if unnamed:
            rdns = _reverse_dns_hosts(list(dict.fromkeys(unnamed)))
            if rdns:
                for ip, name in rdns.items():
                    hosts_map.setdefault(ip, name)
                for plist in mesh_peers_by_dev.values():
                    for p in plist:
                        if p["name"] == p["ip"] and p["ip"] in hosts_map:
                            p["name"] = hosts_map[p["ip"]]
                for n in lan_neighbors:
                    if n["name"] == n["ip"] and n["ip"] in hosts_map:
                        n["name"] = hosts_map[n["ip"]]

    try:
        with open("/etc/resolv.conf", "r", encoding="utf-8", errors="replace") as fh:
            dns_servers = parse_resolv_conf(fh.read(8192))
    except OSError:
        dns_servers = []

    meshes: list[dict[str, Any]] = []
    have_ts = False
    have_nb = False

    # Local ZeroTier service API (127.0.0.1:9993) + CLI VPN control discovery (100% unprivileged)
    zt_bin = shutil.which("zerotier-cli")
    zt_local_tok, zt_local_tok_saved = _read_zt_local_token()
    zt_cli_nets: list[dict[str, Any]] = []
    zt_control_ready = False
    zt_needs_auth_token = False
    zt_node_id = ""
    zt_version = ""
    zt_service_reachable = False

    if zt_local_tok:
        st_code, st_data, _ = _zt_local_request("GET", "/status", zt_local_tok, timeout=1.5)
        if st_code == 200 and isinstance(st_data, dict):
            zt_service_reachable = True
            zt_node_id, zt_version = parse_zerotier_status(st_data)
            nc, ndata, _ = _zt_local_request("GET", "/network", zt_local_tok, timeout=1.8)
            if nc == 200 and isinstance(ndata, list):
                zt_control_ready = True
                zt_cli_nets = parse_zerotier_networks(ndata)
        elif st_code in (401, 403):
            zt_service_reachable = True
            zt_needs_auth_token = True

    if not zt_control_ready and zt_bin:
        zrc, zout = _run_cmd([zt_bin, "-j", "listnetworks"], 2.0, merge_stderr=True)
        if zrc == 0:
            zt_control_ready = True
            zt_service_reachable = True
            zt_cli_nets = parse_zerotier_networks(zout)
            if not zt_node_id:
                irc, iout = _run_cmd([zt_bin, "-j", "info"], 1.5)
                if irc == 0:
                    zt_node_id, zt_version = parse_zerotier_status(iout)
        elif "authtoken" in zout.lower() or "permission" in zout.lower() or "root" in zout.lower():
            zt_needs_auth_token = True
            zt_service_reachable = _probe_zt_local_port()
    elif not zt_control_ready and not zt_service_reachable and has_zt_iface:
        zt_service_reachable = _probe_zt_local_port()
        if zt_service_reachable:
            zt_needs_auth_token = True

    nm_bin = shutil.which("nmcli")
    wg_profiles: list[dict[str, Any]] = []
    if nm_bin:
        nrc, nout = _run_cmd([nm_bin, "-t", "-f", "NAME,UUID,TYPE,STATE,DEVICE", "connection", "show"], 1.5)
        if nrc == 0:
            wg_profiles = parse_nm_wireguard_profiles(nout)
    wg_by_dev = {p["device"]: p for p in wg_profiles if p["active"] and p["device"]}
    seen_wg_uuids: set[str] = set()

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

    zt_cli_by_iface = {n["iface"]: n for n in zt_cli_nets if n["iface"]}
    seen_zt_nwids: set[str] = set()

    # Interface-derived ZeroTier / WireGuard / fallback meshes
    for iface in interfaces:
        k = iface["kind"]
        if k == "zerotier":
            zmeta = zt_cli_by_iface.get(iface["name"])
            if zmeta:
                seen_zt_nwids.add(zmeta["networkId"])
            peers_by_ip: dict[str, dict[str, Any]] = {}
            for p in mesh_peers_by_dev.get(iface["name"], []):
                peers_by_ip[p["ip"]] = dict(p)
            # Merge online ZeroTier Central members belonging to this ZeroTier subnet/network
            local_netname = (zmeta["name"] if zmeta and zmeta["name"] else "") or zt_ip_netnames.get(iface["ipv4"], "")
            for zm in zt_online_members:
                zip_addr = zm["ip"]
                if local_netname and zt_ip_netnames.get(zip_addr) and zt_ip_netnames.get(zip_addr) != local_netname:
                    continue
                if zip_addr in peers_by_ip:
                    if zm["name"] and zm["name"] != zip_addr:
                        peers_by_ip[zip_addr]["name"] = zm["name"]
                    peers_by_ip[zip_addr]["online"] = True
                else:
                    peers_by_ip[zip_addr] = dict(zm)
            peers = list(peers_by_ip.values())
            peers.sort(key=lambda x: (0 if x["name"] != x["ip"] else 1, x["name"].lower(), x["ip"]))
            nwid = zmeta["networkId"] if zmeta else ""
            mesh_label = f"ZeroTier ({local_netname})" if local_netname else (f"ZeroTier ({nwid})" if nwid else f"ZeroTier ({iface['name']})")
            auth_status = zmeta["authStatus"] if zmeta else ("authorized" if (iface["up"] and bool(iface["ipv4"])) else "")
            allow_managed = zmeta["allowManaged"] if zmeta else True
            meshes.append({
                "id": f"mesh-{iface['name']}",
                "kind": "zerotier",
                "code": "ZT",
                "name": mesh_label,
                "iface": iface["name"],
                "networkId": nwid,
                "targetId": nwid,
                "authStatus": auth_status,
                "authLabel": zmeta["status"] if zmeta else ("OK" if auth_status == "authorized" else ""),
                "authUrl": zmeta["authUrl"] if zmeta else "",
                "allowManaged": allow_managed,
                "allowDNS": zmeta["allowDNS"] if zmeta else False,
                "allowDefault": zmeta["allowDefault"] if zmeta else False,
                "allowGlobal": zmeta["allowGlobal"] if zmeta else False,
                "canConfigure": bool(zt_control_ready and nwid),
                "canConnect": bool(zt_control_ready and nwid and not allow_managed),
                "canDisconnect": bool(zt_control_ready and nwid),
                "online": (auth_status == "authorized" and allow_managed if zmeta else True) and iface["up"] and bool(iface["ipv4"]),
                "localIp": iface["ipv4"] or (zmeta["localIp"] if zmeta else ""),
                "peers": peers[:MAX_PEERS_PER_MESH],
            })
        elif k == "wireguard":
            wgp = wg_by_dev.get(iface["name"])
            if wgp:
                seen_wg_uuids.add(wgp["uuid"])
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
            wg_name = f"WireGuard ({wgp['name']})" if wgp else f"WireGuard ({iface['name']})"
            meshes.append({
                "id": f"mesh-{iface['name']}",
                "kind": "wireguard",
                "code": "WG",
                "name": wg_name,
                "iface": iface["name"],
                "targetId": wgp["uuid"] if wgp else "",
                "authStatus": "authorized" if (iface["up"] and bool(iface["ipv4"])) else "disconnected",
                "authLabel": "Connected" if (iface["up"] and bool(iface["ipv4"])) else "Disconnected",
                "authUrl": "",
                "canConnect": False,
                "canDisconnect": bool(wgp),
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
                "targetId": "tailscale",
                "authStatus": "authorized" if (iface["up"] and bool(iface["ipv4"])) else "disconnected",
                "authLabel": "",
                "authUrl": "",
                "canConnect": False,
                "canDisconnect": bool(ts_bin),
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
                "targetId": "netbird",
                "authStatus": "authorized" if (iface["up"] and bool(iface["ipv4"])) else "disconnected",
                "authLabel": "",
                "authUrl": "",
                "canConnect": False,
                "canDisconnect": bool(nb_bin),
                "online": iface["up"] and bool(iface["ipv4"]),
                "localIp": iface["ipv4"],
                "peers": mesh_peers_by_dev.get(iface["name"], [])[:MAX_PEERS_PER_MESH],
            })

    # Include ZeroTier networks joined via daemon/CLI that don't yet have an up interface (e.g., ACCESS_DENIED / paused / pending)
    for zmeta in zt_cli_nets:
        nwid = zmeta["networkId"]
        if nwid in seen_zt_nwids:
            continue
        seen_zt_nwids.add(nwid)
        lbl = f"ZeroTier ({zmeta['name']})" if zmeta["name"] else f"ZeroTier ({nwid})"
        allow_managed = bool(zmeta.get("allowManaged", True))
        meshes.append({
            "id": f"mesh-zt-{nwid}",
            "kind": "zerotier",
            "code": "ZT",
            "name": lbl,
            "iface": zmeta["iface"],
            "networkId": nwid,
            "targetId": nwid,
            "authStatus": zmeta["authStatus"],
            "authLabel": zmeta["status"],
            "authUrl": zmeta["authUrl"],
            "allowManaged": allow_managed,
            "allowDNS": bool(zmeta.get("allowDNS", False)),
            "allowDefault": bool(zmeta.get("allowDefault", False)),
            "allowGlobal": bool(zmeta.get("allowGlobal", False)),
            "canConfigure": True,
            "canConnect": not allow_managed,
            "canDisconnect": True,
            "online": zmeta["authStatus"] == "authorized" and allow_managed and bool(zmeta["localIp"]),
            "localIp": zmeta["localIp"],
            "peers": [],
        })

    # Include saved inactive NetworkManager WireGuard profiles so users can connect them in 1 click
    for wgp in wg_profiles:
        if wgp["uuid"] in seen_wg_uuids or wgp["active"]:
            continue
        seen_wg_uuids.add(wgp["uuid"])
        meshes.append({
            "id": f"mesh-wg-{wgp['uuid'][:8]}",
            "kind": "wireguard",
            "code": "WG",
            "name": f"WireGuard ({wgp['name']})",
            "iface": wgp["device"],
            "targetId": wgp["uuid"],
            "authStatus": "disconnected",
            "authLabel": "Disconnected",
            "authUrl": "",
            "canConnect": True,
            "canDisconnect": False,
            "online": False,
            "localIp": "",
            "peers": [],
        })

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
    unauth_meshes = sum(1 for m in meshes if m.get("authStatus") in ("unauthorized", "needs_login", "error"))
    total_peers = sum(len(m["peers"]) for m in online_meshes)
    primary_iface = next((i for i in interfaces if i["isDefault"] and i["up"]), None) or next((i for i in interfaces if i["up"]), None)

    return {
        "ok": True,
        "ztTokenConfigured": bool(zt_token),
        "ztError": zt_error,
        "vpnControl": {
            "ztCli": bool(zt_bin or zt_service_reachable),
            "ztServiceReachable": zt_service_reachable,
            "ztControlReady": zt_control_ready,
            "ztNeedsAuthToken": zt_needs_auth_token,
            "ztLocalTokenConfigured": zt_local_tok_saved,
            "ztNodeId": zt_node_id,
            "ztVersion": zt_version,
            "tsCli": bool(ts_bin),
            "nbCli": bool(nb_bin),
            "nmCli": bool(nm_bin),
            "wgProfiles": wg_profiles,
        },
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
            "unauthMeshes": unauth_meshes,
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


def cmd_save_zt_token(raw_stdin: str, token_path: str = ZT_TOKEN_PATH, verify: bool = True) -> dict[str, Any]:
    tok = str(raw_stdin or "").strip()
    if not ZT_TOKEN_RE.match(tok):
        return {"ok": False, "error": "Enter a valid ZeroTier Central API token (my.zerotier.com)."}
    if verify:
        nets, err = _zt_api_get_json("/api/v1/network", tok, timeout=4.0)
        if err or not isinstance(nets, list):
            return {"ok": False, "error": err or "ZeroTier API verification failed."}
    try:
        _write_zt_token(tok, token_path)
    except OSError as exc:
        return {"ok": False, "error": clean_text(str(exc), 140)}
    return {"ok": True, "ztTokenConfigured": True}


def cmd_clear_zt_token(token_path: str = ZT_TOKEN_PATH) -> dict[str, Any]:
    try:
        os.unlink(token_path)
    except FileNotFoundError:
        return {"ok": True, "ztTokenConfigured": False}
    except OSError as exc:
        return {
            "ok": False,
            "error": f"Could not delete ZeroTier token: {clean_text(str(exc), 120)}",
            "ztTokenConfigured": bool(_read_zt_token(token_path)),
        }
    return {"ok": True, "ztTokenConfigured": False}


def cmd_save_zt_local_token(
    raw_stdin: str,
    token_path: str = ZT_LOCAL_TOKEN_PATH,
    verify: bool = True,
    port: int = ZT_LOCAL_PORT,
) -> dict[str, Any]:
    tok = str(raw_stdin or "").strip()
    if not ZT_LOCAL_TOKEN_RE.match(tok):
        return {"ok": False, "error": "Enter a valid local ZeroTier authtoken (authtoken.secret)."}
    node_id = ""
    version = ""
    if verify:
        st, data, err = _zt_local_request("GET", "/status", tok, timeout=2.5, port=port)
        if err or st != 200 or not isinstance(data, dict):
            return {"ok": False, "error": err or "Local ZeroTier auth token verification failed."}
        node_id, version = parse_zerotier_status(data)
    try:
        _write_zt_token(tok, token_path)
    except OSError as exc:
        return {"ok": False, "error": clean_text(str(exc), 140)}
    return {
        "ok": True,
        "ztLocalTokenConfigured": True,
        "ztNodeId": node_id,
        "ztVersion": version,
    }


def cmd_clear_zt_local_token(token_path: str = ZT_LOCAL_TOKEN_PATH) -> dict[str, Any]:
    try:
        os.unlink(token_path)
    except FileNotFoundError:
        return {"ok": True, "ztLocalTokenConfigured": False}
    except OSError as exc:
        return {
            "ok": False,
            "error": f"Could not delete local ZeroTier token: {clean_text(str(exc), 120)}",
            "ztLocalTokenConfigured": bool(_read_private_secret(token_path, ZT_LOCAL_TOKEN_RE)),
        }
    return {"ok": True, "ztLocalTokenConfigured": False}


def cmd_read_clipboard(
    kind: str = "zt-token",
    argv_override: list[str] | None = None,
    timeout: float = 1.5,
    max_bytes: int = 256,
) -> dict[str, Any]:
    """Read a strictly validated VPN token, network ID, or setup key from clipboard with byte cap & deadline."""
    k = str(kind or "zt-token").strip().lower()
    if k not in ("zt-token", "zt-local-token", "zt-nwid", "nb-key"):
        return {"ok": False, "error": "Unsupported clipboard target."}
    cap = min(max_bytes, 64 if k == "zt-nwid" else 256)
    if argv_override is not None:
        argv = argv_override
    else:
        wl_paste = shutil.which("wl-paste")
        if not wl_paste:
            return {"ok": False, "error": "wl-paste is not installed."}
        argv = [wl_paste, "--no-newline", "--type", "text/plain"]

    rc, out = _run_cmd(argv, timeout=timeout, max_bytes=cap)
    if rc == 124:
        return {"ok": False, "error": "Clipboard read timed out."}
    if rc == 122:
        return {"ok": False, "error": "Clipboard content exceeds token size limit."}
    if rc != 0:
        return {"ok": False, "error": "Clipboard is empty or unreadable."}
    val = out.strip()
    if k == "zt-token":
        if not ZT_TOKEN_RE.match(val):
            return {"ok": False, "error": "Clipboard does not contain a valid ZeroTier API token."}
        return {"ok": True, "kind": k, "token": val, "value": val}
    if k == "zt-local-token":
        if not ZT_LOCAL_TOKEN_RE.match(val):
            return {"ok": False, "error": "Clipboard does not contain a valid local ZeroTier authtoken."}
        return {"ok": True, "kind": k, "value": val}
    if k == "zt-nwid":
        if not ZT_NETID_RE.match(val):
            return {"ok": False, "error": "Clipboard does not contain a valid 16-character ZeroTier Network ID."}
        return {"ok": True, "kind": k, "value": val.lower()}
    if not NB_SETUP_KEY_RE.match(val):
        return {"ok": False, "error": "Clipboard does not contain a valid NetBird setup key."}
    return {"ok": True, "kind": k, "value": val}


def cmd_read_zt_clipboard(
    argv_override: list[str] | None = None,
    timeout: float = 1.5,
    max_bytes: int = 256,
) -> dict[str, Any]:
    """Backward-compatible bounded ZeroTier API token clipboard reader."""
    return cmd_read_clipboard("zt-token", argv_override=argv_override, timeout=timeout, max_bytes=max_bytes)


def _lookup_zt_network(
    nwid: str,
    zt_bin: str | None = None,
    local_token: str = "",
    port: int = ZT_LOCAL_PORT,
    runner: Any = _run_cmd,
) -> dict[str, Any] | None:
    if local_token:
        st, data, _ = _zt_local_request("GET", f"/network/{nwid}", local_token, timeout=2.0, port=port)
        if st == 200 and isinstance(data, dict):
            parsed = parse_zerotier_networks([data])
            if parsed:
                return parsed[0]
    if zt_bin:
        rc, out = runner([zt_bin, "-j", "listnetworks"], 2.0, 524288, True, None)
        if rc == 0:
            for net in parse_zerotier_networks(out):
                if net["networkId"] == nwid:
                    return net
    return None


def cmd_vpn_join_zt(
    raw_stdin: str,
    bin_path: str | None = None,
    runner: Any = _run_cmd,
    local_token: str | None = None,
    port: int = ZT_LOCAL_PORT,
) -> dict[str, Any]:
    try:
        payload = json.loads(raw_stdin or "{}")
    except ValueError:
        return {"ok": False, "error": "Invalid JSON payload."}
    if not isinstance(payload, dict):
        return {"ok": False, "error": "Invalid payload."}
    nwid = str(payload.get("networkId") or "").strip().lower()
    if not ZT_NETID_RE.match(nwid):
        return {"ok": False, "error": "Enter a valid 16-character hex ZeroTier Network ID."}

    tok = local_token if local_token is not None else _read_zt_local_token()[0]
    zt_bin = bin_path if bin_path is not None else shutil.which("zerotier-cli")
    used_http = False
    if tok and runner is _run_cmd:
        st, _data, err = _zt_local_request("POST", f"/network/{nwid}", tok, body_obj={}, timeout=4.0, port=port)
        if st in (200, 201):
            used_http = True
        elif st in (401, 403):
            return {
                "ok": False,
                "needsSetup": "zerotier",
                "error": "Local ZeroTier auth token was rejected — paste a valid authtoken.secret.",
            }
        elif not zt_bin:
            return {"ok": False, "error": err or "Failed to join ZeroTier network."}
    elif tok and local_token is not None:
        st, _data, err = _zt_local_request("POST", f"/network/{nwid}", tok, body_obj={}, timeout=4.0, port=port)
        if st in (200, 201):
            used_http = True
        else:
            return {"ok": False, "error": err or "Failed to join ZeroTier network."}

    if not used_http:
        if not zt_bin:
            return {"ok": False, "error": "zerotier-cli is not installed and no local ZeroTier token is configured."}
        rc, out = runner([zt_bin, "join", nwid], 6.0, 65536, True, None)
        low = out.lower()
        if rc != 0:
            if "authtoken" in low or "permission" in low or "root" in low:
                return {
                    "ok": False,
                    "needsSetup": "zerotier",
                    "error": "Paste your local ZeroTier authtoken (or copy authtoken.secret to ~/.zeroTierOneAuthToken) to enable unprivileged join/leave.",
                }
            return {"ok": False, "error": clean_text(out or "Failed to join ZeroTier network.", 140)}

    # Poll briefly so REQUESTING_CONFIGURATION settles to OK or ACCESS_DENIED when possible
    net = _lookup_zt_network(nwid, zt_bin=zt_bin, local_token=tok if used_http else "", port=port, runner=runner)
    deadline = time.monotonic() + 1.8
    while net and net["authStatus"] == "pending" and time.monotonic() < deadline and runner is _run_cmd and local_token is None:
        time.sleep(0.35)
        net = _lookup_zt_network(nwid, zt_bin=zt_bin, local_token=tok if used_http else "", port=port, runner=runner)

    status = net["status"] if net else "REQUESTING_CONFIGURATION"
    auth_status = net["authStatus"] if net else "pending"
    return {
        "ok": True,
        "provider": "zerotier",
        "networkId": nwid,
        "name": net["name"] if net and net["name"] else nwid,
        "status": status,
        "authStatus": auth_status,
        "authUrl": f"https://my.zerotier.com/network/{nwid}" if auth_status == "unauthorized" else "",
    }


def cmd_vpn_leave_zt(
    raw_stdin: str,
    bin_path: str | None = None,
    runner: Any = _run_cmd,
    local_token: str | None = None,
    port: int = ZT_LOCAL_PORT,
) -> dict[str, Any]:
    try:
        payload = json.loads(raw_stdin or "{}")
    except ValueError:
        return {"ok": False, "error": "Invalid JSON payload."}
    if not isinstance(payload, dict):
        return {"ok": False, "error": "Invalid payload."}
    nwid = str(payload.get("networkId") or "").strip().lower()
    if not ZT_NETID_RE.match(nwid):
        return {"ok": False, "error": "Invalid 16-character ZeroTier Network ID."}

    tok = local_token if local_token is not None else _read_zt_local_token()[0]
    zt_bin = bin_path if bin_path is not None else shutil.which("zerotier-cli")
    if tok and (runner is _run_cmd or local_token is not None):
        st, _data, err = _zt_local_request("DELETE", f"/network/{nwid}", tok, timeout=4.0, port=port)
        if st in (200, 204):
            return {"ok": True, "provider": "zerotier", "networkId": nwid, "authStatus": "disconnected"}
        if st in (401, 403):
            return {"ok": False, "needsSetup": "zerotier", "error": "Local ZeroTier auth token was rejected."}
        if not zt_bin or local_token is not None:
            return {"ok": False, "error": err or "Failed to leave ZeroTier network."}

    if not zt_bin:
        return {"ok": False, "error": "zerotier-cli is not installed and no local ZeroTier token is configured."}
    rc, out = runner([zt_bin, "leave", nwid], 6.0, 65536, True, None)
    low = out.lower()
    if rc != 0:
        if "authtoken" in low or "permission" in low or "root" in low:
            return {
                "ok": False,
                "needsSetup": "zerotier",
                "error": "Paste your local ZeroTier authtoken (or copy authtoken.secret to ~/.zeroTierOneAuthToken) to enable unprivileged join/leave.",
            }
        return {"ok": False, "error": clean_text(out or "Failed to leave ZeroTier network.", 140)}
    return {"ok": True, "provider": "zerotier", "networkId": nwid, "authStatus": "disconnected"}


def cmd_vpn_set_zt(
    raw_stdin: str,
    bin_path: str | None = None,
    runner: Any = _run_cmd,
    local_token: str | None = None,
    port: int = ZT_LOCAL_PORT,
) -> dict[str, Any]:
    """Toggle one allow-listed ZeroTier network setting (allowManaged, allowDNS, allowDefault, allowGlobal)."""
    try:
        payload = json.loads(raw_stdin or "{}")
    except ValueError:
        return {"ok": False, "error": "Invalid JSON payload."}
    if not isinstance(payload, dict):
        return {"ok": False, "error": "Invalid payload."}
    nwid = str(payload.get("networkId") or "").strip().lower()
    if not ZT_NETID_RE.match(nwid):
        return {"ok": False, "error": "Invalid 16-character ZeroTier Network ID."}
    key = str(payload.get("key") or "").strip()
    if key not in ZT_ALLOWED_OPTIONS:
        return {"ok": False, "error": "Unsupported ZeroTier network setting."}
    raw_val = payload.get("value")
    if not isinstance(raw_val, bool):
        return {"ok": False, "error": "ZeroTier setting value must be a boolean."}

    tok = local_token if local_token is not None else _read_zt_local_token()[0]
    zt_bin = bin_path if bin_path is not None else shutil.which("zerotier-cli")
    if tok and (runner is _run_cmd or local_token is not None):
        st, data, err = _zt_local_request("POST", f"/network/{nwid}", tok, body_obj={key: raw_val}, timeout=4.0, port=port)
        if st == 200 and isinstance(data, dict):
            parsed = parse_zerotier_networks([data])
            net = parsed[0] if parsed else None
            return {
                "ok": True,
                "provider": "zerotier",
                "networkId": nwid,
                "key": key,
                "value": bool(net[key]) if net else raw_val,
                "authStatus": net["authStatus"] if net else ("pending" if raw_val else "disconnected"),
            }
        if st in (401, 403):
            return {"ok": False, "needsSetup": "zerotier", "error": "Local ZeroTier auth token was rejected."}
        if not zt_bin or local_token is not None:
            return {"ok": False, "error": err or "Failed to update ZeroTier network setting."}

    if not zt_bin:
        return {"ok": False, "error": "zerotier-cli is not installed and no local ZeroTier token is configured."}
    rc, out = runner([zt_bin, "set", nwid, f"{key}={'1' if raw_val else '0'}"], 5.0, 65536, True, None)
    low = out.lower()
    if rc != 0:
        if "authtoken" in low or "permission" in low or "root" in low:
            return {
                "ok": False,
                "needsSetup": "zerotier",
                "error": "Paste your local ZeroTier authtoken (or copy authtoken.secret to ~/.zeroTierOneAuthToken) to update network settings.",
            }
        return {"ok": False, "error": clean_text(out or "Failed to update ZeroTier network setting.", 140)}
    net = _lookup_zt_network(nwid, zt_bin=zt_bin, runner=runner)
    return {
        "ok": True,
        "provider": "zerotier",
        "networkId": nwid,
        "key": key,
        "value": bool(net[key]) if net else raw_val,
        "authStatus": net["authStatus"] if net else ("pending" if raw_val else "disconnected"),
    }


def cmd_vpn_ts_up(raw_stdin: str, bin_path: str | None = None, runner: Any = _run_cmd) -> dict[str, Any]:
    try:
        payload = json.loads(raw_stdin or "{}")
    except ValueError:
        return {"ok": False, "error": "Invalid JSON payload."}
    if not isinstance(payload, dict):
        return {"ok": False, "error": "Invalid payload."}
    raw_server = str(payload.get("loginServer") or "").strip()
    login_server = ""
    if raw_server:
        login_server = sanitize_https_url(raw_server)
        if not login_server:
            return {"ok": False, "error": "Headscale login server must be a valid https:// URL."}
    ts_bin = bin_path if bin_path is not None else shutil.which("tailscale")
    if not ts_bin:
        return {"ok": False, "error": "tailscale CLI is not installed."}
    argv = [ts_bin, "up", "--timeout=4s"]
    if login_server:
        argv.append("--login-server=" + login_server)
    rc, out = runner(argv, 6.0, 65536, True, None)
    low = out.lower()
    if rc != 0 and ("access denied" in low or "operator" in low or "permission" in low):
        return {
            "ok": False,
            "needsSetup": "tailscale",
            "error": "Tailscale needs operator permission for your user (configure tailscale --operator).",
        }
    auth_url = extract_https_url(out)
    s_rc, s_out = runner([ts_bin, "status", "--json"], 2.5, 524288, False, None)
    parsed = parse_tailscale_mesh(s_out, set()) if s_rc == 0 else None
    if parsed:
        auth_status = parsed["authStatus"]
        auth_url = parsed["authUrl"] or auth_url
        if auth_status == "disconnected":
            return {
                "ok": False,
                "provider": "tailscale",
                "authStatus": "disconnected",
                "error": clean_text(out or "Tailscale remained disconnected.", 140),
            }
        if rc != 0 and auth_status not in ("authorized", "needs_login", "unauthorized", "pending"):
            return {"ok": False, "error": clean_text(out or "Failed to connect Tailscale.", 140)}
        return {
            "ok": True,
            "provider": "tailscale",
            "authStatus": auth_status,
            "status": parsed["authLabel"],
            "authUrl": auth_url,
        }
    if rc != 0 and not auth_url:
        return {"ok": False, "error": clean_text(out or "Failed to connect Tailscale.", 140)}
    return {
        "ok": True,
        "provider": "tailscale",
        "authStatus": "needs_login" if auth_url else "pending",
        "status": "NeedsLogin" if auth_url else "Starting",
        "authUrl": auth_url,
    }


def cmd_vpn_ts_down(bin_path: str | None = None, runner: Any = _run_cmd) -> dict[str, Any]:
    ts_bin = bin_path if bin_path is not None else shutil.which("tailscale")
    if not ts_bin:
        return {"ok": False, "error": "tailscale CLI is not installed."}
    rc, out = runner([ts_bin, "down"], 5.0, 65536, True, None)
    low = out.lower()
    if rc != 0:
        if "access denied" in low or "operator" in low or "permission" in low:
            return {
                "ok": False,
                "needsSetup": "tailscale",
                "error": "Tailscale needs operator permission for your user (configure tailscale --operator).",
            }
        return {"ok": False, "error": clean_text(out or "Failed to disconnect Tailscale.", 140)}
    return {"ok": True, "provider": "tailscale", "authStatus": "disconnected"}


def cmd_vpn_nb_up(raw_stdin: str, bin_path: str | None = None, runner: Any = _run_cmd) -> dict[str, Any]:
    try:
        payload = json.loads(raw_stdin or "{}")
    except ValueError:
        return {"ok": False, "error": "Invalid JSON payload."}
    if not isinstance(payload, dict):
        return {"ok": False, "error": "Invalid payload."}
    raw_key = str(payload.get("setupKey") or "").strip()
    if raw_key and not NB_SETUP_KEY_RE.match(raw_key):
        return {"ok": False, "error": "Invalid NetBird setup key format."}
    raw_mgmt = str(payload.get("managementUrl") or "").strip()
    mgmt_url = ""
    if raw_mgmt:
        mgmt_url = sanitize_https_url(raw_mgmt)
        if not mgmt_url:
            return {"ok": False, "error": "NetBird management URL must be a valid https:// URL."}
    nb_bin = bin_path if bin_path is not None else shutil.which("netbird")
    if not nb_bin:
        return {"ok": False, "error": "netbird CLI is not installed."}
    argv = [nb_bin, "up", "--no-browser"]
    if mgmt_url:
        argv.append("--management-url=" + mgmt_url)
    # Pass setup key strictly via child environment (NB_SETUP_KEY), never via process argv.
    extra_env = {"NB_SETUP_KEY": raw_key} if raw_key else None
    rc, out = runner(argv, 6.0, 65536, True, extra_env)
    low = out.lower()
    if rc != 0 and ("permission" in low or "access denied" in low or "dial unix" in low):
        return {
            "ok": False,
            "needsSetup": "netbird",
            "error": clean_text(out or "NetBird daemon is unavailable or refused unprivileged access.", 140),
        }
    auth_url = extract_https_url(out)
    s_rc, s_out = runner([nb_bin, "status", "--json"], 2.5, 524288, False, None)
    parsed = parse_netbird_mesh(s_out, set()) if s_rc == 0 else None
    if parsed:
        auth_status = parsed["authStatus"]
        auth_url = parsed["authUrl"] or auth_url
        if auth_status == "disconnected" and not auth_url:
            return {
                "ok": False,
                "provider": "netbird",
                "authStatus": "disconnected",
                "error": clean_text(out or "NetBird remained disconnected.", 140),
            }
        if auth_status == "disconnected" and auth_url:
            auth_status = "needs_login"
        if rc != 0 and auth_status not in ("authorized", "needs_login"):
            return {"ok": False, "error": clean_text(out or "Failed to connect NetBird.", 140)}
        return {
            "ok": True,
            "provider": "netbird",
            "authStatus": auth_status,
            "status": parsed["authLabel"],
            "authUrl": auth_url,
        }
    if rc != 0 and not auth_url:
        return {"ok": False, "error": clean_text(out or "Failed to connect NetBird.", 140)}
    return {
        "ok": True,
        "provider": "netbird",
        "authStatus": "needs_login" if auth_url else "pending",
        "status": "NeedsLogin" if auth_url else "Connecting",
        "authUrl": auth_url,
    }


def cmd_vpn_nb_down(bin_path: str | None = None, runner: Any = _run_cmd) -> dict[str, Any]:
    nb_bin = bin_path if bin_path is not None else shutil.which("netbird")
    if not nb_bin:
        return {"ok": False, "error": "netbird CLI is not installed."}
    rc, out = runner([nb_bin, "down"], 5.0, 65536, True, None)
    if rc != 0:
        return {"ok": False, "error": clean_text(out or "Failed to disconnect NetBird.", 140)}
    return {"ok": True, "provider": "netbird", "authStatus": "disconnected"}


def _cmd_vpn_wg(action: str, raw_stdin: str, bin_path: str | None = None, runner: Any = _run_cmd) -> dict[str, Any]:
    if action not in ("up", "down"):
        return {"ok": False, "error": "Invalid WireGuard action."}
    try:
        payload = json.loads(raw_stdin or "{}")
    except ValueError:
        return {"ok": False, "error": "Invalid JSON payload."}
    if not isinstance(payload, dict):
        return {"ok": False, "error": "Invalid payload."}
    uuid = str(payload.get("uuid") or "").strip().lower()
    if not NM_UUID_RE.match(uuid):
        return {"ok": False, "error": "Invalid NetworkManager WireGuard profile UUID."}
    nm_bin = bin_path if bin_path is not None else shutil.which("nmcli")
    if not nm_bin:
        return {"ok": False, "error": "nmcli (NetworkManager) is not installed."}
    # Verify target UUID belongs strictly to a WireGuard profile before toggling (never touch Wi-Fi/Ethernet!).
    l_rc, l_out = runner([nm_bin, "-t", "-f", "NAME,UUID,TYPE,STATE,DEVICE", "connection", "show"], 2.0, 131072, False, None)
    if l_rc != 0:
        return {"ok": False, "error": "Could not inspect NetworkManager connections."}
    profiles = parse_nm_wireguard_profiles(l_out)
    match = next((p for p in profiles if p["uuid"] == uuid), None)
    if match is None:
        return {"ok": False, "error": "Selected profile is not a NetworkManager WireGuard connection."}
    rc, out = runner([nm_bin, "connection", action, "uuid", uuid], 6.0, 65536, True, None)
    if rc != 0:
        return {"ok": False, "error": clean_text(out or f"Could not bring WireGuard profile {action}.", 140)}
    # Re-verify post-action WireGuard state so UI only reports connected when confirmed active.
    post_status = "disconnected" if action == "down" else "pending"
    v_rc, v_out = runner([nm_bin, "-t", "-f", "NAME,UUID,TYPE,STATE,DEVICE", "connection", "show"], 2.0, 131072, False, None)
    if v_rc == 0:
        post_match = next((p for p in parse_nm_wireguard_profiles(v_out) if p["uuid"] == uuid), None)
        if post_match is not None:
            if action == "up":
                if post_match["active"]:
                    post_status = "authorized"
                elif post_match["state"] == "activating":
                    post_status = "pending"
                else:
                    return {
                        "ok": False,
                        "provider": "wireguard",
                        "uuid": uuid,
                        "authStatus": "disconnected",
                        "error": f"WireGuard profile {match['name']} did not activate.",
                    }
            else:
                if not post_match["active"] and post_match["state"] != "deactivating":
                    post_status = "disconnected"
                elif post_match["state"] == "deactivating":
                    post_status = "pending"
                else:
                    return {
                        "ok": False,
                        "provider": "wireguard",
                        "uuid": uuid,
                        "authStatus": "authorized",
                        "error": f"WireGuard profile {match['name']} is still active.",
                    }
    return {
        "ok": True,
        "provider": "wireguard",
        "uuid": uuid,
        "name": match["name"],
        "authStatus": post_status,
    }


def cmd_vpn_wg_up(raw_stdin: str, bin_path: str | None = None, runner: Any = _run_cmd) -> dict[str, Any]:
    return _cmd_vpn_wg("up", raw_stdin, bin_path=bin_path, runner=runner)


def cmd_vpn_wg_down(raw_stdin: str, bin_path: str | None = None, runner: Any = _run_cmd) -> dict[str, Any]:
    return _cmd_vpn_wg("down", raw_stdin, bin_path=bin_path, runner=runner)


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="net_helper.py", add_help=False)
    sub = parser.add_subparsers(dest="cmd")

    p_snap = sub.add_parser("snapshot")
    p_snap.add_argument("--probe", action="store_true")
    p_snap.add_argument("--allow-public-fallback", action="store_true")
    p_snap.add_argument("--no-zt", action="store_true")

    p_wake = sub.add_parser("wake")
    p_wake.add_argument("--mac", required=True)

    sub.add_parser("save-wol")

    p_rm = sub.add_parser("remove-wol")
    p_rm.add_argument("--id", required=True)

    sub.add_parser("save-zt-token")
    sub.add_parser("clear-zt-token")
    sub.add_parser("save-zt-local-token")
    sub.add_parser("clear-zt-local-token")
    sub.add_parser("read-zt-clipboard")
    p_clip = sub.add_parser("read-clipboard")
    p_clip.add_argument("--kind", default="zt-token")

    sub.add_parser("vpn-join-zt")
    sub.add_parser("vpn-leave-zt")
    sub.add_parser("vpn-set-zt")
    sub.add_parser("vpn-ts-up")
    sub.add_parser("vpn-ts-down")
    sub.add_parser("vpn-nb-up")
    sub.add_parser("vpn-nb-down")
    sub.add_parser("vpn-wg-up")
    sub.add_parser("vpn-wg-down")

    try:
        ns = parser.parse_args(argv)
    except SystemExit:
        print(json.dumps({"ok": False, "error": "Invalid arguments."}))
        return 1

    if ns.cmd == "snapshot":
        res = cmd_snapshot(probe=ns.probe, allow_public_fallback=ns.allow_public_fallback, disable_zt=ns.no_zt)
    elif ns.cmd == "wake":
        res = cmd_wake(ns.mac)
    elif ns.cmd == "save-wol":
        res = cmd_save_wol(sys.stdin.read(8192))
    elif ns.cmd == "remove-wol":
        res = cmd_remove_wol(ns.id)
    elif ns.cmd == "save-zt-token":
        res = cmd_save_zt_token(sys.stdin.read(512))
    elif ns.cmd == "clear-zt-token":
        res = cmd_clear_zt_token()
    elif ns.cmd == "save-zt-local-token":
        res = cmd_save_zt_local_token(sys.stdin.read(512))
    elif ns.cmd == "clear-zt-local-token":
        res = cmd_clear_zt_local_token()
    elif ns.cmd == "read-zt-clipboard":
        res = cmd_read_zt_clipboard()
    elif ns.cmd == "read-clipboard":
        res = cmd_read_clipboard(ns.kind)
    elif ns.cmd == "vpn-join-zt":
        res = cmd_vpn_join_zt(sys.stdin.read(1024))
    elif ns.cmd == "vpn-leave-zt":
        res = cmd_vpn_leave_zt(sys.stdin.read(1024))
    elif ns.cmd == "vpn-set-zt":
        res = cmd_vpn_set_zt(sys.stdin.read(1024))
    elif ns.cmd == "vpn-ts-up":
        res = cmd_vpn_ts_up(sys.stdin.read(1024))
    elif ns.cmd == "vpn-ts-down":
        res = cmd_vpn_ts_down()
    elif ns.cmd == "vpn-nb-up":
        res = cmd_vpn_nb_up(sys.stdin.read(1024))
    elif ns.cmd == "vpn-nb-down":
        res = cmd_vpn_nb_down()
    elif ns.cmd == "vpn-wg-up":
        res = cmd_vpn_wg_up(sys.stdin.read(1024))
    elif ns.cmd == "vpn-wg-down":
        res = cmd_vpn_wg_down(sys.stdin.read(1024))
    else:
        res = {"ok": False, "error": "Unknown command."}

    print(json.dumps(res, ensure_ascii=False))
    return 0 if res.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
