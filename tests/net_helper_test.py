#!/usr/bin/env python3
import importlib.util
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HELPER_PATH = Path(__file__).resolve().parent.parent / "helpers" / "net_helper.py"
spec = importlib.util.spec_from_file_location("net_helper", HELPER_PATH)
assert spec and spec.loader
NH = importlib.util.module_from_spec(spec)
spec.loader.exec_module(NH)


class NetHelperTest(unittest.TestCase):
    def test_wol_packet_and_mac_validation(self) -> None:
        self.assertEqual(NH.normalize_mac("aa-bb-cc-dd-ee-ff"), "AA:BB:CC:DD:EE:FF")
        self.assertEqual(NH.normalize_mac("00:00:00:00:00:00"), "")
        self.assertEqual(NH.normalize_mac("ff:ff:ff:ff:ff:ff"), "")
        pkt = NH.build_wol_packet("aa:bb:cc:dd:ee:ff")
        self.assertEqual(len(pkt), 102)
        self.assertEqual(pkt[:6], b"\xff" * 6)
        self.assertEqual(pkt[6:12], bytes.fromhex("AABBCCDDEEFF"))
        with self.assertRaises(ValueError):
            NH.build_wol_packet("invalid")

    def test_interface_neighbor_tailscale_netbird_and_dns_parsers(self) -> None:
        addr_json = json.dumps([
            {"ifname": "lo", "operstate": "UNKNOWN", "flags": ["UP"], "addr_info": [{"family": "inet", "local": "127.0.0.1"}]},
            {"ifname": "ztrfygvgqj", "operstate": "UNKNOWN", "flags": ["UP"], "address": "82:b5:d1:82:91:24", "addr_info": [{"family": "inet", "local": "10.243.219.151", "broadcast": "10.243.255.255"}]},
            {"ifname": "wlP4p1s0", "operstate": "UP", "flags": ["UP"], "address": "70:26:61:00:42:c2", "addr_info": [{"family": "inet", "local": "10.0.0.175", "broadcast": "10.0.0.255"}]},
        ])
        route_json = json.dumps([{"dst": "default", "gateway": "10.0.0.1", "dev": "wlP4p1s0"}])
        ifaces, gw, self_ips = NH.parse_interfaces_and_routes(addr_json, route_json)
        self.assertEqual(gw, {"ip": "10.0.0.1", "iface": "wlP4p1s0"})
        self.assertEqual([i["name"] for i in ifaces], ["ztrfygvgqj", "wlP4p1s0"])
        self.assertIn("10.243.219.151", self_ips)

        neigh_json = json.dumps([
            {"dst": "10.243.104.185", "dev": "ztrfygvgqj", "lladdr": "82:cd:d3:8f:0e:fc", "state": ["REACHABLE"]},
            {"dst": "10.0.0.116", "dev": "wlP4p1s0", "lladdr": "68:1d:ef:5d:55:a8", "state": ["REACHABLE"]},
            {"dst": "10.0.0.99", "dev": "wlP4p1s0", "state": ["FAILED"]},
        ])
        mpeers, lan = NH.parse_neighbors(neigh_json, self_ips, {"10.243.104.185": "pve-home", "10.0.0.116": "yann-itx"})
        self.assertEqual(mpeers["ztrfygvgqj"][0]["name"], "pve-home")
        self.assertEqual(lan[0]["name"], "yann-itx")
        self.assertEqual(lan[0]["mac"], "68:1D:EF:5D:55:A8")

        ts = NH.parse_tailscale_mesh(json.dumps({
            "BackendState": "Running",
            "Self": {"TailscaleIPs": ["100.88.1.1"]},
            "Peer": {"k1": {"HostName": "build-box", "Online": True, "OS": "linux", "TailscaleIPs": ["100.88.14.22"]}},
        }), self_ips)
        assert ts is not None
        self.assertTrue(ts["online"])
        self.assertEqual(ts["peers"][0]["name"], "build-box")

        nb = NH.parse_netbird_mesh(json.dumps({
            "netbirdIp": "100.64.0.2/16",
            "peers": {"details": [{"fqdn": "node1.netbird.cloud", "netbirdIp": "100.64.0.9/32", "status": "Connected"}]},
        }), self_ips)
        assert nb is not None
        self.assertEqual(nb["peers"][0]["name"], "node1")

        self.assertEqual(NH.parse_resolv_conf("# comment\nnameserver 1.1.1.1\nnameserver 9.9.9.9\n"), ["1.1.1.1", "9.9.9.9"])

    def test_private_wol_storage_and_cli_smoke(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            wpath = os.path.join(td, "wol.json")
            res = NH.cmd_save_wol(json.dumps({"name": "yann-itx", "mac": "bc:fc:e7:e9:19:b8", "ip": "10.0.0.116"}), wol_path=wpath)
            self.assertTrue(res["ok"])
            self.assertEqual(stat.S_IMODE(os.stat(wpath).st_mode), 0o600)
            self.assertEqual(len(NH._read_wol_devices(wol_path=wpath)), 1)

            # World-readable and symlinks refused on read
            os.chmod(wpath, 0o644)
            self.assertEqual(NH._read_wol_devices(wol_path=wpath), [])
            os.chmod(wpath, 0o600)
            link = os.path.join(td, "link.json")
            os.symlink(wpath, link)
            self.assertEqual(NH._read_wol_devices(wol_path=link), [])

            rm = NH.cmd_remove_wol(res["device"]["id"], wol_path=wpath)
            self.assertTrue(rm["ok"])
            self.assertEqual(NH._read_wol_devices(wol_path=wpath), [])

        cli = subprocess.run(
            [sys.executable, "-B", str(HELPER_PATH), "snapshot"],
            capture_output=True, text=True, timeout=15, check=True,
        )
        self.assertTrue(json.loads(cli.stdout.strip())["ok"])

    def test_public_fallback_probes_require_explicit_opt_in(self) -> None:
        # When only a loopback DNS stub is configured, default probing must NOT contact 1.1.1.1 or 8.8.8.8.
        gw = {"ip": "10.0.0.1", "iface": "eth0"}
        default_targets = NH.build_probe_targets(gw, ["127.0.0.53"], [], [], allow_public_fallback=False)
        default_ips = [t[1] for t in default_targets]
        self.assertEqual(default_ips, ["10.0.0.1"])
        self.assertNotIn("1.1.1.1", default_ips)
        self.assertNotIn("8.8.8.8", default_ips)

        # Opting in explicitly enables Cloudflare and Google fallback targets only when no configured resolver exists.
        opt_in_targets = NH.build_probe_targets(gw, ["127.0.0.53"], [], [], allow_public_fallback=True)
        opt_in_ips = [t[1] for t in opt_in_targets]
        self.assertIn("1.1.1.1", opt_in_ips)
        self.assertIn("8.8.8.8", opt_in_ips)

        # When a non-loopback resolver is configured, public fallback is not added even if opted in.
        configured_targets = NH.build_probe_targets(gw, ["10.0.0.53"], [], [], allow_public_fallback=True)
        configured_ips = [t[1] for t in configured_targets]
        self.assertEqual(configured_ips, ["10.0.0.1", "10.0.0.53"])

    def test_hostname_resolvers_and_private_zt_token_storage(self) -> None:
        ssh_cfg = "Host pve-condo\n  HostName 10.243.223.105\nHost *\n  User yann\nHost hermes\n  HostName 10.0.0.30\n"
        self.assertEqual(NH.parse_ssh_config_hosts(ssh_cfg), {"10.243.223.105": "pve-condo", "10.0.0.30": "hermes"})

        avahi_out = "\n".join([
            "=;wlP4p1s0;IPv4;truenas;_ssh._tcp;local;truenas.local;10.243.232.9;22;",
            "=;wlP4p1s0;IPv4;junk;_hap._tcp;local;0238939C34110000.local;10.0.0.118;80;",
            "=;wlP4p1s0;IPv4;tv;_airplay._tcp;local;LGwebOSTV.local;10.0.0.244;7000;",
        ])
        self.assertEqual(NH.parse_avahi_browse_hosts(avahi_out), {"10.243.232.9": "truenas", "10.0.0.244": "LGwebOSTV"})

        ip_names, ip_nets, online = NH.parse_zt_central_members(
            [{"id": "a1b2c3d4e5f60708", "config": {"name": "homelab"}}],
            {"a1b2c3d4e5f60708": [
                {"name": "pve-home", "online": True, "config": {"authorized": True, "ipAssignments": ["10.243.104.185"]}},
                {"name": "laptop", "online": True, "config": {"authorized": True, "ipAssignments": ["10.243.219.151"]}},
                {"name": "unauth", "online": True, "config": {"authorized": False, "ipAssignments": ["10.243.99.99"]}},
            ]},
            {"10.243.219.151"},
        )
        self.assertEqual(ip_names["10.243.104.185"], "pve-home")
        self.assertEqual(ip_nets["10.243.104.185"], "homelab")
        self.assertEqual([m["name"] for m in online], ["pve-home"])

        with tempfile.TemporaryDirectory() as td:
            tpath = os.path.join(td, "zerotier.token")
            tok = "AbCdEfGhIjKlMnOpQrStUvWxYz012345"
            res = NH.cmd_save_zt_token(tok, token_path=tpath, verify=False)
            self.assertTrue(res["ok"])
            self.assertEqual(stat.S_IMODE(os.stat(tpath).st_mode), 0o600)
            self.assertEqual(NH._read_zt_token(tpath), tok)

            # Permissive legacy file is immediately tightened to 0600 AND refused for reuse
            os.chmod(tpath, 0o644)
            self.assertEqual(NH._read_zt_token(tpath), "")
            self.assertEqual(stat.S_IMODE(os.stat(tpath).st_mode), 0o600)

            # FIFO must never block reader (O_NONBLOCK)
            fifo = os.path.join(td, "tok.fifo")
            os.mkfifo(fifo, 0o600)
            self.assertEqual(NH._read_zt_token(fifo), "")

            clr = NH.cmd_clear_zt_token(tpath)
            self.assertTrue(clr["ok"])
            self.assertFalse(os.path.exists(tpath))

            # Unlink failure must report ok=False and never falsely claim removal
            ro_dir = os.path.join(td, "ro")
            os.makedirs(ro_dir, mode=0o700)
            ro_tok = os.path.join(ro_dir, "zerotier.token")
            self.assertTrue(NH.cmd_save_zt_token(tok, token_path=ro_tok, verify=False)["ok"])
            os.chmod(ro_tok, 0o400)
            os.chmod(ro_dir, 0o500)
            try:
                fail_clr = NH.cmd_clear_zt_token(ro_tok)
                self.assertFalse(fail_clr["ok"])
                self.assertTrue(fail_clr["ztTokenConfigured"])
                self.assertIn("Could not delete", fail_clr["error"])
            finally:
                os.chmod(ro_dir, 0o700)
                os.chmod(ro_tok, 0o600)

    def test_read_zt_clipboard_enforces_byte_cap_deadline_and_validation(self):
        # 1. Oversized clipboard offer rejected cleanly
        big = NH.cmd_read_zt_clipboard(
            argv_override=[sys.executable, "-c", "print('A' * 4000)"],
            timeout=1.5,
            max_bytes=256,
        )
        self.assertFalse(big["ok"])
        self.assertIn("size limit", big["error"].lower())

        # 2. Stalled clipboard offer times out within deadline
        stalled = NH.cmd_read_zt_clipboard(
            argv_override=[sys.executable, "-c", "import time; time.sleep(2)"],
            timeout=0.35,
            max_bytes=256,
        )
        self.assertFalse(stalled["ok"])
        self.assertIn("timed out", stalled["error"].lower())

        # 3. Non-token text rejected before reaching QML
        bad = NH.cmd_read_zt_clipboard(
            argv_override=[sys.executable, "-c", "print('not a token!')"],
            timeout=1.5,
            max_bytes=256,
        )
        self.assertFalse(bad["ok"])

        # 4. Valid ZeroTier token succeeds
        tok = "AbCdEfGhIjKlMnOpQrStUvWxYz012345"
        good = NH.cmd_read_zt_clipboard(
            argv_override=[sys.executable, "-c", f"print('{tok}')"],
            timeout=1.5,
            max_bytes=256,
        )
        self.assertTrue(good["ok"], good)
        self.assertEqual(good["token"], tok)


if __name__ == "__main__":
    unittest.main()
