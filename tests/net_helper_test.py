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

        # 5. Generalized bounded clipboard reader for ZeroTier Network ID and NetBird setup key
        good_nwid = NH.cmd_read_clipboard("zt-nwid", argv_override=[sys.executable, "-c", "print('8056C2E21C000001')"])
        self.assertTrue(good_nwid["ok"], good_nwid)
        self.assertEqual(good_nwid["value"], "8056c2e21c000001")
        bad_nwid = NH.cmd_read_clipboard("zt-nwid", argv_override=[sys.executable, "-c", "print('not-hex')"])
        self.assertFalse(bad_nwid["ok"])
        good_nbk = NH.cmd_read_clipboard("nb-key", argv_override=[sys.executable, "-c", "print('A1B2C3D4-E5F6-7890')"])
        self.assertTrue(good_nbk["ok"], good_nbk)

    def test_vpn_parsers_and_unprivileged_vpn_actions(self):
        # 1. ZeroTier network parser distinguishes OK vs ACCESS_DENIED
        zt_nets = NH.parse_zerotier_networks(json.dumps([
            {"id": "8056c2e21c000001", "name": "homelab", "status": "OK", "portDeviceName": "zt0", "assignedAddresses": ["10.243.1.2/16"]},
            {"id": "a84ac5c10a123456", "name": "office", "status": "ACCESS_DENIED", "portDeviceName": "zt1", "assignedAddresses": []},
        ]))
        self.assertEqual(len(zt_nets), 2)
        self.assertEqual(zt_nets[0]["authStatus"], "authorized")
        self.assertEqual(zt_nets[0]["authUrl"], "")
        self.assertEqual(zt_nets[1]["authStatus"], "unauthorized")
        self.assertEqual(zt_nets[1]["authUrl"], "https://my.zerotier.com/network/a84ac5c10a123456")

        # 2. ZeroTier join/leave validation, auth-token setup hint, and post-join authorization status
        bad_join = NH.cmd_vpn_join_zt(json.dumps({"networkId": "--flag"}), bin_path="/usr/bin/zerotier-cli")
        self.assertFalse(bad_join["ok"])

        def zt_runner_unauth(argv, timeout, max_bytes, merge_stderr, extra_env):
            if "join" in argv:
                return 0, "200 join OK"
            return 0, json.dumps([{"id": "a84ac5c10a123456", "name": "office", "status": "ACCESS_DENIED", "portDeviceName": "zt1", "assignedAddresses": []}])

        j_res = NH.cmd_vpn_join_zt(json.dumps({"networkId": "A84AC5C10A123456"}), bin_path="/usr/bin/zerotier-cli", runner=zt_runner_unauth)
        self.assertTrue(j_res["ok"], j_res)
        self.assertEqual(j_res["authStatus"], "unauthorized")
        self.assertEqual(j_res["authUrl"], "https://my.zerotier.com/network/a84ac5c10a123456")

        def zt_runner_no_tok(argv, timeout, max_bytes, merge_stderr, extra_env):
            return 1, "zerotier-cli: authtoken.secret not found or readable in /var/lib/zerotier-one (try again as root)"

        nt_res = NH.cmd_vpn_join_zt(json.dumps({"networkId": "8056c2e21c000001"}), bin_path="/usr/bin/zerotier-cli", runner=zt_runner_no_tok)
        self.assertFalse(nt_res["ok"])
        self.assertEqual(nt_res.get("needsSetup"), "zerotier")

        # 3. Tailscale NeedsLogin / NeedsMachineAuth parsing & Headscale HTTPS-only guard
        ts_login = NH.parse_tailscale_mesh(json.dumps({
            "BackendState": "NeedsLogin",
            "AuthURL": "https://login.tailscale.com/a/abc123",
            "Self": {"TailscaleIPs": []},
        }), set())
        assert ts_login is not None
        self.assertEqual(ts_login["authStatus"], "needs_login")
        self.assertEqual(ts_login["authUrl"], "https://login.tailscale.com/a/abc123")
        self.assertFalse(NH.cmd_vpn_ts_up(json.dumps({"loginServer": "http://insecure.local"}), bin_path="/usr/bin/tailscale")["ok"])

        # 4. NetBird setup key passed ONLY via NB_SETUP_KEY env, NEVER in argv!
        nb_calls = []

        def nb_runner(argv, timeout, max_bytes, merge_stderr, extra_env):
            nb_calls.append((argv, extra_env))
            if "up" in argv:
                return 0, "Please authenticate at https://app.netbird.io/login?code=XYZ"
            return 0, json.dumps({"netbirdIp": "", "management": {"connected": False, "error": "needs login"}})

        nb_res = NH.cmd_vpn_nb_up(
            json.dumps({"setupKey": "SECRET-SETUP-KEY-12345", "managementUrl": "https://mgmt.example.com"}),
            bin_path="/usr/bin/netbird",
            runner=nb_runner,
        )
        self.assertTrue(nb_res["ok"], nb_res)
        self.assertEqual(nb_res["authStatus"], "needs_login")
        self.assertEqual(nb_res["authUrl"], "https://app.netbird.io/login?code=XYZ")
        self.assertNotIn("SECRET-SETUP-KEY-12345", " ".join(nb_calls[0][0]))
        self.assertEqual(nb_calls[0][1]["NB_SETUP_KEY"], "SECRET-SETUP-KEY-12345")

        # 5. WireGuard NetworkManager parser & strict wireguard-only UUID guard (never toggles Wi-Fi!)
        nm_out = "\n".join([
            "Home\\:WG:11111111-2222-3333-4444-555555555555:wireguard:activated:wg0",
            "CorpWiFi:aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee:802-11-wireless:activated:wlan0",
        ])
        wg_profs = NH.parse_nm_wireguard_profiles(nm_out)
        self.assertEqual(len(wg_profs), 1)
        self.assertEqual(wg_profs[0]["name"], "Home:WG")
        self.assertTrue(wg_profs[0]["active"])

        nm_calls = []

        def nm_runner(argv, timeout, max_bytes, merge_stderr, extra_env):
            nm_calls.append(argv)
            if "show" in argv:
                return 0, nm_out
            return 0, "Connection successfully activated"

        # Attempting to disconnect Wi-Fi UUID via WireGuard endpoint MUST BE REFUSED!
        wifi_refused = NH.cmd_vpn_wg_down(
            json.dumps({"uuid": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"}),
            bin_path="/usr/bin/nmcli",
            runner=nm_runner,
        )
        self.assertFalse(wifi_refused["ok"])
        self.assertEqual(len(nm_calls), 1)  # only `show`, NEVER `down`!

        wg_ok = NH.cmd_vpn_wg_down(
            json.dumps({"uuid": "11111111-2222-3333-4444-555555555555"}),
            bin_path="/usr/bin/nmcli",
            runner=nm_runner,
        )
        self.assertTrue(wg_ok["ok"], wg_ok)
        self.assertEqual(nm_calls[-1][-2:], ["uuid", "11111111-2222-3333-4444-555555555555"])


if __name__ == "__main__":
    unittest.main()
