import base64
import gettext
import http.server
import json
from datetime import datetime
import os
import ssl
import sys
import subprocess
import tempfile
import threading
import unittest
import urllib.parse
from pathlib import Path
from unittest import mock

from authswitch import core, discovery, dockerhub, guestaccounts, guestfiles, leaks, mcp, rootshell, sshaccess, synology, update
from authswitch.__main__ import main

TOKEN = "root@pam!automation"
SECRET = "0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f0"


class AccountTest(unittest.TestCase):
    """Accounts with the keyring and the server replaced by fakes."""

    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.keyring = {}
        patches = [
            mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": self.dir.name, "XDG_CACHE_HOME": self.dir.name}),
            mock.patch.object(core, "store_secret", lambda host, token, secret: self.keyring.__setitem__((host, token), secret)),
            mock.patch.object(core, "lookup_secret", lambda host, token: self.keyring.get((host, token), "")),
            mock.patch.object(core, "clear_secret", lambda host, token: self.keyring.pop((host, token), None)),
            mock.patch.object(core, "validate", return_value=core.Profile(valid=True, version="8.2.4")),
            mock.patch.object(leaks, "gather", return_value=leaks.Context()),
        ]
        for patcher in patches:
            patcher.start()
            self.addCleanup(patcher.stop)
        self.account = core.add_account("https://PVE.example.com:8006/#v1", TOKEN, f" {SECRET} ")

    def test_add_account(self):
        self.assertEqual(self.account, core.Account("pve.example.com:8006", TOKEN, True))
        self.assertEqual(core.list_accounts(), [self.account])
        self.assertEqual(self.keyring, {("pve.example.com:8006", TOKEN): SECRET})

    def test_bad_token_id_is_refused(self):
        for token_id in ("root@pam", "root!x", "root@pam!", "root@pam!1x"):
            with self.assertRaises(core.AuthError, msg=token_id):
                core.add_account("pve.example.com", token_id, SECRET)

    def test_rejected_token_is_not_stored(self):
        with mock.patch.object(core, "validate", return_value=core.Profile(valid=False)):
            with self.assertRaises(core.AuthError):
                core.add_account("pve.example.com", "ops@pve!ci", "bad")
        self.assertNotIn("bad", self.keyring.values())

    def test_new_secret_keeps_the_active_account(self):
        other = core.add_account("pve.example.com:8006", "ops@pve!ci", "first")
        self.assertTrue(other.active)
        core.switch_account(TOKEN, "pve.example.com:8006")
        again = core.add_account("pve.example.com:8006", "ops@pve!ci", "second")
        self.assertFalse(again.active)
        self.assertEqual([a.token_id for a in core.list_accounts() if a.active], [TOKEN])
        self.assertEqual(self.keyring[("pve.example.com:8006", "ops@pve!ci")], "second")

    def test_last_known_expiry_explains_a_rejected_token(self):
        with mock.patch.object(core, "validate", return_value=core.Profile(valid=True, expires=1_700_000_000)):
            core.fetch_profile(self.account)
        with mock.patch.object(core, "validate", return_value=core.Profile(valid=False)):
            profile = core.fetch_profile(self.account)
        self.assertEqual((profile.valid, profile.expires), (False, 1_700_000_000))
        self.assertEqual(core.expiry_info(profile.expires)["state"], "expired")
        described = core.describe_accounts()[0]
        self.assertEqual((described["expiry"], described["expires"]), ("expired", "2023-11-14T22:13:20Z"))
        core.remove_account(self.account)
        self.assertIsNone(core.stored_expiry(self.account.host, TOKEN))

    def test_mcp_notices_expiring_tokens(self):
        accounts = [
            {"host": "pve.example.com", "token_id": TOKEN, "expiry": "expiring", "expires": "2030-01-02T00:00:00Z", "expires_in_days": 3},
            {"host": "pve.example.com", "token_id": "ops@pve!ci", "expiry": "expired", "expires": "2020-01-02T00:00:00Z", "expires_in_days": 0},
            {"host": "pve.example.com", "token_id": "ops@pve!x", "expiry": "never", "expires": None, "expires_in_days": None},
        ]
        found = mcp.expiry_notices(accounts)
        self.assertEqual(len(found), 2)
        self.assertIn("2030-01-02", found[0])
        self.assertIn("2020-01-02", found[1])

    def test_secret_is_not_written_to_disk(self):
        for path in Path(self.dir.name).rglob("*"):
            if path.is_file():
                self.assertNotIn(SECRET, path.read_text())
        self.assertEqual(core.accounts_file().stat().st_mode & 0o777, 0o600)
        self.assertNotIn(SECRET, json.dumps(core.describe_accounts(check=False)))

    def test_switch_and_remove(self):
        core.add_account("pve.example.com", "ops@pve!ci", "1" * 36)
        self.assertEqual([a.token_id for a in core.list_accounts() if a.active], ["ops@pve!ci"])
        self.assertEqual(core.switch_account("root@pam")["token_id"], TOKEN)
        self.assertEqual([a.token_id for a in core.list_accounts() if a.active], [TOKEN])
        core.remove_account(core.find_account(TOKEN))
        self.assertEqual([(a.token_id, a.active) for a in core.list_accounts()], [("ops@pve!ci", True)])
        core.remove_account(core.find_account("ops@pve!ci"))
        self.assertEqual(core.list_accounts(), [])
        self.assertEqual(self.keyring, {})

    def test_api_uses_the_active_account(self):
        with mock.patch.object(core, "request", return_value=[{"node": "pve"}]) as request:
            self.assertEqual(core.api("GET", "/nodes"), [{"node": "pve"}])
        request.assert_called_once_with("pve.example.com:8006", TOKEN, SECRET, "GET", "/nodes", None)

    def test_environment_for_tools(self):
        env = core.environment()
        self.assertEqual(env["PROXMOX_VE_API_TOKEN"], f"{TOKEN}={SECRET}")
        self.assertEqual(env["PM_API_URL"], "https://pve.example.com:8006/api2/json")
        self.assertEqual((env["PROXMOX_USER"], env["PROXMOX_TOKEN_ID"]), ("root@pam", "automation"))

    def test_token_permissions(self):
        core.add_account("pve.example.com", "ops@pve!ci", "1" * 36)
        manager = core.find_account(TOKEN)
        acl = [
            {"type": "token", "ugid": "ops@pve!ci", "path": "/", "roleid": "PVEVMUser"},
            {"type": "token", "ugid": "ops@pve!ci", "path": "/vms/100", "roleid": "PVEVMAdmin"},
            {"type": "user", "ugid": "ops@pve", "path": "/", "roleid": "PVEAuditor"},
        ]
        with mock.patch.object(core, "request", side_effect=[{"privsep": 1}, acl]) as request:
            self.assertEqual(core.token_permissions(manager.host, "ops@pve!ci", manager), {"privsep": True, "roles": {"PVEVMUser"}})
        self.assertEqual(request.call_args_list[0].args[4], "/access/users/ops@pve/token/ci")
        with mock.patch.object(core, "request") as request:
            core.set_token_roles(manager.host, "ops@pve!ci", {"PVEUserAdmin"}, {"PVEVMUser"}, manager)
        grant, revoke = (call.args[5] for call in request.call_args_list)
        self.assertEqual(grant, {"path": "/", "roles": "PVEUserAdmin", "tokens": "ops@pve!ci", "propagate": True})
        self.assertEqual(revoke["roles"], "PVEVMUser")
        self.assertTrue(revoke["delete"])
        self.assertTrue(all(call.args[1] == TOKEN for call in request.call_args_list))

    def test_resources_and_denied_access(self):
        manager = core.find_account(TOKEN)
        resources = [
            {"type": "qemu", "vmid": 101, "name": "web", "node": "pve"},
            {"type": "lxc", "vmid": 200, "name": "dns", "node": "pve"},
            {"type": "storage", "storage": "local", "node": "pve"},
            {"type": "storage", "storage": "local", "node": "pve2"},
            {"type": "node", "node": "pve"},
            {"type": "sdn", "sdn": "localnetwork"},
        ]
        with mock.patch.object(core, "request", return_value=resources):
            listed = core.list_resources(manager.host, manager)
        self.assertEqual([r["path"] for r in listed], ["/vms/101", "/vms/200", "/storage/local", "/nodes/pve"])
        self.assertEqual(listed[0]["label"], "101 · web")
        acl = [
            {"type": "token", "ugid": "ops@pve!ci", "path": "/vms/101", "roleid": "NoAccess"},
            {"type": "token", "ugid": "ops@pve!ci", "path": "/", "roleid": "PVEVMAdmin"},
            {"type": "token", "ugid": "other@pve!x", "path": "/vms/200", "roleid": "NoAccess"},
        ]
        with mock.patch.object(core, "request", return_value=acl):
            self.assertEqual(core.denied_paths(manager.host, "ops@pve!ci", manager), {"/vms/101"})
        with mock.patch.object(core, "request") as request:
            core.set_denied(manager.host, "ops@pve!ci", "/vms/101", True, manager)
            core.set_denied(manager.host, "ops@pve!ci", "/vms/101", False, manager)
        deny, allow = (call.args[5] for call in request.call_args_list)
        self.assertEqual(deny, {"path": "/vms/101", "roles": "NoAccess", "tokens": "ops@pve!ci", "propagate": True})
        self.assertTrue(allow["delete"])
        self.assertEqual(core.managers_for(manager.host, TOKEN), [manager])

    def test_subscription_and_repositories(self):
        manager = core.find_account(TOKEN)
        enterprise_on = {
            "files": [
                {"path": "/etc/apt/sources.list.d/pve-enterprise.sources", "repositories": [
                    {"Enabled": 1, "URIs": ["https://enterprise.proxmox.com/debian/pve"], "Components": ["pve-enterprise"]}]},
                {"path": "/etc/apt/sources.list.d/ceph.sources", "repositories": [
                    {"Enabled": 1, "URIs": ["https://enterprise.proxmox.com/debian/ceph-squid"], "Components": ["enterprise"]}]},
            ],
            "standard-repos": [
                {"handle": "enterprise", "status": 1}, {"handle": "no-subscription"},
                {"handle": "ceph-squid-enterprise", "status": 1}, {"handle": "ceph-squid-no-subscription"},
            ],
        }
        switched = {"files": [], "standard-repos": [{"handle": "no-subscription", "status": 1}]}
        calls = []

        def fake(host, token, secret, method, path, params=None, fingerprint=None):
            calls.append((method, path, params))
            if path == "/nodes":
                return [{"node": "pve", "status": "online"}]
            if path.endswith("/subscription"):
                return {"status": "notfound"}
            if path.endswith("/apt/repositories") and method == "GET":
                return switched if any(c[0] == "POST" for c in calls) else enterprise_on

        with mock.patch.object(core, "request", side_effect=fake):
            self.assertEqual(core.inspect_server(manager.host, manager)["state"], core.NEEDS_SETUP)
            self.assertEqual(core.stored_repository(manager.host), core.NEEDS_SETUP)
            changes = core.use_no_subscription_repository(manager.host, manager)
        writes = [(m, p["handle"] if "handle" in p else (p["path"], p["index"], p["enabled"])) for m, _path, p in calls if m != "GET"]
        self.assertEqual(writes, [
            ("PUT", "ceph-squid-no-subscription"),
            ("PUT", "no-subscription"),
            ("POST", ("/etc/apt/sources.list.d/pve-enterprise.sources", 0, False)),
            ("POST", ("/etc/apt/sources.list.d/ceph.sources", 0, False)),
        ])
        self.assertEqual(len(changes), 4)
        self.assertEqual(core.stored_repository(manager.host), core.NO_SUBSCRIPTION)

    def test_notice_fix_command_is_self_contained(self):
        import base64

        encoded = core.notice_fix_command().split()[1]
        self.assertEqual(base64.b64decode(encoded).decode(), core.NOTICE_FIX_SCRIPT)
        self.assertIn("99-pve-subscription-notice", core.NOTICE_FIX_SCRIPT)
        self.assertIn(r"/\1false/", core.NOTICE_FIX_SCRIPT)
        self.assertIn(r"(void\(\{ \/\/)+(Ext\.Msg\.show)/\2/g", core.NOTICE_FIX_SCRIPT)
        self.assertIn("systemd-run --quiet --on-active=3", core.NOTICE_FIX_SCRIPT)

    def test_web_language(self):
        manager = core.find_account(TOKEN)
        with mock.patch.object(core, "request", return_value={"language": "de", "keyboard": "de"}):
            self.assertEqual(core.get_web_language(manager.host, manager), "de")
        with mock.patch.object(core, "request") as request:
            core.set_web_language(manager.host, "fr", manager)
            core.set_web_language(manager.host, "", manager)
        self.assertEqual([c.args[3:6] for c in request.call_args_list], [
            ("PUT", "/cluster/options", {"language": "fr"}),
            ("PUT", "/cluster/options", {"delete": "language"}),
        ])
        self.assertIn("de", [code for code, _name in core.WEB_LANGUAGES])

    def test_node_updates(self):
        manager = core.find_account(TOKEN)
        upid = "UPID:pve:0000:0000:0000:aptupdate::root@pam!automation:"
        answers = {
            ("GET", "/cluster/status"): [{"type": "cluster"}, {"type": "node", "name": "pve", "local": 1}],
            ("GET", "/nodes"): [{"node": "pve", "status": "online"}, {"node": "pve2", "status": "offline"}],
            ("POST", "/nodes/pve/apt/update"): upid,
            ("GET", "/nodes/pve/status"): {"pveversion": "pve-manager/8.2.4/faa83925c9641325"},
            ("GET", "/nodes/pve/apt/update"): [{"Package": "pve-manager"}, {"Package": "libc6"}],
            ("GET", "/nodes/pve/apt/versions"): [],
        }

        def fake(host, token, secret, method, path, params=None, fingerprint=None):
            if "/tasks/" in path:
                return {"status": "stopped", "exitstatus": "OK"}
            return answers[(method, path)]

        with mock.patch.object(core, "request", side_effect=fake):
            nodes = core.node_updates(manager.host, manager, refresh=True)
        self.assertEqual(nodes, [{"node": "pve", "version": "8.2.4", "updates": 2, "packages": ["libc6", "pve-manager"], "local": True, "reboot": False}])
        self.assertEqual(core.major_upgrade_guide("8.2.4"), "https://pve.proxmox.com/wiki/Upgrade_from_8_to_9")
        self.assertIn("console=upgrade", core.upgrade_console_url(manager.host, "pve"))

    def test_reboot(self):
        manager = core.find_account(TOKEN)
        answers = {
            "/nodes/pve/qemu": [{"vmid": 101, "name": "web", "status": "running"}, {"vmid": 102, "status": "stopped"}],
            "/nodes/pve/lxc": [{"vmid": 200, "name": "dns", "status": "running"}],
            "/nodes/pve/qemu/101/config": {"onboot": 1},
            "/nodes/pve/lxc/200/config": {},
        }
        with mock.patch.object(core, "request", side_effect=lambda h, t, s, m, path, *a, **k: answers[path]):
            self.assertEqual(core.running_guests(manager.host, "pve", manager), [
                {"vmid": 101, "name": "web", "kind": "qemu", "onboot": True},
                {"vmid": 200, "name": "dns", "kind": "lxc", "onboot": False},
            ])
        with mock.patch.object(core, "request") as request:
            core.reboot_node(manager.host, "pve", manager)
        self.assertEqual(request.call_args.args[3:6], ("POST", "/nodes/pve/status", {"command": "reboot"}))
        states = [None, core.AuthError("down"), core.AuthError("down"), {"version": "9"}]

        def answer(*_args, **_kwargs):
            state = states.pop(0)
            if isinstance(state, Exception):
                raise state
            return state

        with mock.patch.object(core, "request", side_effect=answer), mock.patch("time.sleep"):
            self.assertTrue(core.wait_until_back(manager.host, manager))

    def test_pending_reboot_from_installed_kernels(self):
        status = {"current-kernel": {"release": "7.0.14-24-pve"}}
        versions = [
            {"Package": "proxmox-kernel-7.0.14-26-pve-signed", "CurrentState": "Installed"},
            {"Package": "proxmox-kernel-7.0.14-24-pve-signed", "CurrentState": "Installed"},
            {"Package": "proxmox-kernel-7.0", "CurrentState": "Installed"},
            {"Package": "proxmox-kernel-helper", "CurrentState": "Installed"},
        ]
        self.assertTrue(core.newer_kernel_installed(status, versions))
        self.assertFalse(core.newer_kernel_installed({"current-kernel": {"release": "7.0.14-26-pve"}}, versions))
        self.assertFalse(core.newer_kernel_installed({}, versions))
        old = [{"Package": "pve-kernel-6.8.12-4-pve", "CurrentState": "Installed"}]
        self.assertTrue(core.newer_kernel_installed({"current-kernel": {"release": "6.8.12-1-pve"}}, old))

    def test_upgrade_over_ssh_reports_a_needed_reboot(self):
        output = "Reading package lists...\npve-manager/8.4.1/2a5fa54a8503f96d (running kernel: 6.8.12-9-pve)\nAUTH-SWITCH-REBOOT\n"
        with mock.patch.object(core, "run_as_root", return_value=output) as run:
            self.assertEqual(core.upgrade_via_ssh("pve.example.com:8006"), {"reboot": True, "version": "pve-manager/8.4.1/2a5fa54a8503f96d (running kernel: 6.8.12-9-pve)"})
        self.assertIn("dist-upgrade", run.call_args.args[1])

    def test_local_blocks_are_enforced_for_the_mcp_server(self):
        account = core.find_account(TOKEN)
        core.set_access(account.host, TOKEN, "/vms/101", True, account, privsep=False, server_denied=set())
        core.set_access(account.host, TOKEN, "/storage/backup", True, account, privsep=False, server_denied=set())
        self.assertEqual(core.local_blocks(account.host, TOKEN), {"/vms/101", "/storage/backup"})
        resources = [{"vmid": 100, "type": "qemu"}, {"vmid": 101, "type": "qemu"}, {"storage": "backup", "type": "storage"}]
        with mock.patch.object(core, "request", return_value=resources) as request:
            self.assertEqual(core.api("GET", "/cluster/resources"), [{"vmid": 100, "type": "qemu"}])
            for path, params in (
                ("/nodes/pve/qemu/101/status/start", None),
                ("/nodes/pve/lxc/101/config", None),
                ("/nodes/pve/vzdump", {"vmid": "100,101"}),
                ("/nodes/pve/storage/backup/content", None),
                ("/nodes/pve/qemu/100/clone", {"newid": 101}),
            ):
                with self.assertRaises(core.AuthError, msg=path):
                    core.api("POST", path, params)
            core.api("POST", "/nodes/pve/qemu/100/status/start")
        self.assertEqual(request.call_count, 2)
        core.set_access(account.host, TOKEN, "/vms/101", False, account, privsep=False, server_denied=set())
        self.assertEqual(core.local_blocks(account.host, TOKEN), {"/storage/backup"})

    def test_server_blocks_are_adopted(self):
        account = core.find_account(TOKEN)
        core.adopt_server_blocks(account.host, TOKEN, {"/vms/100"})
        self.assertEqual(core.local_blocks(account.host, TOKEN), {"/vms/100"})
        with mock.patch.object(core, "request") as request:
            core.set_access(account.host, TOKEN, "/vms/100", False, account, privsep=False, server_denied={"/vms/100"})
        self.assertTrue(request.call_args.args[5]["delete"])
        self.assertEqual(core.local_blocks(account.host, TOKEN), set())

    def test_a_token_can_lift_its_own_block(self):
        account = core.find_account(TOKEN)
        calls = []

        def fake(host, token, secret, method, path, params=None, fingerprint=None):
            calls.append((method, path, dict(params or {})))
            privsep = [c[2]["privsep"] for c in calls if "privsep" in c[2]]
            if path == "/access/acl" and params.get("delete") and (not privsep or privsep[-1]):
                raise core.AuthError("HTTP 403 Permission check failed (/vms/101, Permissions.Modify|VM.Allocate)")

        with mock.patch.object(core, "request", side_effect=fake):
            core.set_access(account.host, TOKEN, "/vms/101", False, account, privsep=True, server_denied={"/vms/101"})
        steps = [(m, p, c.get("privsep", c.get("delete"))) for m, p, c in calls]
        self.assertEqual(steps, [
            ("PUT", "/access/acl", True),
            ("PUT", "/access/users/root@pam/token/automation", False),
            ("PUT", "/access/acl", True),
            ("PUT", "/access/users/root@pam/token/automation", True),
        ])

    def test_enforce_on_server_checks_the_role_first(self):
        account = core.find_account(TOKEN)
        with mock.patch.object(core, "request", return_value=[]) as request:
            with self.assertRaises(core.AuthError):
                core.enable_server_blocking(account.host, TOKEN, account)
        self.assertFalse(any("privsep" in (c.args[5] or {}) for c in request.call_args_list if len(c.args) > 5))

    def test_mcp_tools(self):
        names = [tool["name"] for tool in mcp.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})["result"]["tools"]]
        self.assertEqual(
            names,
            ["list_proxmox_accounts", "switch_proxmox_account", "proxmox_api_get", "proxmox_api_write", "list_synology_accounts",
             "switch_synology_account", "synology_api_get", "synology_api_write", "list_dockerhub_accounts", "check_for_leaks"],
        )
        with mock.patch.object(core, "request", return_value={"ok": 1}) as request:
            call = {"name": "proxmox_api_write", "arguments": {"method": "POST", "path": "/nodes/pve/qemu/100/status/start"}}
            result = mcp.handle({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": call})["result"]
            self.assertFalse(result.get("isError"))
            call = {"name": "proxmox_api_write", "arguments": {"method": "GET", "path": "/nodes"}}
            result = mcp.handle({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": call})["result"]
            self.assertTrue(result["isError"])
        request.assert_called_once()

    def test_mcp_survives_an_unexpected_error(self):
        call = {"name": "check_for_leaks", "arguments": {"text": "x"}}
        with mock.patch.object(mcp, "_call_tool", side_effect=UnicodeDecodeError("utf-8", b"\xdf", 0, 1, "invalid")):
            result = mcp.handle({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": call})["result"]
        self.assertTrue(result["isError"])
        self.assertIn("UnicodeDecodeError", result["content"][0]["text"])

    def test_mcp_write_refuses_secrets(self):
        context = leaks.Context(tokens={SECRET: "root"})
        with mock.patch.object(leaks, "gather", return_value=context), mock.patch.object(core, "request") as request:
            call = {"name": "proxmox_api_write", "arguments": {"method": "PUT", "path": "/x", "params": {"notes": SECRET}}}
            result = mcp.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": call})["result"]
        self.assertTrue(result["isError"])
        request.assert_not_called()


class InputTest(unittest.TestCase):
    def test_normalize_host(self):
        self.assertEqual(core.normalize_host(" https://PVE.lan:8006/#v1:0 "), "pve.lan:8006")
        self.assertEqual(core.normalize_host("10.0.0.5"), "10.0.0.5:8006")
        self.assertEqual(core.normalize_host("[fd00::5]"), "[fd00::5]:8006")
        self.assertEqual(core.split_host("[fd00::5]:8006"), ("fd00::5", 8006))
        self.assertEqual(core.normalize_host("  "), "")
        # Like a browser: https:// without a port is 443 (a reverse proxy); a bare name is 8006.
        self.assertEqual(core.normalize_host("https://pve.example.com/"), "pve.example.com:443")
        self.assertEqual(core.normalize_host("pve.example.com"), "pve.example.com:8006")
        self.assertEqual(core.normalize_host("https://[fd00::5]"), "[fd00::5]:443")
        self.assertTrue(core.has_port("https://pve:443/x"))
        self.assertFalse(core.has_port("[fd00::5]"))

    def test_a_name_without_port_finds_a_server_on_443(self):
        account = core.Account("pve.example.com:443", TOKEN, True)
        self.assertTrue(core._on_host(account, "pve.example.com"))
        self.assertTrue(core._on_host(account, "https://pve.example.com"))
        self.assertFalse(core._on_host(account, "pve.example.com:8006"))

    def test_paths_cannot_leave_the_api_or_fetch_credentials(self):
        for method, path in (
            ("GET", "nodes"),
            ("GET", "//evil.example/x"),
            ("GET", "/../../x"),
            ("GET", "/nodes /x"),
            ("POST", "/access/ticket"),
            ("POST", "/access/users/root@pam/token/new"),
            ("POST", "/access/users/root@pam/token"),
            ("POST", "/nodes/pve/qemu/100/vncproxy"),
            ("POST", "/nodes/pve/termproxy"),
            ("PATCH", "/nodes"),
        ):
            with self.assertRaises(core.AuthError, msg=path):
                core.request("127.0.0.1:1", TOKEN, SECRET, method, path)

    def test_token_settings_may_be_read(self):
        with mock.patch.object(core, "_Connection") as connection:
            connection.return_value.getresponse.return_value = mock.Mock(status=200, read=lambda: b'{"data": {"privsep": 1}}')
            self.assertEqual(core.request("h:1", TOKEN, SECRET, "GET", "/access/users/root@pam/token/x"), {"privsep": 1})

    def test_token_without_rights_is_recognised(self):
        answers = {"/version": {"version": "8.2.4"}, "/access/permissions": {}}
        with mock.patch.object(core, "request", side_effect=lambda h, t, s, m, path, *a, **k: answers.get(path)):
            profile = core.validate("pve.example.com:8006", TOKEN, SECRET)
        self.assertEqual((profile.valid, profile.has_rights), (True, False))
        answers["/access/permissions"] = {"/": {"Sys.Audit": 1}}
        with mock.patch.object(core, "request", side_effect=lambda h, t, s, m, path, *a, **k: answers.get(path)):
            self.assertTrue(core.validate("pve.example.com:8006", TOKEN, SECRET).has_rights)

    def test_expiry_is_the_earlier_of_token_and_user(self):
        user, name = TOKEN.split("!")
        token_path, user_path = f"/access/users/{user}/token/{name}", f"/access/users/{user}"
        answers = {"/version": {"version": "8.2.4"}, "/access/permissions": {"/": {}}}
        for token_expire, user_expire, expected in ((0, 0, 0), (2000, 0, 2000), (0, 1500, 1500), (2000, 1500, 1500)):
            answers.update({token_path: {"expire": token_expire}, user_path: {"expire": user_expire}})
            with mock.patch.object(core, "request", side_effect=lambda h, t, s, m, path, *a, **k: answers.get(path)):
                self.assertEqual(core.validate("pve.example.com:8006", TOKEN, SECRET).expires, expected)

        def refuse(h, t, s, m, path, *a, **k):
            if path == user_path:
                raise core.AuthError("HTTP 403 Forbidden")
            return answers.get(path)

        with mock.patch.object(core, "request", side_effect=refuse):
            self.assertIsNone(core.validate("pve.example.com:8006", TOKEN, SECRET).expires)

    def test_privilege_separation_is_read_with_the_token(self):
        user, name = TOKEN.split("!")
        answers = {"/version": {"version": "8.2.4"}, "/access/permissions": {"/": {}}, f"/access/users/{user}": {"expire": 0}}
        for privsep, expected in (("1", True), (0, False), (None, None)):
            answers[f"/access/users/{user}/token/{name}"] = {"privsep": privsep, "expire": 0}
            with mock.patch.object(core, "request", side_effect=lambda h, t, s, m, path, *a, **k: answers.get(path)):
                self.assertEqual(core.validate("pve.example.com:8006", TOKEN, SECRET).privsep, expected)

    def test_expiry_info(self):
        # Local noon, so whole days never cross midnight and the result does not depend on the time zone.
        now = datetime(2027, 1, 15, 12).timestamp()
        day = 86400
        self.assertEqual(core.expiry_info(None, now)["state"], "unknown")
        self.assertEqual(core.expiry_info(0, now), {"state": "never", "date": None, "days": None})
        self.assertEqual(core.expiry_info(now + 30 * day, now)["state"], "valid")
        self.assertEqual(core.expiry_info(now + 30 * day, now)["days"], 30)
        self.assertEqual(core.expiry_info(now + 3 * day + 5, now)["state"], "expiring")
        self.assertEqual(core.expiry_info(now + 5 * day - 60, now)["days"], 5)
        self.assertEqual(core.expiry_info(now + 3600, now)["days"], 0)
        self.assertEqual(core.expiry_info(now - 1, now)["state"], "expired")
        self.assertEqual(core.expiry_info(1_800_000_000, 0)["date"], "2027-01-15T08:00:00Z")

    def test_form_encoding(self):
        self.assertEqual(core._encode({"onboot": True, "memory": 2048, "skip": None}), "onboot=1&memory=2048")
        # e.g. the "command" of /agent/exec, which the API expects as a repeated field
        self.assertEqual(
            core._encode({"command": ["cmd.exe", "/c", "ver"], "input-data": "x"}),
            "command=cmd.exe&command=%2Fc&command=ver&input-data=x",
        )


class NoticeTest(unittest.TestCase):
    PAGE = '<script type="text/javascript" src="/proxmoxlib.js?ver=v5.2.10-t1"></script>'
    SHOWN = "!res ||\n    res.data.status.toLowerCase() !== 'active'\n) {\n    Ext.Msg.show({\n title: gettext('No valid sub"

    def status(self, source):
        with mock.patch.object(core, "_public_get", side_effect=lambda host, path: self.PAGE if path == "/" else source):
            return core.notice_status("pve.example.com:8006")

    def test_notice_states(self):
        self.assertEqual(self.status(self.SHOWN), core.NOTICE_SHOWN)
        self.assertEqual(self.status(self.SHOWN.replace("Ext.Msg.show", "void({ //void({ //Ext.Msg.show")), core.NOTICE_BROKEN)
        self.assertEqual(self.status(self.SHOWN.replace("res.data.status.toLowerCase() !== 'active'", "false")), core.NOTICE_REMOVED)
        self.assertEqual(self.status("nothing"), core.NOTICE_UNKNOWN)


class _FakeSocket:
    """Plays the server side of the console websocket."""

    def __init__(self, replies):
        self.inbox = b"".join(self.frame(reply) for reply in replies)
        self.sent = []

    @staticmethod
    def frame(payload):
        return bytes([0x82, len(payload)]) + payload if len(payload) < 126 else bytes([0x82, 126]) + len(payload).to_bytes(2, "big") + payload

    def recv(self, count):
        chunk, self.inbox = self.inbox[:count], self.inbox[count:]
        return chunk

    def sendall(self, data):
        opcode, payload = rootshell._read_frame(_FakeSocket.reader(data))
        self.sent.append(payload)

    @staticmethod
    def reader(data):
        class Reader:
            buffer = data

            def recv(self, count):
                chunk, Reader.buffer = Reader.buffer[:count], Reader.buffer[count:]
                return chunk

        return Reader()

    def settimeout(self, _value):
        pass

    def close(self):
        pass


class RootShellTest(unittest.TestCase):
    def test_two_factor_needs_a_code(self):
        answers = [{"NeedTFA": 1, "ticket": "PVE:partial"}, {"ticket": "PVE:full", "CSRFPreventionToken": "csrf", "username": "root@pam"}]
        with mock.patch.object(rootshell, "_post", side_effect=lambda *a, **k: answers.pop(0)) as post:
            with self.assertRaises(rootshell.TwoFactorRequired):
                rootshell.sign_in("h:8006", "root@pam", "pw")
        answers[:0] = [{"NeedTFA": 1, "ticket": "PVE:partial"}]
        with mock.patch.object(rootshell, "_post", side_effect=lambda *a, **k: answers.pop(0)) as post:
            session = rootshell.sign_in("h:8006", "root@pam", "pw", "123456")
        self.assertEqual(session["ticket"], "PVE:full")
        self.assertEqual(post.call_args.args[2], {"username": "root@pam", "tfa-challenge": "PVE:partial", "password": "totp:123456"})

    def test_script_runs_in_the_console(self):
        sock = _FakeSocket([b"OK", b"echo ...base64 -d | sh; echo AUTH-SWITCH-EXIT:$?\r\n", b"auth-switch: subscription notice removed on pve\r\nAUTH-SWITCH-EXIT:0\r\n"])
        proxy = {"port": 5900, "ticket": "PVEVNC:abc", "user": "root@pam"}
        with mock.patch.object(rootshell, "_post", return_value=proxy), mock.patch.object(rootshell, "_open_websocket", return_value=sock) as ws:
            status, output = rootshell.run_script("h:8006", "pve", {"ticket": "T", "csrf": "C"}, "echo hi\n")
        self.assertEqual(status, 0)
        self.assertIn("notice removed on pve", output)
        self.assertIn("vncticket=PVEVNC%3Aabc", ws.call_args.args[1])
        self.assertEqual(sock.sent[0], b"root@pam:PVEVNC:abc\n")
        line = sock.sent[2].split(b":", 2)[2]
        encoded = line.split()[1]
        import base64
        self.assertEqual(base64.b64decode(encoded), b"echo hi\n")
        self.assertEqual(sock.sent[-1], b"0:5:exit\n")

    def test_closed_console_counts_as_done_when_the_notice_is_gone(self):
        session = {"ticket": "T", "csrf": "C"}
        with mock.patch.object(rootshell, "sign_in", return_value=session), \
                mock.patch.object(rootshell, "run_script", side_effect=rootshell.ConsoleClosed("closed")), \
                mock.patch.object(rootshell.time, "sleep"), \
                mock.patch.object(core, "notice_status", side_effect=[core.NOTICE_BROKEN, core.NOTICE_REMOVED]):
            self.assertEqual(rootshell.remove_notice("h:8006", "pve", "root@pam", "pw"), "")
        self.assertEqual(session, {})
        with mock.patch.object(rootshell, "sign_in", return_value={}), \
                mock.patch.object(rootshell, "run_script", side_effect=rootshell.ConsoleClosed("closed")), \
                mock.patch.object(rootshell.time, "sleep"), \
                mock.patch.object(core, "notice_status", return_value=core.NOTICE_SHOWN):
            with self.assertRaises(rootshell.ConsoleClosed):
                rootshell.remove_notice("h:8006", "pve", "root@pam", "pw")

    def test_frames_are_masked_and_readable(self):
        frame = rootshell._frame(b"x" * 300)
        self.assertTrue(frame[1] & 0x80)
        self.assertEqual(rootshell._read_frame(_FakeSocket.reader(frame)), (0x2, b"x" * 300))


class SshAccessTest(unittest.TestCase):
    """Runs against a temporary home folder; the real ~/.ssh is never touched."""

    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.home = Path(self.dir.name)
        (self.home / ".ssh").mkdir(mode=0o700)
        (self.home / ".ssh" / "config").write_text("Host other\n    HostName other.example.com\n")
        self.keys, self.secrets = {}, {}
        patches = [
            mock.patch.dict(os.environ, {"HOME": self.dir.name, "XDG_CONFIG_HOME": self.dir.name}),
            mock.patch.object(core, "store_secret", lambda h, t, s: self.secrets.__setitem__((h, t), s)),
            mock.patch.object(core, "lookup_secret", lambda h, t: self.secrets.get((h, t), "")),
            mock.patch.object(core, "validate", return_value=core.Profile(valid=True)),
            mock.patch.object(sshaccess, "_store_key", lambda h, k: self.keys.__setitem__(h, k)),
            mock.patch.object(sshaccess, "_lookup_key", lambda h: self.keys.get(h, "")),
            mock.patch.object(sshaccess, "_clear_key", lambda h: self.keys.pop(h, None)),
            mock.patch.object(rootshell, "sign_in", return_value={"ticket": "T", "csrf": "C"}),
        ]
        for patcher in patches:
            patcher.start()
            self.addCleanup(patcher.stop)
        self.host = core.add_account("pve.example.com", TOKEN, SECRET).host

    def test_set_up_switch_and_remove(self):
        output = "HOSTKEY ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleHostKey\nHOSTKEY ssh-rsa AAAAB3NzaC1yc2EAAAADAQABExample\n"
        with mock.patch.object(rootshell, "run_script", return_value=(0, output)) as run:
            sshaccess.set_up(self.host, "pve", "pve", "pw")
        script = run.call_args.args[3]
        public = sshaccess._state(self.host)["public"]
        self.assertIn(public, script)
        self.assertTrue(public.startswith("ssh-ed25519 ") and public.endswith("auth-switch@pve.example.com:8006"))
        self.assertIn("BEGIN OPENSSH PRIVATE KEY", self.keys[self.host])
        key_file = sshaccess._key_file(self.host)
        self.assertEqual(key_file.stat().st_mode & 0o777, 0o600)
        config = (self.home / ".ssh" / "config").read_text()
        self.assertTrue(config.startswith(f"Include {sshaccess._include_file()}"))
        self.assertIn("Host other", config)
        include = sshaccess._include_file().read_text()
        self.assertIn("Host pve\n    HostName pve.example.com\n    User root", include)
        known = (self.home / ".ssh" / "known_hosts").read_text()
        self.assertIn("pve.example.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleHostKey", known)
        self.assertEqual(sshaccess.status(self.host), {"set_up": True, "enabled": True, "alias": "pve"})

        sshaccess.disable(self.host)
        self.assertFalse(key_file.exists())
        self.assertNotIn("Host pve", sshaccess._include_file().read_text())
        self.assertIn(self.host, self.keys)
        sshaccess.enable(self.host)
        self.assertTrue(key_file.exists())
        self.assertEqual((self.home / ".ssh" / "config").read_text().count("Include"), 1)

        with mock.patch.object(sshaccess.subprocess, "run") as ssh:
            sshaccess.remove(self.host)
        self.assertIn(public.split()[1], ssh.call_args.kwargs["input"])
        self.assertFalse(key_file.exists())
        self.assertNotIn(self.host, self.keys)
        self.assertEqual(sshaccess.status(self.host), {"set_up": False, "enabled": False, "alias": ""})

    def test_app_uses_the_key_while_access_is_on(self):
        output = "HOSTKEY ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleHostKey\n"
        plain = core.ssh_command(self.host)
        self.assertNotIn("-i", plain)
        with mock.patch.object(rootshell, "run_script", return_value=(0, output)):
            sshaccess.set_up(self.host, "pve", "pve", "pw")
        command = core.ssh_command(self.host)
        self.assertEqual(command[-1], "root@pve.example.com")
        self.assertIn(str(sshaccess._key_file(self.host)), command)
        self.assertIn("IdentitiesOnly=yes", command)
        with mock.patch.object(core.subprocess, "run", return_value=mock.Mock(returncode=0, stdout="done", stderr="")) as run:
            core.run_as_root(self.host, "echo hi\n", 60)
        self.assertIn(str(sshaccess._key_file(self.host)), run.call_args.args[0])
        sshaccess.disable(self.host)
        self.assertNotIn("-i", core.ssh_command(self.host))

    def test_failed_install_leaves_nothing_behind(self):
        with mock.patch.object(rootshell, "run_script", return_value=(1, "permission denied")):
            with self.assertRaises(core.AuthError):
                sshaccess.set_up(self.host, "pve", "pve", "pw")
        self.assertEqual(self.keys, {})
        self.assertFalse(sshaccess._own_dir().exists())


class ClaudeIntegrationTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.root = Path(self.dir.name)
        patches = [
            mock.patch.dict(os.environ, {"CLAUDE_CONFIG_DIR": self.dir.name, "XDG_CONFIG_HOME": self.dir.name}),
            mock.patch.object(core, "claude_cli", return_value=None),
            mock.patch.object(core, "mcp_command", return_value=["/usr/bin/auth-switch-mcp"]),
        ]
        for patcher in patches:
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_nothing_installed(self):
        self.assertEqual(core.claude_targets(), [])

    def test_register_in_code_and_desktop(self):
        (self.root / ".claude.json").write_text(json.dumps({"numStartups": 3, "mcpServers": {"other": {"command": "x"}}}))
        (self.root / ".claude.json").chmod(0o600)
        (self.root / "Claude").mkdir()
        desktop = self.root / "Claude" / "claude_desktop_config.json"
        desktop.write_text(json.dumps({"preferences": {"a": 1}, "mcpServers": {"blender": {"command": "b"}}}))
        self.assertEqual(core.claude_targets(), ["code", "desktop"])
        self.assertFalse(core.claude_registered())
        core.claude_register()
        code = json.loads((self.root / ".claude.json").read_text())
        self.assertEqual(code["numStartups"], 3)
        self.assertEqual(code["mcpServers"]["auth-switch"]["command"], "/usr/bin/auth-switch-mcp")
        self.assertIn("other", code["mcpServers"])
        self.assertEqual((self.root / ".claude.json").stat().st_mode & 0o777, 0o600)
        settings = json.loads(desktop.read_text())
        self.assertEqual(settings["mcpServers"]["auth-switch"], {"command": "/usr/bin/auth-switch-mcp", "args": []})
        self.assertEqual(settings["preferences"], {"a": 1})
        self.assertTrue(core.claude_registered())
        core.claude_unregister()
        self.assertNotIn("auth-switch", json.loads(desktop.read_text())["mcpServers"])
        self.assertNotIn("auth-switch", json.loads((self.root / ".claude.json").read_text())["mcpServers"])
        self.assertFalse(core.claude_registered())

    def test_integration_lines_are_exempt_from_restricted_terms(self):
        context = leaks.Context()
        rules = {"terms": ["Acme"], "allow": ["Acme Tools", ".acme.json"]}
        leaks._restricted_settings(context, {"restricted": rules})
        self.assertEqual(leaks.scan_text('title=_("Acme Tools integration")', "t", context), [])
        self.assertEqual(leaks.scan_text("Path.home() / '.acme.json'", "t", context), [])
        attribution = leaks.scan_text("Co-Authored-By: Acme Tools <x@y.invalid>", "t", context)
        self.assertEqual([f.kind for f in attribution], ["restricted-attribution"])
        self.assertEqual([f.kind for f in leaks.scan_text("asked acme about it", "t", context)], ["restricted-term"])


class GuestAccountTest(unittest.TestCase):
    def setUp(self):
        # Compare against the English source texts whatever the locale of the machine running the tests.
        patcher = mock.patch.object(guestaccounts, "_", lambda text: text)
        patcher.start()
        self.addCleanup(patcher.stop)

    def guest(self, kind="qemu"):
        return guestaccounts.Guest("pve.example.com:8006", "pve", kind, 100, core.Account("pve.example.com:8006", TOKEN, True))

    def test_windows_users(self):
        guest = self.guest()
        answer = json.dumps([{"Name": "dana", "FullName": "Dana", "Sid": "S-1"}, {"Name": "ops", "FullName": None, "Sid": "S-2"}])
        with mock.patch.object(guest, "system", return_value=guestaccounts.WINDOWS), mock.patch.object(guest, "run", return_value=(0, answer)):
            self.assertEqual(guest.users(), [{"name": "dana", "fullname": "Dana"}, {"name": "ops", "fullname": ""}])

    def test_linux_users(self):
        guest = self.guest()
        passwd = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1::/usr/sbin:/usr/sbin/nologin\ndana:x:1000:1000:Dana D,,,:/home/dana:/bin/bash\nsvc:x:1001:1001::/srv:/bin/false\n"
        with mock.patch.object(guest, "system", return_value=guestaccounts.LINUX), mock.patch.object(guest, "run", return_value=(0, passwd)):
            self.assertEqual([u["name"] for u in guest.users()], ["root", "dana"])

    def test_password_never_on_a_command_line(self):
        guest = self.guest("qemu")
        with mock.patch.object(guest, "_api") as api:
            guest.set_password("dana", "s3cret pass")
        api.assert_called_once_with("POST", "/agent/set-user-password", {"username": "dana", "password": "s3cret pass"})
        container = self.guest("lxc")
        with mock.patch.object(container, "run", return_value=(0, "")) as run:
            container.set_password("dana", "s3cret pass")
        self.assertEqual(run.call_args.args[0], ["chpasswd"])
        self.assertEqual(run.call_args.kwargs["stdin"], "dana:s3cret pass\n")
        with self.assertRaises(core.AuthError):
            guest.set_password("dana; rm -rf /", "x")

    def test_rename_checks_names_and_builds_scripts(self):
        guest = self.guest()
        for bad in ("", "1abc", "with space", "a" * 21, "x'y"):
            with self.assertRaises(core.AuthError, msg=bad):
                guest.rename("dana", bad, preview=True)
        script = guestaccounts.windows_rename_script("dana", "erin", preview=True)
        self.assertIn("$old = 'dana'; $new = 'erin'; $preview = $true", script)
        self.assertIn("ProfileImagePath", script)
        linux = guestaccounts.linux_rename_script("dana", "erin", preview=False)
        self.assertIn("old='dana'; new='erin'; preview=0", linux)
        self.assertEqual(subprocess.run(["sh", "-n"], input=linux, text=True).returncode, 0)
        with mock.patch.object(guest, "system", return_value=guestaccounts.LINUX), mock.patch.object(guest, "run", return_value=(0, "ACCOUNT\tdana\terin\nnoise\n")) as run:
            self.assertEqual(guest.rename("dana", "erin", preview=True), "Account: dana → erin")
        self.assertEqual(run.call_args.args[0], ["sh", "-s"])

    def test_failed_rename_shows_only_the_error(self):
        guest = self.guest()
        output = "ACCOUNT\tdana\terin\nGROUP\tdana\terin\nERROR\tsignedin\tdana\n"
        with mock.patch.object(guest, "system", return_value=guestaccounts.LINUX), mock.patch.object(guest, "run", return_value=(3, output)):
            with self.assertRaises(core.AuthError) as caught:
                guest.rename("dana", "erin", preview=False)
        self.assertEqual(str(caught.exception), "dana is signed in. Sign the account out first, then rename it.")

    def test_windows_rename_matches_paths_without_drive(self):
        script = guestaccounts.windows_rename_script("dana", "erin", preview=False)
        self.assertIn("Split-Path $profile -NoQualifier", script)
        self.assertIn("[regex]::Escape($from) + '(?![A-Za-z0-9._-])'", script)
        self.assertIn("Find-SystemKeys $fromPath", script)
        self.assertIn("Stop-Service WSearch -Force", script)

    def test_only_open_sessions_block_a_linux_rename(self):
        script = guestaccounts.linux_rename_script("dana", "erin", preview=False)
        self.assertIn("loginctl show-user \"$old\" -p State --value", script)
        self.assertIn("active|online) signedin=1", script)
        self.assertIn("printf 'STOPPED\\n'", script)

    def test_report_is_translated_from_tags(self):
        text = guestaccounts.describe("ACCOUNT\tdana\terin\r\nHIVE\tNTUSER.DAT\t74\nLEFTCOUNT\t1\nLEFT\tHKLM\\X\n")
        self.assertEqual(text.splitlines(), ["Account: dana → erin", "Paths in NTUSER.DAT: 74", "Places still naming the old name: 1", "  HKLM\\X"])
        self.assertEqual(guestaccounts.describe("ERROR\tsignedin\tdana\n"), "dana is signed in. Sign the account out first, then rename it.")

    def test_computer_name_follows_vm_name(self):
        cases = {
            ("windows-dev-prod-1", guestaccounts.WINDOWS): "windows-dev-prod-1",
            ("web.lab", guestaccounts.WINDOWS): "web",
            ("web.lab", guestaccounts.LINUX): "web.lab",
            ("123", guestaccounts.LINUX): "",
            ("a_b", guestaccounts.LINUX): "",
            ("-web", guestaccounts.LINUX): "",
            ("x" * 64, guestaccounts.WINDOWS): "",
        }
        for (vm, system), expected in cases.items():
            self.assertEqual(guestaccounts.computer_name_for(vm, system), expected, msg=(vm, system))

    def test_reads_current_and_pending_windows_name(self):
        guest = self.guest()
        output = "#< CLIXML noise\r\nNAME\tDESKTOP-1\twin-dev\r\n"
        with mock.patch.object(guest, "_api", return_value={"name": "win-dev"}), \
                mock.patch.object(guest, "system", return_value=guestaccounts.WINDOWS), \
                mock.patch.object(guest, "run", return_value=(0, output)):
            info = guest.computer_name()
        self.assertEqual(info, {"system": "windows", "vm": "win-dev", "current": "DESKTOP-1", "pending": "win-dev", "target": "win-dev"})
        self.assertIsNone(self.guest("lxc").computer_name())

    def test_sets_computer_name(self):
        guest = self.guest()
        with mock.patch.object(guest, "system", return_value=guestaccounts.LINUX), mock.patch.object(guest, "run", return_value=(0, "")) as run:
            self.assertFalse(guest.set_computer_name("web-1"))
        self.assertEqual(run.call_args.args[0], ["sh", "-s"])
        self.assertIn("new='web-1'", run.call_args.kwargs["stdin"])
        self.assertEqual(subprocess.run(["sh", "-n"], input=run.call_args.kwargs["stdin"], text=True).returncode, 0)
        with mock.patch.object(guest, "system", return_value=guestaccounts.WINDOWS), mock.patch.object(guest, "run", return_value=(0, "")):
            self.assertTrue(guest.set_computer_name("web-1"))
        self.assertIn("Rename-Computer -NewName 'web-1'", guestaccounts.windows_computer_name_script("web-1"))
        for bad in ("", "x'y", "a b", "web;reboot"):
            with self.assertRaises(core.AuthError, msg=bad):
                guest.set_computer_name(bad)

    def test_containers_need_ssh(self):
        container = self.guest("lxc")
        with mock.patch.object(sshaccess, "status", return_value={"enabled": False}):
            with self.assertRaises(core.AuthError):
                container.run(["true"])


class GuestPowerAndFilesTest(unittest.TestCase):
    def setUp(self):
        patcher = mock.patch.object(guestaccounts, "_", lambda text: text)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.vm = guestaccounts.Guest("pve.example.com:8006", "pve", "qemu", 100, core.Account("pve.example.com:8006", TOKEN, True))

    def test_power_waits_for_the_task(self):
        answers = iter([{"status": "running"}, {"status": "stopped", "exitstatus": "OK"}])
        with mock.patch.object(self.vm, "_api", return_value="UPID:1") as api, \
                mock.patch.object(core, "_active_secret", return_value="s"), \
                mock.patch.object(core, "request", side_effect=lambda *a, **k: next(answers)), \
                mock.patch.object(guestaccounts.time, "sleep"):
            self.vm.power("shutdown")
        api.assert_called_once_with("POST", "/status/shutdown", {"timeout": 180})
        with self.assertRaises(ValueError):
            self.vm.power("destroy")

    def test_power_reports_a_failed_task(self):
        with mock.patch.object(self.vm, "_api", return_value="UPID:1"), \
                mock.patch.object(core, "_active_secret", return_value="s"), \
                mock.patch.object(core, "request", return_value={"status": "stopped", "exitstatus": "VM quit/powerdown failed"}):
            with self.assertRaises(core.AuthError):
                self.vm.power("reboot")

    def test_upload_to_a_vm_writes_parts_below_the_limit_and_joins_them(self):
        with tempfile.TemporaryDirectory() as folder:
            local = os.path.join(folder, "data.bin")
            with open(local, "wb") as handle:
                handle.write(os.urandom(guestfiles.WRITE_CHUNK * 2 + 10))
            writes, steps = [], []
            with mock.patch.object(self.vm, "system", return_value=guestaccounts.LINUX), \
                    mock.patch.object(self.vm, "execute", return_value=(0, "", "")) as execute, \
                    mock.patch.object(self.vm, "_api", side_effect=lambda method, path, params=None: writes.append(params)):
                target = guestfiles.upload(self.vm, guestfiles.Path(local), "/home/dana/Downloads", lambda done, total: steps.append(done))
        self.assertEqual(target, "/home/dana/Downloads/data.bin")
        self.assertEqual(len(writes), 3)
        self.assertTrue(all(len(w["content"]) <= 61440 and w["encode"] == 0 for w in writes))
        self.assertEqual(steps[-1], guestfiles.WRITE_CHUNK * 2 + 10)
        join = execute.call_args_list[-1]
        self.assertEqual(join.args[0][-2:], ["/home/dana/Downloads/data.bin", str(guestfiles.WRITE_CHUNK * 2 + 10)])
        self.assertEqual(join.kwargs["retries"], guestfiles.RETRIES)

    def test_download_from_a_vm_reads_base64_parts(self):
        data = os.urandom(1000)
        answers = iter([(0, "1000\n", ""), (0, guestfiles.base64.b64encode(data).decode(), "")])
        with tempfile.TemporaryDirectory() as folder:
            local = guestfiles.Path(folder) / "back.bin"
            with mock.patch.object(self.vm, "system", return_value=guestaccounts.LINUX), \
                    mock.patch.object(self.vm, "execute", side_effect=lambda *a, **k: next(answers)):
                guestfiles.download(self.vm, "/etc/hostname", local, lambda done, total: None)
            self.assertEqual(local.read_bytes(), data)

    def test_container_commands_are_quoted_for_the_remote_shell(self):
        container = guestaccounts.Guest("pve.example.com:8006", "pve", "lxc", 200, core.Account("pve.example.com:8006", TOKEN, True))
        with mock.patch.object(sshaccess, "status", return_value={"enabled": True}), \
                mock.patch.object(core, "ssh_command", return_value=["ssh", "root@pve"]):
            command = guestfiles._container_command(container, ["cat", "/home/dana/my file"])
        self.assertEqual(command[-1], "pct exec 200 -- cat '/home/dana/my file'")

    def test_windows_paths_are_quoted_for_powershell(self):
        self.assertEqual(guestfiles._ps_quote("C:\\Users\\o'brien"), "'C:\\Users\\o''brien'")


class DiscoveryTest(unittest.TestCase):
    def test_check_tries_443_after_8006(self):
        answers = {8006: (discovery.DOWN, None), 443: (discovery.PROXMOX, "pve")}
        with mock.patch.object(discovery, "_ask", side_effect=lambda address, port, timeout: answers[port]) as ask:
            self.assertEqual(discovery.check("pve.example.com"),
                             {"host": "pve.example.com:443", "state": "proxmox", "name": "pve", "tried": [443]})
            self.assertEqual(discovery.check("pve.example.com:8006")["tried"], [8006])
            self.assertEqual(discovery.check("https://pve.example.com")["host"], "pve.example.com:443")
        self.assertEqual([c.args[1] for c in ask.call_args_list], [8006, 443, 8006, 443])

    def test_check_names_every_port_it_tried(self):
        with mock.patch.object(discovery, "_ask", return_value=(discovery.DOWN, None)):
            self.assertEqual(discovery.check("pve.example.com")["tried"], [8006, 443])

    def test_check_reports_another_web_server(self):
        with mock.patch.object(discovery, "_ask", return_value=(discovery.OTHER, None)):
            self.assertEqual(discovery.check("example.com")["state"], "other")

    def test_local_networks(self):
        interfaces = [
            {"ifname": "lo", "addr_info": [{"local": "127.0.0.1", "prefixlen": 8}]},
            {"ifname": "wlan0", "addr_info": [{"local": "192.168.178.22", "prefixlen": 24}]},
            {"ifname": "eth1", "addr_info": [{"local": "10.20.30.40", "prefixlen": 16}]},
            {"ifname": "docker0", "addr_info": [{"local": "172.17.0.1", "prefixlen": 16}]},
            {"ifname": "eth2", "addr_info": [{"local": "81.2.69.5", "prefixlen": 24}]},
        ]
        with mock.patch.object(discovery.subprocess, "run", return_value=mock.Mock(stdout=json.dumps(interfaces))):
            networks = [str(n) for n in discovery.local_networks()]
        self.assertEqual(networks, ["192.168.178.0/24", "10.20.30.0/24"])

    def test_discover_keeps_only_proxmox(self):
        import ipaddress

        names = {"192.168.1.10": "pve", "192.168.1.11": "pve2"}
        with mock.patch.object(discovery, "probe", side_effect=lambda address, *_args, **_kwargs: names.get(address)):
            found = discovery.discover([ipaddress.ip_network("192.168.1.0/28")])
        self.assertEqual(found, [
            {"host": "192.168.1.10:8006", "address": "192.168.1.10", "name": "pve"},
            {"host": "192.168.1.11:8006", "address": "192.168.1.11", "name": "pve2"},
        ])


class _Handler(http.server.BaseHTTPRequestHandler):
    seen: list = []

    def do_GET(self):
        _Handler.seen.append(self.headers.get("Authorization"))
        body = json.dumps({"data": {"version": "8.2.4"}}).encode()
        if self.path == "/":
            body = b"<html><head><title>pve-lab - Proxmox Virtual Environment</title></head></html>"
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args):
        pass


class _DsmHandler(http.server.BaseHTTPRequestHandler):
    """Just enough of the DSM Web API: sign-in with and without a second factor, sessions, a few calls."""

    PASSWORD = "nas-secret-42"
    sessions = {"sid-1"}
    calls: list = []

    def answer(self, payload):
        body = json.dumps(payload).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        body = b"<html><head><title>nas&nbsp;-&nbsp;Synology&nbsp;DiskStation</title></head></html>"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        fields = dict(urllib.parse.parse_qsl(self.rfile.read(length).decode()))
        _DsmHandler.calls.append(fields)
        api, method = fields.get("api"), fields.get("method")
        if api == "SYNO.API.Info":
            return self.answer({"success": True, "data": {"SYNO.API.Auth": {"maxVersion": 7, "path": "entry.cgi"}}})
        if api == "SYNO.API.Auth" and method == "login":
            if fields.get("session") not in (None, "webui"):
                # DSM checks the permission for an application of that name.
                return self.answer({"success": False, "error": {"code": 402}})
            if fields.get("passwd") != self.PASSWORD:
                return self.answer({"success": False, "error": {"code": 400}})
            if fields.get("account") == "two-step":
                if fields.get("otp_code") == "123456":
                    return self.answer({"success": True, "data": {"sid": "sid-1", "synotoken": "tok-1", "device_id": "device-1"}})
                if fields.get("device_id") != "device-1":
                    return self.answer({"success": False, "error": {"code": 403}})
            return self.answer({"success": True, "data": {"sid": "sid-1", "synotoken": "tok-1"}})
        if api == "SYNO.API.Auth":
            return self.answer({"success": True})
        if fields.get("_sid") not in self.sessions:
            return self.answer({"success": False, "error": {"code": 119}})
        if api == "SYNO.DSM.Info":
            if self.headers.get("X-SYNO-TOKEN") != "tok-1":
                # Like DSM 7.4: a session with a SynoToken is answered only together with the token.
                return self.answer({"success": False, "error": {"code": 105}})
            return self.answer({"success": True, "data": {"model": "DS920+", "version_string": "DSM 7.2.2-72806"}})
        if api == "SYNO.Core.System":
            return self.answer({"success": True, "data": {"hostname": "nas", "params": fields.get("additional"),
                                                          "token": self.headers.get("X-SYNO-TOKEN")}})
        return self.answer({"success": False, "error": {"code": 102}})

    def log_message(self, *_args):
        pass


@unittest.skipUnless(subprocess.run(["which", "openssl"], capture_output=True).returncode == 0, "needs openssl")
class SynologyTest(unittest.TestCase):
    """Synology DSM accounts against a stand-in DSM with a self-signed certificate, as DSM ships it."""

    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.TemporaryDirectory()
        key, cert = Path(cls.dir.name, "key.pem"), Path(cls.dir.name, "cert.pem")
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=localhost",
             "-keyout", key, "-out", cert],
            check=True, capture_output=True,
        )
        cls.server = http.server.HTTPServer(("127.0.0.1", 0), _DsmHandler)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        cls.server.socket = context.wrap_socket(cls.server.socket, server_side=True)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.host = f"127.0.0.1:{cls.server.server_address[1]}"
        cls.pin = core.server_fingerprint(cls.host)

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.dir.cleanup()

    def setUp(self):
        _DsmHandler.calls.clear()
        self.home = tempfile.TemporaryDirectory()
        self.addCleanup(self.home.cleanup)
        self.keyring = {}
        for patcher in (
            mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": self.home.name, "XDG_CACHE_HOME": self.home.name}),
            mock.patch.object(core, "store_secret", lambda host, name, secret: self.keyring.__setitem__((host, name), secret)),
            mock.patch.object(core, "lookup_secret", lambda host, name: self.keyring.get((host, name), "")),
            mock.patch.object(core, "clear_secret", lambda host, name: self.keyring.pop((host, name), None)),
            mock.patch.object(synology, "_", lambda text: text),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)
        synology._sessions.clear()
        synology._versions.clear()

    def test_a_bare_name_means_the_dsm_port(self):
        self.assertEqual(core.normalize_host("nas.example.com", synology.DEFAULT_PORT), "nas.example.com:5001")
        self.assertEqual(core.normalize_host("https://nas.example.com", synology.DEFAULT_PORT), "nas.example.com:443")

    def test_add_reads_model_and_version_and_keeps_the_password_in_the_keyring(self):
        account = synology.add_account(self.host, "dana", _DsmHandler.PASSWORD, fingerprint=self.pin)
        self.assertEqual((account.kind, account.token_id, account.active), (core.SYNOLOGY, "dana", True))
        self.assertEqual(self.keyring[(self.host, "dana")], _DsmHandler.PASSWORD)
        profile = core.fetch_profile(core.list_accounts(core.SYNOLOGY)[0])
        self.assertEqual((profile.valid, profile.version, profile.detail), (True, "7.2.2-72806", "DS920+"))
        self.assertEqual(core.list_accounts(core.PROXMOX), [])
        # Every session is closed again after the check.
        self.assertIn("logout", [call["method"] for call in _DsmHandler.calls])

    def test_a_wrong_password_is_rejected(self):
        with self.assertRaises(core.AuthError):
            synology.add_account(self.host, "dana", "wrong", fingerprint=self.pin)
        self.assertEqual(self.keyring, {})

    def test_second_factor_once_then_the_device_token(self):
        with self.assertRaises(synology.OtpRequired):
            synology.add_account(self.host, "two-step", _DsmHandler.PASSWORD, fingerprint=self.pin)
        synology.add_account(self.host, "two-step", _DsmHandler.PASSWORD, otp="123456", fingerprint=self.pin)
        self.assertEqual(self.keyring[(self.host, "two-step#device")], "device-1")
        self.assertTrue(core.fetch_profile(core.list_accounts()[0]).valid)
        core.remove_account(core.list_accounts()[0])
        self.assertEqual(self.keyring, {})

    def test_calls_open_a_new_session_when_dsm_ended_the_old_one(self):
        account = synology.add_account(self.host, "dana", _DsmHandler.PASSWORD, fingerprint=self.pin)
        synology._sessions[(self.host, "dana")] = {"sid": "ended", "token": ""}
        data = synology.call(account, "SYNO.Core.System", "info", 1, {"additional": ["cpu"]})
        self.assertEqual(data, {"hostname": "nas", "params": '["cpu"]', "token": "tok-1"})
        self.assertEqual(synology._sessions[(self.host, "dana")]["sid"], "sid-1")
        self.assertTrue(all(call.get("version") == "7" for call in _DsmHandler.calls if call.get("api") == "SYNO.API.Auth"))

    def test_credentials_are_out_of_reach(self):
        account = synology.add_account(self.host, "dana", _DsmHandler.PASSWORD, fingerprint=self.pin)
        for api in ("SYNO.API.Auth", "SYNO.API.Auth.Key", "SYNO.Core.OTP", "SYNO.Core.User.PasswordConfirm"):
            with self.assertRaises(core.AuthError, msg=api):
                synology.call(account, api, "get", 1)
        self.assertTrue(synology.is_read("list") and synology.is_read("getinfo") and not synology.is_read("delete"))

    def test_exec_hands_over_a_session_and_signs_it_out(self):
        synology.add_account(self.host, "dana", _DsmHandler.PASSWORD, fingerprint=self.pin)
        script = "import json, os; print(json.dumps({k: v for k, v in os.environ.items() if k.startswith('SYNOLOGY_')}))"
        with mock.patch.object(synology.subprocess, "run", wraps=synology.subprocess.run) as run, \
                mock.patch.object(core, "pinned_fingerprint", return_value=self.pin):
            self.assertEqual(synology.run([sys.executable, "-c", script]), 0)
            seen = run.call_args.kwargs["env"]
            self.assertEqual(seen["SYNOLOGY_SID"], "sid-1")
            self.assertEqual(seen["SYNOLOGY_SYNOTOKEN"], "tok-1")
            self.assertEqual(seen["SYNOLOGY_HOST"], f"https://{self.host}")
            self.assertEqual(seen["SYNOLOGY_FINGERPRINT"], self.pin)
            self.assertNotIn("SYNOLOGY_PASSWORD", seen)
            self.assertEqual(_DsmHandler.calls[-1]["method"], "logout")
            synology.run([sys.executable, "-c", "pass"], with_password=True)
            self.assertEqual(run.call_args.kwargs["env"]["SYNOLOGY_PASSWORD"], _DsmHandler.PASSWORD)
        self.assertEqual(synology.run([sys.executable, "-c", "raise SystemExit(3)"]), 3)
        self.assertEqual(_DsmHandler.calls[-1]["method"], "logout")

    def test_mcp_tools_for_dsm(self):
        synology.add_account(self.host, "dana", _DsmHandler.PASSWORD, fingerprint=self.pin)
        def call(name, arguments):
            return mcp.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": arguments}})["result"]
        listed = json.loads(call("list_synology_accounts", {})["content"][0]["text"])
        self.assertEqual(listed["accounts"][0]["user"], "dana")
        self.assertNotIn(_DsmHandler.PASSWORD, json.dumps(listed))
        read = call("synology_api_get", {"api": "SYNO.Core.System", "method": "info", "version": 1})
        self.assertIn("hostname", read["content"][0]["text"])
        refused = call("synology_api_get", {"api": "SYNO.Core.System", "method": "reboot", "version": 1})
        self.assertTrue(refused["isError"])
        proxmox = json.loads(call("list_proxmox_accounts", {})["content"][0]["text"])
        self.assertEqual(proxmox["accounts"], [])

    def test_a_changed_sign_in_title_is_recognised_through_the_api(self):
        pages = {"/": b"HTTP/1.1 200 OK\r\n\r\n<html><title>Our NAS</title></html>",
                 discovery._DSM_API: b'HTTP/1.1 200 OK\r\n\r\n{"data":{"SYNO.API.Auth":{"maxVersion":7}},"success":true}'}
        with mock.patch.object(discovery, "_fetch", side_effect=lambda address, port, path, timeout, until=None: pages[path]):
            self.assertEqual(discovery._ask("nas", 5001, 1), (discovery.SYNOLOGY_FOUND, "Our NAS"))
        pages[discovery._DSM_API] = b"HTTP/1.1 404 Not Found\r\n\r\n"
        with mock.patch.object(discovery, "_fetch", side_effect=lambda address, port, path, timeout, until=None: pages[path]):
            self.assertEqual(discovery._ask("web", 443, 1), (discovery.OTHER, None))

    def test_check_recognises_dsm(self):
        address, port = self.host.split(":")
        self.assertEqual(discovery.check(self.host, kind=core.SYNOLOGY)["state"], discovery.SYNOLOGY_FOUND)
        self.assertEqual(discovery.check(self.host, kind=core.SYNOLOGY)["name"], "nas")


@unittest.skipUnless(subprocess.run(["which", "openssl"], capture_output=True).returncode == 0, "needs openssl")
class DockerHubTest(unittest.TestCase):
    """Docker Hub accounts with the keyring and the sign-in service replaced by fakes."""

    HUB_TOKEN = "dckr_pat_" + "Abc123_-" * 4

    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.keyring, self.requests = {}, []
        self.status, self.body, self.hub = 200, None, None
        self.act_like({"pull"})
        test = self

        class Connection:
            def __init__(self, host, **_kwargs):
                self.host = host

            def request(self, method, target, body=None, headers=None):
                test.requests.append((self.host, method, target, dict(headers or {}), body))

            def getresponse(self):
                if test.hub:
                    scope = urllib.parse.parse_qs(urllib.parse.urlsplit(test.requests[-1][2]).query)["scope"][0]
                    _kind, name, actions = scope.split(":")
                    test.status, test.body = test.hub(name, set(actions.split(",")))
                return mock.Mock(status=test.status, reason="x", read=lambda _size: test.body)

            def close(self):
                pass

        patches = [
            mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": self.dir.name, "XDG_CACHE_HOME": self.dir.name,
                                         "XDG_RUNTIME_DIR": self.dir.name}),
            mock.patch.object(core, "store_secret", lambda host, token, secret: self.keyring.__setitem__((host, token), secret)),
            mock.patch.object(core, "lookup_secret", lambda host, token: self.keyring.get((host, token), "")),
            mock.patch.object(core, "clear_secret", lambda host, token: self.keyring.pop((host, token), None)),
            mock.patch.object(dockerhub.http.client, "HTTPSConnection", Connection),
        ]
        for patcher in patches:
            patcher.start()
            self.addCleanup(patcher.stop)

    def act_like(self, rights, details="access token has insufficient scopes", status=401):
        """Answer like Docker Hub: a token that lacks one of the rights asked for is refused as a whole."""

        def hub(name, wanted):
            if not wanted <= rights:
                return status, json.dumps({"details": details}).encode()
            return 200, self.token_answer([{"type": "repository", "name": name, "actions": sorted(wanted)}])

        self.hub = hub

    @staticmethod
    def token_answer(access):
        payload = base64.urlsafe_b64encode(json.dumps({"access": access}).encode()).decode().rstrip("=")
        return json.dumps({"token": f"h.{payload}.s"}).encode()

    def answer(self, access):
        self.hub = None
        self.status = 200
        self.body = self.token_answer(access)

    def grant(self, *actions, name="dana/bot", kind="repository"):
        self.answer([{"type": kind, "name": name, "actions": list(actions)}] if actions else [])

    def add(self, **changes):
        fields = {"user": "dana", "token": self.HUB_TOKEN, "image": "dana/bot", **changes}
        return dockerhub.add_account(**fields)

    def test_a_token_that_only_pulls_is_accepted(self):
        account = self.add(user=" Dana ", image="docker.io/dana/bot")
        self.assertEqual(account, core.Account("docker.io:443", "dana", True, core.DOCKERHUB))
        self.assertEqual(core.list_accounts(), [account])
        self.assertEqual(core.fetch_profile(account).valid, True)
        self.assertEqual(dockerhub.accounts_file().stat().st_mode & 0o777, 0o600)

    def test_the_permission_levels_of_docker_hub(self):
        self.act_like({"pull"})
        self.add()
        self.assertEqual([urllib.parse.unquote(r[2]).rsplit(":", 1)[1] for r in self.requests], ["pull", "pull,push", "push", "delete"])
        for rights in ({"pull", "push"}, {"pull", "push", "delete"}, {"pull", "delete"}, {"push"}, {"delete"}, set()):
            self.act_like(rights)
            with self.assertRaises(core.AuthError, msg=rights):
                self.add()
        for rights in ({"pull", "push"}, {"pull", "push", "delete"}, {"pull", "delete"}):
            self.act_like(rights)
            with self.assertRaises(dockerhub.TooManyRights, msg=rights):
                self.add()

    def test_each_forbidden_right_is_found_on_its_own(self):
        # A service that only reveals one right for exactly one of the questions.
        for question, right in (("pull,push", "push"), ("push", "push"), ("delete", "delete")):
            def hub(name, wanted, question=question, right=right):
                if wanted == {"pull"}:
                    return 200, self.token_answer([{"type": "repository", "name": name, "actions": ["pull"]}])
                if wanted == set(question.split(",")):
                    return 200, self.token_answer([{"type": "repository", "name": name, "actions": [right]}])
                return 401, b'{"details": "access token has insufficient scopes"}'
            self.hub = hub
            with self.assertRaises(dockerhub.TooManyRights, msg=question):
                self.add()

    def test_a_service_that_grants_less_instead_of_refusing(self):
        def hub(name, wanted):
            rest = sorted(wanted & {"pull"})
            return 200, self.token_answer([{"type": "repository", "name": name, "actions": rest}] if rest else [])
        self.hub = hub
        self.assertTrue(self.add().active)

    def test_any_other_refusal_of_the_second_question_is_not_taken_for_read_only(self):
        for status, details in ((401, "incorrect username or password"), (401, ""), (403, "denied"), (429, "insufficient scopes"),
                                (500, "insufficient scopes"), (302, "insufficient scopes")):
            self.act_like({"pull"}, details, status)
            with self.assertRaises(core.AuthError, msg=(status, details)):
                self.add()
        self.assertEqual((self.keyring, core.list_accounts()), ({}, []))

    def test_a_rejected_token_says_why_without_showing_it(self):
        self.act_like(set(), f"incorrect username or password\n{self.HUB_TOKEN}")
        with self.assertRaises(core.AuthError) as caught:
            self.add()
        self.assertIn("incorrect username or password", str(caught.exception))
        self.assertNotIn(self.HUB_TOKEN, str(caught.exception))

    def test_any_other_right_is_refused_and_nothing_is_kept(self):
        for actions in (("pull", "push"), ("pull", "push", "delete"), ("delete",), ("push",), ("*",), ("pull", "*"), ("pull", "new")):
            self.grant(*actions)
            with self.assertRaises(dockerhub.TooManyRights, msg=actions):
                self.add()
        self.assertEqual((self.keyring, core.list_accounts()), ({}, []))
        self.assertFalse(dockerhub.accounts_file().exists())

    def test_an_unclear_answer_is_refused(self):
        unclear = [{"type": "repository", "name": "dana/bot", "actions": ["pull"]}]
        answers = [None, "pull", [], ["pull"], [{}], [{**unclear[0], "actions": "pull"}], [{**unclear[0], "name": "dana/other"}],
                   [{**unclear[0], "type": "registry"}], unclear + [{"type": "repository", "name": "dana/x", "actions": ["pull"]}]]
        for access in answers:
            self.answer(access)
            with self.assertRaises(core.AuthError, msg=access):
                self.add()
        for body in (b"", b"[]", b"{}", b'{"token": "opaque"}', b'{"token": "a.b.c"}', b'{"token": 5}', b'{"token": "a.W10.c"}'):
            self.body = body
            with self.assertRaises(core.AuthError, msg=body):
                self.add()
        self.grant("pull")
        for status in (301, 401, 403, 429, 500):
            self.status = status
            with self.assertRaises(core.AuthError, msg=status):
                self.add()
        self.assertEqual((self.keyring, core.list_accounts()), ({}, []))

    def test_wrong_input_is_refused_before_anything_is_sent(self):
        for changes in (
            {"token": "my password"}, {"token": "dckr_oat_" + "x" * 30}, {"token": ""}, {"token": self.HUB_TOKEN + "\nX: y"},
            {"image": "library/alpine"}, {"image": "dana/bot:latest"}, {"image": "dana/../x"}, {"image": "dana/bot/x"},
            {"image": "dana/bot&scope=x"}, {"image": "bot"}, {"user": "da na"}, {"user": "dana:x"}, {"user": ""},
            {"expires": "31.12.2099"}, {"expires": "2020-01-01"}, {"expires": "2026-13-01"},
        ):
            with self.assertRaises(core.AuthError, msg=changes):
                self.add(**changes)
        self.assertEqual(self.requests, [])

    def test_only_the_sign_in_service_is_asked(self):
        account = self.add()
        core.fetch_profile(account)
        for host, method, target, headers, body in self.requests:
            self.assertEqual((host, method, body), ("auth.docker.io", "GET", None))
            self.assertTrue(target.startswith("/token?service=registry.docker.io&scope=repository%3Adana%2Fbot%3A"))
            self.assertNotIn(self.HUB_TOKEN, target)
            self.assertTrue(headers["Authorization"].startswith("Basic "))
        source = Path(dockerhub.__file__).read_text()
        for forbidden in ('"POST"', '"PUT"', '"PATCH"', '"DELETE"', "hub.docker.com", "registry-1"):
            self.assertNotIn(forbidden, source)

    def test_neither_token_nor_image_is_in_a_file_or_listing(self):
        self.add(expires="2099-12-31")
        for path in Path(self.dir.name).rglob("*"):
            if path.is_file():
                self.assertNotIn(self.HUB_TOKEN, path.read_text())
                self.assertNotIn("bot", path.read_text())
        self.requests.clear()
        call = {"name": "list_dockerhub_accounts", "arguments": {}}
        text = mcp.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": call})["result"]["content"][0]["text"]
        listed = json.loads(text)["accounts"]
        self.assertEqual((listed[0]["user"], listed[0]["expiry"]), ("dana", "valid"))
        self.assertNotIn(self.HUB_TOKEN, text + json.dumps(core.describe_accounts()))
        self.assertNotIn("bot", text + json.dumps(core.describe_accounts()))
        self.assertEqual(self.requests, [])
        names = [tool["name"] for tool in mcp.TOOLS if "docker" in tool["name"]]
        self.assertEqual(names, ["list_dockerhub_accounts"])

    def test_proxmox_code_never_sees_the_account(self):
        self.add()
        self.assertEqual(core._load(), {})
        self.assertFalse(core.accounts_file().exists())
        self.assertEqual(core.list_accounts(core.PROXMOX), [])
        for kind in (core.PROXMOX, core.SYNOLOGY):
            with self.assertRaises(core.AuthError):
                core.active_account(None, kind)

    def test_rights_are_asked_again_before_every_use(self):
        account = self.add()
        self.grant("pull", "push")
        profile = core.fetch_profile(account)
        self.assertIs(profile.valid, False)
        self.assertTrue(profile.detail)
        with mock.patch.object(dockerhub.subprocess, "run") as run, self.assertRaises(core.AuthError):
            dockerhub.run(["true"])
        run.assert_not_called()

    def test_an_expired_token_is_not_used(self):
        self.add(expires="2099-12-31")
        with mock.patch.object(dockerhub.time, "time", return_value=5e9), self.assertRaises(core.AuthError):
            dockerhub.run(["true"])

    def test_exec_hands_over_a_sign_in_file_and_removes_it(self):
        self.add()
        out = Path(self.dir.name, "out")
        shown = [sys.executable, "-c", "import os, sys; sys.exit(os.environ['DOCKERHUB_IMAGE'] != 'dana/bot')"]
        self.assertEqual(main(["exec", "--docker-hub", "--", *shown]), 0)
        code = ("import json, os, sys; f = os.environ['REGISTRY_AUTH_FILE']; d = os.environ['DOCKER_CONFIG']; "
                "json.dump([f, d, oct(os.stat(f).st_mode & 0o777), oct(os.stat(d).st_mode & 0o777), json.load(open(f)), sys.argv], "
                f"open({str(out)!r}, 'w')); sys.exit(7)")
        self.assertEqual(main(["exec", "--docker-hub", "--", sys.executable, "-c", code]), 7)
        file, directory, file_mode, directory_mode, content, arguments = json.loads(out.read_text())
        self.assertEqual((file_mode, directory_mode), ("0o600", "0o700"))
        expected = base64.b64encode(f"dana:{self.HUB_TOKEN}".encode()).decode()
        self.assertEqual(content["auths"], {"https://index.docker.io/v1/": {"auth": expected}, "docker.io": {"auth": expected}})
        self.assertNotIn(self.HUB_TOKEN, " ".join(arguments))
        self.assertFalse(Path(directory).exists())

    def test_remove_and_switch(self):
        first = self.add(expires="2099-12-31")
        self.grant("pull", name="erin/app")
        second = self.add(user="erin", image="erin/app")
        self.assertTrue(second.active)
        core.switch_account("dana", kind=core.DOCKERHUB)
        self.assertEqual([a.active for a in core.list_accounts()], [True, False])
        core.remove_account(first)
        self.assertEqual([(a.token_id, a.active) for a in core.list_accounts()], [("erin", True)])
        core.remove_account(core.list_accounts()[0])
        self.assertEqual((self.keyring, core.list_accounts()), ({}, []))

    def test_leak_check_knows_the_token(self):
        self.add()
        with mock.patch.object(core, "get_git_email", return_value=""):
            context = leaks.gather()
        self.assertIn(self.HUB_TOKEN, context.tokens)
        self.assertNotIn("docker.io", context.hosts)
        for token in (self.HUB_TOKEN, "dckr_pat_" + "z" * 27, "dckr_oat_" + "z" * 27):
            found = leaks.scan_line(f"x={token}", "here", context)
            self.assertEqual([f.severity for f in found], [leaks.SECRET], token)
            self.assertNotIn(token, found[0].excerpt)


class PinningTest(unittest.TestCase):
    """A real HTTPS server with a self-signed certificate, as Proxmox VE ships it."""

    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.TemporaryDirectory()
        key, cert = Path(cls.dir.name, "key.pem"), Path(cls.dir.name, "cert.pem")
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=localhost",
             "-keyout", key, "-out", cert],
            check=True, capture_output=True,
        )
        cls.server = http.server.HTTPServer(("127.0.0.1", 0), _Handler)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        cls.server.socket = context.wrap_socket(cls.server.socket, server_side=True)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.host = f"127.0.0.1:{cls.server.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.dir.cleanup()

    def setUp(self):
        _Handler.seen.clear()

    def test_untrusted_certificate_is_detected(self):
        self.assertFalse(core.certificate_trusted(self.host))
        with self.assertRaises(core.AuthError):
            core.request(self.host, TOKEN, SECRET, "GET", "/version", fingerprint="")
        self.assertEqual(_Handler.seen, [])

    def test_matching_pin_lets_the_request_through(self):
        pin = core.server_fingerprint(self.host)
        self.assertEqual(core.request(self.host, TOKEN, SECRET, "GET", "/version", fingerprint=pin), {"version": "8.2.4"})
        self.assertEqual(_Handler.seen, [f"PVEAPIToken={TOKEN}={SECRET}"])

    def test_probe_recognises_the_web_interface(self):
        address, port = self.host.split(":")
        self.assertEqual(discovery.probe(address, int(port)), "pve-lab")
        self.assertIsNone(discovery.probe("127.0.0.1", 1))
        self.assertEqual(_Handler.seen, [None])

    def test_wrong_pin_sends_nothing(self):
        with self.assertRaises(core.AuthError):
            core.request(self.host, TOKEN, SECRET, "GET", "/version", fingerprint="00:" * 31 + "00")
        self.assertEqual(_Handler.seen, [])


class LeakTest(unittest.TestCase):
    def setUp(self):
        self.context = leaks.Context(
            tokens={SECRET: f"{TOKEN} @ pve.example.com:8006"},
            hosts={"pve.example.com"},
            emails={"dana@real-mail.example.net"},
            home="/home/dana",
            machine="danas-laptop",
        )

    def kinds(self, text):
        return [finding.kind for finding in leaks.scan_text(text, "t", self.context)]

    def forgejo(self):
        self.context.forgejo = {"forge.example.net": "forge.example.net", "2001:db8::7": "forge.example.net"}

    def test_forgejo_server_only_for_forgejo(self):
        self.forgejo()
        self.context.allow = ["forge.example.net"]
        for text in ("clone https://forge.example.net/dana/x.git", "http://[2001:db8::7]:3000/"):
            self.assertIn("forgejo-server", self.kinds(text), text)
        for text in ("forge.example.network", "sub.forge.example.netty", "2001:db8::77"):
            self.assertNotIn("forgejo-server", self.kinds(text), text)
        self.assertTrue(leaks.is_forgejo_target("git@forge.example.net:dana/x.git", self.context))
        self.assertFalse(leaks.is_forgejo_target("https://github.com/dana/x", self.context))
        self.context.forgejo_target = True
        self.assertEqual(self.kinds("https://forge.example.net/dana/x"), [])

    def test_forgejo_hosts_from_settings_and_git_switch(self):
        with tempfile.TemporaryDirectory() as base:
            Path(base, "gitswitch").mkdir()
            Path(base, "gitswitch", "forges.json").write_text(
                '{"forge.example.net": {"kind": "forgejo"}, "gitlab.example.net": {"kind": "gitlab"}}')
            with mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": base}):
                hosts = leaks._forgejo_hosts({"forgejo_hosts": ["Code.Example.Org"]})
        self.assertEqual(hosts, {"forge.example.net", "code.example.org"})

    def test_repository_with_text_that_is_not_utf8(self):
        with tempfile.TemporaryDirectory() as folder:
            git = ["git", "-C", folder, "-c", "user.name=t", "-c", "user.email=t@example.com"]
            subprocess.run(["git", "init", "-q", folder], check=True)
            subprocess.run([*git, "commit", "-q", "--allow-empty", "-m", "init"], check=True)
            Path(folder, "mission.txt").write_bytes("Straße für https://pve.example.com:8006/\n".encode("cp1252"))
            subprocess.run([*git, "add", "mission.txt"], check=True)
            found = leaks.scan_repository(folder, self.context)
        self.assertEqual({f.kind for f in found}, {"private-server"})

    def test_finds_what_is_private_here(self):
        self.assertEqual(self.kinds("see https://pve.example.com:8006/"), ["private-server"])
        self.assertEqual(self.kinds(f"secret {SECRET}"), ["live-token"])
        self.assertEqual(self.kinds("PVEAPIToken=ops@pve!ci=11111111-2222-3333-4444-555555555555"), ["token"])
        self.assertEqual(self.kinds("-----BEGIN OPENSSH PRIVATE KEY-----"), ["private-key"])
        self.assertEqual(self.kinds("Dana <dana@real-mail.example.net>"), ["own-email"])
        self.assertEqual(self.kinds("see /home/dana/projects"), ["home-path"])
        self.assertEqual(self.kinds("http://192.168.1.20:8006 and pve.local"), ["private-address", "internal-host"])
        self.assertEqual(self.kinds("see `settings.local.json`."), [])
        for text in ("settings.local", "http://settings.local.json", "my-settings.local.json", "settings.local.json:8080",
                     "settings.local.json and settings.local"):
            self.assertIn("internal-host", self.kinds(text), text)

    def test_leaves_public_things_alone(self):
        for text in ("https://github.com/dana/x", "root@pam!automation", "commit 25cd9b7f51af22f3669200591f28d7438997f603"):
            self.assertEqual(self.kinds(text), [], text)

    def test_secrets_are_masked(self):
        finding = leaks.scan_text(f"x {SECRET}", "t", self.context)[0]
        self.assertNotIn(SECRET, finding.excerpt)

    def test_restricted_terms(self):
        rules = {"terms": ["Acme"], "files": ["ACME.md"], "repository": "git.example.com/dana/notes"}
        leaks._restricted_settings(self.context, {"restricted": rules})
        self.assertEqual(self.kinds("Co-Authored-By: Acme Bot <b@acme.invalid>"), ["restricted-attribution"])
        self.assertEqual(self.kinds("asked acme"), ["restricted-term"])
        self.assertTrue(leaks.restricted_allowed("git.example.com", "dana/notes", self.context))


class UpdateTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        patcher = mock.patch.dict(os.environ, {"XDG_CACHE_HOME": self.dir.name, "XDG_CONFIG_HOME": self.dir.name})
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_newer_release_is_reported_and_cached(self):
        newer = {"version": "99.0.0", "url": "https://example.com/r"}
        with mock.patch.object(update, "_fetch_latest", return_value=newer) as fetch:
            self.assertEqual(update.check(), newer)
            self.assertEqual(update.check(), newer)
        fetch.assert_called_once()
        self.assertTrue(any("99.0.0" in notice for notice in mcp.notices()))

    def test_an_unchanged_release_is_asked_with_its_etag(self):
        answer = mock.MagicMock()
        answer.__enter__.return_value = answer
        answer.headers = {"ETag": 'W/"abc"'}
        answer.read.return_value = json.dumps({"tag_name": "v99.0.0", "html_url": "https://example.com/r"}).encode()
        not_modified = update.urllib.error.HTTPError(update.RELEASES_API, 304, "Not Modified", {}, None)
        with mock.patch.object(update.urllib.request, "urlopen", side_effect=[answer, not_modified]) as urlopen:
            self.assertEqual(update.check()["version"], "99.0.0")
            self.assertEqual(update.check(force=True)["version"], "99.0.0")
        self.assertEqual(urlopen.call_args_list[1].args[0].get_header("If-none-match"), 'W/"abc"')

    def test_the_check_is_repeated_after_half_an_hour(self):
        newer = {"version": "99.0.0", "url": "https://example.com/r"}
        with mock.patch.object(update, "_fetch_latest", return_value=newer) as fetch:
            update.check()
            with mock.patch.object(update.time, "time", return_value=update.time.time() + update.CHECK_INTERVAL + 1):
                update.check()
        self.assertEqual(fetch.call_count, 2)

    def test_switch_turns_the_check_off(self):
        core.save_settings({"check_updates": False})
        with mock.patch.object(update, "_fetch_latest") as fetch:
            self.assertIsNone(update.check())
        fetch.assert_not_called()


class CatalogTest(unittest.TestCase):
    LOCALE_DIR = Path(core.__file__).parent / "locale"

    def test_german_catalog_is_complete(self):
        german = gettext.translation("auth-switch", self.LOCALE_DIR, languages=["de"])
        self.assertEqual(german.gettext("Switch"), "Wechseln")
        template = (self.LOCALE_DIR / "auth-switch.pot").read_text(encoding="utf-8")
        catalog = (self.LOCALE_DIR / "de" / "LC_MESSAGES" / "auth-switch.po").read_text(encoding="utf-8")
        self.assertEqual(template.count("\nmsgid "), catalog.count("\nmsgid "))
        self.assertNotIn('msgstr ""\n\n', catalog.split("\n\n", 1)[1] + "\n")


if __name__ == "__main__":
    unittest.main()
