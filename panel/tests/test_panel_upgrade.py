"""Regression coverage for existing databases and staged network changes."""
import shutil
import subprocess
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient
from itsdangerous import URLSafeSerializer

from app import auth, db
from app.services import applier, scanner


CONFIG = Path(__file__).resolve().parents[2] / "gateway.toml.example"
MIGRATIONS = Path(__file__).resolve().parents[1] / "migrations"
PASSWORD = "a temporary test password"


class PanelUpgradeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.password_hash = auth.hash_password(PASSWORD)

    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        self.path = self.root / "installed.sqlite"
        db.init_db(self.path, MIGRATIONS)
        with closing(db.connect(self.path)) as conn:
            conn.executemany("INSERT INTO users(username, pw_hash) VALUES(?, ?)",
                             [(name, self.password_hash) for name in ("admin", "operator")])
            db.set_setting(conn, "session_secret", "existing test secret")
            conn.execute("INSERT INTO internal_hosts(mac, ip, static) VALUES('02:00:00:00:00:01', '192.168.10.44', 1)")

        with patch.dict("os.environ", {"GATEWAY_DB": str(self.path), "GATEWAY_TOML": str(CONFIG)}):
            from app.main import create_app
            self.app = create_app()
        self.client = TestClient(self.app)
        self.addCleanup(self.client.close)

    def login(self, client, username="admin"):
        response = client.post("/login", data={"username": username, "password": PASSWORD},
                               follow_redirects=False)
        self.assertEqual(response.status_code, 303)
        return response

    def test_existing_database_and_legacy_sessions_survive_restart(self):
        legacy = URLSafeSerializer("existing test secret", salt="gateway-panel-session")
        self.client.cookies.set("gw_session", legacy.dumps({"u": "admin", "v": 0}))

        with patch("app.services.wg_sync.list_peers", return_value=[]), \
             patch("app.routers.peers.list_peers", return_value=[]), \
             patch("app.routers.views.service_states", return_value={}), \
             patch("app.routers.views.traffic.proc_totals", return_value={}):
            for path in ("/", "/peers", "/hosts", "/lan-egress", "/users", "/settings", "/audit"):
                response = self.client.get(path, follow_redirects=False)
                self.assertEqual(response.status_code, 200, path)
                self.assertEqual(response.headers["Cache-Control"], "no-store")
                self.assertIn("frame-ancestors 'none'", response.headers["Content-Security-Policy"])
            self.assertIn("192.168.10.44", self.client.get("/hosts").text)

        with closing(db.connect(self.path)) as conn:
            self.assertEqual(db.get_setting(conn, "session_secret"), "existing test secret")
            deadline = db.get_setting(conn, "legacy_session_until")
            auth.SessionManager.from_db(conn)
            self.assertEqual(db.get_setting(conn, "legacy_session_until"), deadline)
            self.assertEqual({row[0] for row in conn.execute("SELECT version FROM schema_version")}, {1, 2, 3})

    def test_timed_sessions_and_cross_origin_posts(self):
        data = {"username": "admin", "password": PASSWORD}
        self.assertEqual(self.client.get("/api/hosts").status_code, 401)
        self.assertEqual(self.client.post("/login", data=data, headers={"Origin": "https://other.invalid"}).status_code, 403)

        with patch("itsdangerous.timed.time.time", return_value=1_800_000_000):
            self.login(self.client)
            self.assertEqual(self.client.post("/hosts/scan", headers={"Sec-Fetch-Site": "same-site"}).status_code, 403)
            self.assertEqual(self.client.get("/api/hosts").status_code, 200)

        with patch("itsdangerous.timed.time.time", return_value=1_800_000_000 + auth.SESSION_AGE + 1):
            self.assertEqual(self.client.get("/api/hosts").status_code, 401)

    def test_password_reset_feedback_belongs_to_the_submitting_session(self):
        self.login(self.client)
        with TestClient(self.app) as other, TestClient(self.app) as target:
            self.login(other)
            self.login(target, "operator")
            response = self.client.post("/users/operator/reset-password", follow_redirects=False)
            self.assertEqual(response.status_code, 303)
            self.assertNotIn("Password reset for", other.get("/users").text)
            self.assertIn("Password reset for", self.client.get("/users").text)
            self.assertNotIn("Password reset for", self.client.get("/users").text)
            self.assertEqual(target.get("/api/hosts").status_code, 401)

    def test_failing_service_toggle_preserves_setting(self):
        self.login(self.client)
        with patch("app.routers.settings.subprocess.run",
                   side_effect=subprocess.CalledProcessError(1, ["systemctl"], stderr="test failure")):
            response = self.client.post("/settings/toggle", data={"key": "tor_enabled"},
                                        headers={"Referer": "http://testserver/settings"})
        self.assertIn("Could not start tor@default", response.text)
        with closing(db.connect(self.path)) as conn:
            self.assertEqual(db.get_setting(conn, "tor_enabled"), "false")

    def test_parallel_requests_keep_db_transactions_independent(self):
        self.login(self.client)

        def create_host(i):
            return self.client.post("/hosts", data={"mac": f"02:00:00:00:01:{i:02x}", "ip": f"192.168.10.{100+i}"},
                                    follow_redirects=False).status_code

        with ThreadPoolExecutor(max_workers=8) as pool:
            self.assertEqual(list(pool.map(create_host, range(16))), [303] * 16)
        with closing(db.connect(self.path)) as conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM internal_hosts").fetchone()[0], 17)
            self.assertEqual(db.pending_count(conn), 16)

    def test_scanner_keeps_reserved_ip(self):
        with closing(db.connect(self.path)) as conn:
            scanner.upsert_into_db(conn, [
                scanner.Discovery("02:00:00:00:00:01", "192.168.10.128", "test-box"),
                scanner.Discovery("02:00:00:00:00:02", "192.168.10.129"),
            ])
            rows = conn.execute("SELECT ip, hostname FROM internal_hosts ORDER BY mac").fetchall()
            self.assertEqual([tuple(row) for row in rows], [
                ("192.168.10.44", "test-box"), ("192.168.10.129", None),
            ])

    def test_apply_keeps_concurrent_edits_pending(self):
        cfg = self.make_apply_config()
        with closing(db.connect(self.path)) as conn:
            db.audit(conn, "admin", "host.create")

            def concurrent_edit(*args):
                with closing(db.connect(self.path)) as writer, db.transaction(writer):
                    db.mark_dirty(writer)
                    db.audit(writer, "operator", "host.toggle.blocked")

            with patch.object(applier, "render", return_value=("new nft", "new dhcp")), \
                 patch.object(applier, "_sudo", return_value=subprocess.CompletedProcess([], 0)), \
                 patch.object(applier, "_write_via_sudo", side_effect=shutil.copyfile), \
                 patch.object(applier, "_reload", side_effect=concurrent_edit):
                applier.apply(conn, cfg, "admin")

            self.assertTrue(db.is_dirty(conn))
            self.assertEqual(db.pending_count(conn), 1)
            self.assertEqual(cfg.nft_panel_fragment.read_text(), "new nft")

    def test_failed_apply_restores_previous_configuration(self):
        cfg = self.make_apply_config()
        failure = subprocess.CalledProcessError(1, ["nft"], stderr="validation failed")
        with closing(db.connect(self.path)) as conn:
            db.mark_dirty(conn)
            with patch.object(applier, "render", return_value=("new nft", "new dhcp")), \
                 patch.object(applier, "_sudo", side_effect=[subprocess.CompletedProcess([], 0), failure]), \
                 patch.object(applier, "_write_via_sudo", side_effect=shutil.copyfile), \
                 patch.object(applier, "_reload") as reload:
                with self.assertRaisesRegex(applier.ApplyError, "previous configuration was restored"):
                    applier.apply(conn, cfg, "admin")
            reload.assert_called_once_with(cfg, True)
            self.assertEqual(cfg.nft_panel_fragment.read_text(), "old nft")
            self.assertEqual(cfg.dnsmasq_hosts.read_text(), "old dhcp")
            self.assertTrue(db.is_dirty(conn))
            self.assertIsNotNone(conn.execute("SELECT 1 FROM audit_log WHERE action='apply.fail'").fetchone())

    def make_apply_config(self):
        cfg = replace(self.app.state.cfg, render_dir=self.root / "render", snapshots_dir=self.root / "snapshots",
                      nft_panel_fragment=self.root / "50-panel.nft", dnsmasq_hosts=self.root / "gateway-hosts.conf")
        cfg.nft_panel_fragment.write_text("old nft")
        cfg.dnsmasq_hosts.write_text("old dhcp")
        return cfg
