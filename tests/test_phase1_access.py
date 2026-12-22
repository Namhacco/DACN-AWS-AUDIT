"""
Phase 1 - Authentication, UI separation and access control tests.

Phan A (Flask test client): tai khoan ADMIN/EMPLOYEE TONG HOP trong bo nho.
    Khong tao tai khoan that, khong ghi SQL Server, khong goi AWS.
Phan B (SQL Server that): moi thao tac chay trong transaction va ROLLBACK,
    khong de lai du lieu kiem thu.

Chay:
    .venv\\Scripts\\python.exe -m unittest tests.test_phase1_access -v
"""

import hashlib
import sys
import unittest

from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]

if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import web_app

from web import web_access


ORIGIN = "http://localhost"

USERS = {
    1: {"Username": "admin.test", "FullName": "Admin Test", "Role": "ADMIN"},
    2: {"Username": "employee.test", "FullName": "Employee Test", "Role": "EMPLOYEE"},
}


def fingerprint(password_hash):

    return hashlib.sha256(password_hash.encode("utf-8")).hexdigest()


EMPLOYEE_DEFAULTS = (
    "VIEW_DASHBOARD", "RUN_AUDIT", "VIEW_FINDINGS", "VIEW_AUDIT_HISTORY",
    "VIEW_REPORTS", "VIEW_ALERTS", "ACKNOWLEDGE_ALERTS",
    "VIEW_AWS_RESOURCES", "VIEW_AI_DIAGNOSIS", "VIEW_AUDIT_LOGS",
)

FAKE_CATALOG = [
    {"code": "VIEW_DASHBOARD", "name": "Xem Dashboard"},
    {"code": "RUN_AUDIT", "name": "Chạy kiểm toán"},
    {"code": "VIEW_FINDINGS", "name": "Xem Findings"},
    {"code": "MANAGE_VPC", "name": "Quản lý VPC"},
]


def fake_permissions(user_id, role):
    """Quyen mac dinh giong RolePermissions da seed (khong truy cap DB)."""

    from web.web_permissions import EffectivePermissions, PermissionRule

    rules = (
        [PermissionRule(code, "ALLOW") for code in EMPLOYEE_DEFAULTS]
        if role == "EMPLOYEE" else []
    )

    return EffectivePermissions(role=role, rules=rules)


class FakeDirectory:
    """Thay the dbo.Users / LoginHistory / UserActivityLogs trong bo nho."""

    def __init__(self):

        self.rows = {
            user_id: {
                **data,
                "UserID": user_id,
                "IsActive": True,
                "PasswordHash": f"hash-{user_id}",
                "LastLoginAt": None,
                "MustChangePassword": False,
            }
            for user_id, data in USERS.items()
        }

        self.failures = 0
        self.logins = []
        self.activities = []

    def load_user(self, user_id):

        row = self.rows.get(user_id)

        return SimpleNamespace(**row) if row else None

    def authenticate(self, username, password):

        for row in self.rows.values():

            if (
                row["Username"] == username
                and password == "correct-password"
                and row["IsActive"]
            ):
                return {
                    "user_id": row["UserID"],
                    "username": row["Username"],
                    "full_name": row["FullName"],
                    "role": row["Role"],
                    "password_fingerprint": fingerprint(row["PasswordHash"]),
                }

        return None

    def record_login(self, username, success, user_id=None, reason=None):

        self.logins.append((username, success, reason))

        if not success and reason != "LOCKED":
            self.failures += 1

    def login_locked(self, username, ip_address):

        return self.failures >= web_access.MAX_FAILURES_PER_USERNAME

    def log_activity(self, action, details=None, status_code=None, user=None):

        self.activities.append((action, details, status_code))


class AccessControlTests(unittest.TestCase):

    def setUp(self):

        self.directory = FakeDirectory()

        patches = [
            patch.object(web_access, "load_user", self.directory.load_user),
            patch.object(web_app, "authenticate_user", self.directory.authenticate),
            patch.object(web_app, "record_login", self.directory.record_login),
            patch.object(web_app, "login_locked", self.directory.login_locked),
            patch.object(web_app, "log_activity", self.directory.log_activity),
            patch.object(web_app, "recent_logins", lambda user_id: []),
            patch.object(web_app, "recent_activities", lambda user_id: []),
            patch.object(web_app, "load_permissions", fake_permissions),
            patch.object(web_app, "load_catalog", lambda: FAKE_CATALOG),
        ]

        for item in patches:
            item.start()
            self.addCleanup(item.stop)

        web_app.app.config.update(TESTING=True)

        self.client = web_app.app.test_client()

    # ---------- helpers ----------

    def csrf(self):

        self.client.get("/login")

        with self.client.session_transaction() as sess:
            return sess["csrf_token"]

    def login(self, username, password="correct-password"):

        token = self.csrf()

        return self.client.post(
            "/login",
            data={
                "username": username,
                "password": password,
                "csrf_token": token,
            },
        )

    def session_token(self):

        with self.client.session_transaction() as sess:
            return sess["csrf_token"]

    def post_json(self, url, token=True, origin=ORIGIN, body=None):

        headers = {}

        if origin:
            headers["Origin"] = origin

        if token:
            headers["X-CSRF-Token"] = self.session_token()

        return self.client.post(url, json=body or {}, headers=headers)

    # ---------- login and redirect ----------

    def test_side_request_does_not_break_login_form(self):
        # Hoi quy: Chrome tu xin /favicon.ico sau khi tai trang dang nhap.
        # Request do khong duoc xoa CSRF token cua form dang mo.
        page = self.client.get("/login").get_data(as_text=True)
        token = page.split('name="csrf_token"', 1)[1].split('value="', 1)[1].split('"', 1)[0]

        for path in ("/favicon.ico", "/admin/dashboard", "/api/changes"):
            self.client.get(path)

        response = self.client.post("/login", data={
            "username": "admin.test", "password": "correct-password", "csrf_token": token,
        })
        self.assertEqual(response.status_code, 302)
        self.assertNotIn("Phiên yêu cầu không hợp lệ", response.get_data(as_text=True))

    def test_security_headers_on_every_page(self):
        response = self.client.get("/login")
        csp = response.headers.get("Content-Security-Policy", "")
        self.assertIn("script-src 'self'", csp)
        self.assertIn("frame-ancestors 'none'", csp)
        self.assertNotIn("unsafe-eval", csp)
        self.assertEqual(response.headers.get("X-Frame-Options"), "DENY")
        self.assertEqual(response.headers.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(response.headers.get("Referrer-Policy"), "same-origin")

    def test_oversized_request_is_rejected(self):
        token = self.csrf()
        response = self.client.post("/login", data={
            "username": "admin.test", "password": "x" * (2 * 1024 * 1024), "csrf_token": token,
        })
        self.assertEqual(response.status_code, 413)

    def test_revoked_session_is_still_cleared(self):
        self.login("employee.test")
        with self.client.session_transaction() as sess:
            sess["pwd_fp"] = "0" * 64          # mat khau da doi -> phien phai bi thu hoi
        self.client.get("/employee/dashboard")
        with self.client.session_transaction() as sess:
            self.assertNotIn("user_id", sess)

    def test_unauthenticated_page_redirects_to_login(self):

        response = self.client.get("/")

        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.location.endswith("/login"))

    def test_unauthenticated_api_returns_401(self):

        response = self.client.get("/api/dashboard")

        self.assertEqual(response.status_code, 401)
        self.assertEqual(response.get_json()["status"], "ERROR")

    def test_admin_login_redirects_to_admin_dashboard(self):

        response = self.login("admin.test")

        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.location.endswith("/admin/dashboard"))
        self.assertIn(("admin.test", True, None), self.directory.logins)

    def test_employee_login_redirects_to_employee_dashboard(self):

        response = self.login("employee.test")

        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.location.endswith("/employee/dashboard"))

    def test_root_redirects_by_role(self):

        self.login("employee.test")

        response = self.client.get("/")

        self.assertTrue(response.location.endswith("/employee/dashboard"))

    def test_login_without_csrf_is_rejected(self):

        response = self.client.post(
            "/login",
            data={"username": "admin.test", "password": "correct-password"},
        )

        self.assertEqual(response.status_code, 400)

    def test_wrong_password_is_recorded(self):

        response = self.login("admin.test", "wrong-password")

        self.assertEqual(response.status_code, 401)
        self.assertIn(
            ("admin.test", False, "INVALID_CREDENTIALS"),
            self.directory.logins,
        )

    def test_login_rate_limit(self):

        for _ in range(web_access.MAX_FAILURES_PER_USERNAME):
            self.login("admin.test", "wrong-password")

        # Ngay ca mat khau dung cung bi chan khi dang bi khoa.
        response = self.login("admin.test")

        self.assertEqual(response.status_code, 429)
        self.assertIn(("admin.test", False, "LOCKED"), self.directory.logins)

    # ---------- role separation ----------

    def test_employee_cannot_open_admin_dashboard(self):

        self.login("employee.test")

        response = self.client.get("/admin/dashboard")

        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.location.endswith("/employee/dashboard"))

    def test_admin_cannot_open_employee_dashboard(self):

        self.login("admin.test")

        response = self.client.get("/employee/dashboard")

        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.location.endswith("/admin/dashboard"))

    def test_employee_blocked_from_admin_pages(self):

        self.login("employee.test")

        for url in ("/settings", "/baselines"):

            response = self.client.get(url)

            self.assertEqual(response.status_code, 403, url)

    def test_employee_blocked_from_admin_apis(self):

        self.login("employee.test")

        for url in ("/api/settings", "/api/scheduler", "/api/baselines"):

            response = self.client.get(url)

            self.assertEqual(response.status_code, 403, url)
            self.assertEqual(response.get_json()["status"], "ERROR", url)

        response = self.post_json(
            "/api/scheduler",
            body={"enabled": False, "hour": 1, "minute": 0},
        )

        self.assertEqual(response.status_code, 403)

        denied = [a for a in self.directory.activities if a[0] == "ACCESS_DENIED"]

        self.assertGreaterEqual(len(denied), 4)

    def test_admin_pages_render_admin_layout(self):

        self.login("admin.test")

        html = self.client.get("/admin/dashboard").get_data(as_text=True)

        self.assertIn("ADMIN CONSOLE", html)
        self.assertIn('href="/settings"', html)
        self.assertIn('href="/baselines"', html)

    def test_employee_pages_render_employee_layout(self):

        self.login("employee.test")

        for url in ("/employee/dashboard", "/employee/profile", "/findings"):

            html = self.client.get(url).get_data(as_text=True)

            self.assertIn("EMPLOYEE WORKSPACE", html, url)
            self.assertNotIn('href="/settings"', html, url)
            self.assertNotIn('href="/baselines"', html, url)
            self.assertIn("data-csrf-token=", html, url)

    def test_me_api_lists_only_role_features(self):

        self.login("employee.test")

        data = self.client.get("/api/me").get_json()["data"]

        self.assertEqual(data["role"], "EMPLOYEE")
        self.assertNotIn("Quản lý VPC", data["features"])
        self.assertIn("Chạy kiểm toán", data["features"])

    # ---------- session security ----------

    def test_forged_session_role_is_revoked(self):

        self.login("employee.test")

        # Gia lap session bi sua Role (DB van la EMPLOYEE).
        with self.client.session_transaction() as sess:
            sess["role"] = "ADMIN"

        response = self.client.get("/api/settings")

        self.assertEqual(response.status_code, 401)
        self.assertIn(
            ("SESSION_REVOKED", {"reason": "ROLE_CHANGED"}, 401),
            self.directory.activities,
        )

    def test_disabled_account_loses_access_immediately(self):

        self.login("employee.test")

        self.directory.rows[2]["IsActive"] = False

        response = self.client.get("/api/dashboard")

        self.assertEqual(response.status_code, 401)

        # Phien da bi xoa: request tiep theo cung khong duoc phep.
        self.directory.rows[2]["IsActive"] = True

        self.assertEqual(self.client.get("/api/me").status_code, 401)

    def test_role_change_by_admin_revokes_session(self):

        self.login("employee.test")

        self.directory.rows[2]["Role"] = "ADMIN"

        self.assertEqual(self.client.get("/api/me").status_code, 401)

    def test_password_reset_revokes_other_sessions(self):

        self.login("employee.test")

        self.directory.rows[2]["PasswordHash"] = "hash-after-reset"

        self.assertEqual(self.client.get("/api/me").status_code, 401)

    # ---------- CSRF and origin ----------

    def test_state_change_without_csrf_is_rejected(self):

        self.login("employee.test")

        with patch.object(web_app, "start_audit") as start:

            response = self.post_json("/api/audit/start", token=False)

            start.assert_not_called()

        self.assertEqual(response.status_code, 403)

    def test_state_change_from_foreign_origin_is_rejected(self):

        self.login("employee.test")

        with patch.object(web_app, "start_audit") as start:

            response = self.post_json(
                "/api/audit/start",
                origin="http://evil.example",
            )

            start.assert_not_called()

        self.assertEqual(response.status_code, 403)

    def test_state_change_with_csrf_and_origin_is_accepted(self):

        self.login("employee.test")

        with patch.object(web_app, "start_audit", return_value=True) as start:

            response = self.post_json("/api/audit/start")

            start.assert_called_once()

        self.assertEqual(response.status_code, 202)
        self.assertIn(
            ("API_AUDIT_START_API", None, 202),
            self.directory.activities,
        )

    def test_logout_requires_csrf(self):

        self.login("employee.test")

        response = self.client.post("/logout", headers={"Origin": ORIGIN})

        self.assertEqual(response.status_code, 403)

        response = self.client.post(
            "/logout",
            data={"csrf_token": self.session_token()},
            headers={"Origin": ORIGIN},
        )

        self.assertEqual(response.status_code, 302)
        self.assertEqual(self.client.get("/api/me").status_code, 401)

    # ---------- policy completeness ----------

    def test_every_endpoint_has_explicit_policy(self):

        endpoints = {rule.endpoint for rule in web_app.app.url_map.iter_rules()}

        missing = sorted(
            endpoints
            - set(web_access.ENDPOINT_POLICY)
            - set(web_access.PUBLIC_ENDPOINTS)
        )

        self.assertEqual(missing, [])

    def test_unknown_endpoint_is_denied_by_default(self):

        self.assertFalse(
            web_access.is_endpoint_allowed("not_registered", "/x", "ADMIN")
        )

    # ---------- sua loi ra soat 22/12 ----------

    def test_unknown_url_is_404_without_access_denied_log(self):

        self.login("employee.test")
        self.directory.activities.clear()

        page = self.client.get("/khong-ton-tai")
        api = self.client.get("/api/khong-ton-tai")

        self.assertEqual((page.status_code, api.status_code), (404, 404))
        self.assertNotIn("ACCESS_DENIED", [a[0] for a in self.directory.activities])

    def test_stale_csrf_token_gets_reload_message(self):

        self.login("admin.test")

        response = self.client.post(
            "/api/changes", json={},
            headers={"Origin": ORIGIN, "X-CSRF-Token": "x" * 64}
        )

        self.assertEqual(response.status_code, 403)
        self.assertIn("F5", response.get_json()["message"])

    def test_resource_view_scoped_to_other_region_is_refused(self):

        from web.web_permissions import EffectivePermissions, PermissionRule

        scoped = EffectivePermissions("EMPLOYEE", [
            PermissionRule("VIEW_DASHBOARD", "ALLOW"),
            PermissionRule("VIEW_AWS_RESOURCES", "ALLOW", region="us-east-1"),
        ])

        self.assertFalse(web_access.can_view_project_resources(scoped))
        self.assertTrue(web_access.can_view_project_resources(fake_permissions(2, "EMPLOYEE")))
        self.assertTrue(web_access.can_view_project_resources(fake_permissions(1, "ADMIN")))

        with patch.object(web_app, "load_permissions", lambda user_id, role: scoped):
            self.login("employee.test")
            response = self.client.get("/api/resources")

        self.assertEqual(response.status_code, 403)


class DatabaseLoggingTests(unittest.TestCase):
    """Chay tren SQL Server that, moi thay doi deu ROLLBACK."""

    def setUp(self):

        from database.database import get_connection

        try:
            self.connection = get_connection()
        except Exception as error:  # pragma: no cover - moi truong khong co DB
            self.skipTest(f"SQL Server unavailable: {error}")

        self.connection.autocommit = False
        self.cursor = self.connection.cursor()

    def tearDown(self):

        self.connection.rollback()
        self.connection.close()

    def fields(self, action):

        return [
            None, "phase1-test", "EMPLOYEE", action, "POST", "/test",
            200, '{"test": true}', "127.0.0.1", "unittest",
            datetime.now(timezone.utc).replace(tzinfo=None).isoformat(),
        ]

    def test_activity_hash_chain_verifies(self):

        ok_before, _, _ = web_access.verify_activity_chain(self.cursor)

        self.assertTrue(ok_before)

        for index in range(3):
            web_access.append_activity(self.cursor, self.fields(f"TEST_{index}"))

        ok, count, broken = web_access.verify_activity_chain(self.cursor)

        self.assertTrue(ok)
        self.assertIsNone(broken)
        self.assertGreaterEqual(count, 3)

    def test_activity_log_is_append_only(self):

        web_access.append_activity(self.cursor, self.fields("TEST_IMMUTABLE"))

        with self.assertRaises(Exception) as context:
            self.cursor.execute(
                "UPDATE dbo.UserActivityLogs SET Action = 'X' "
                "WHERE Username = 'phase1-test'"
            )

        self.assertIn("append-only", str(context.exception))

    def test_login_history_is_append_only(self):

        with self.assertRaises(Exception) as context:
            self.cursor.execute(
                "DELETE FROM dbo.LoginHistory WHERE Username = 'phase1-test'"
            )

        self.assertIn("append-only", str(context.exception))

    def test_tampered_row_breaks_chain(self):

        fields = self.fields("TEST_TAMPER")

        web_access.append_activity(self.cursor, fields)

        tampered = list(fields)
        tampered[3] = "TEST_TAMPERED"

        self.cursor.execute(
            "SELECT TOP 1 PrevHash, RowHash FROM dbo.UserActivityLogs "
            "ORDER BY ActivityID DESC"
        )

        prev_hash, row_hash = self.cursor.fetchone()

        self.assertEqual(web_access._activity_hash(prev_hash, fields), row_hash)
        self.assertNotEqual(web_access._activity_hash(prev_hash, tampered), row_hash)

    def test_login_lockout_counts_recent_failures(self):

        username = "phase1-lockout-test"
        ip_address = "203.0.113.250"
        now = datetime.now(timezone.utc).replace(tzinfo=None)

        self.assertFalse(
            web_access.login_locked(username, ip_address, self.cursor)
        )

        for _ in range(web_access.MAX_FAILURES_PER_USERNAME):
            self.cursor.execute(
                "INSERT INTO dbo.LoginHistory "
                "(UserID, Username, Success, FailureReason, IPAddress, "
                " UserAgent, CreatedAtUtc) "
                "VALUES (NULL, ?, 0, 'INVALID_CREDENTIALS', ?, 'unittest', ?)",
                (username, ip_address, now),
            )

        self.assertTrue(
            web_access.login_locked(username, ip_address, self.cursor)
        )

        # Lan that bai cu hon cua so 15 phut khong duoc tinh.
        self.assertFalse(
            web_access.login_locked(
                username + "-old", "203.0.113.251", self.cursor
            )
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
