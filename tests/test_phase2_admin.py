"""
Phase 2 - User management, fine-grained permissions, activity logs.

Phan A: logic phan quyen (khong DB).
Phan B: Flask test client voi tai khoan tong hop (khong DB).
Phan C: API quan tri chay tren SQL Server THAT qua mot ket noi dung chung
        khong commit; toan bo thay doi ROLLBACK o cuoi moi test.
        -> Khong tao tai khoan Employee that, khong de lai du lieu.

Chay:
    .venv\\Scripts\\python.exe -m unittest tests.test_phase2_admin -v
"""

import hashlib
import json
import sys
import unittest

from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]

if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import web_app

from web import web_access, web_admin, web_permissions
from web.web_permissions import (
    EffectivePermissions,
    PermissionRule,
    normalize_scope
)


ORIGIN = "http://localhost"
ACCOUNT = "326204937233"


# ==================================================
# A. PERMISSION LOGIC
# ==================================================

class PermissionLogicTests(unittest.TestCase):

    def perms(self, *rules):
        return EffectivePermissions(role="EMPLOYEE", rules=list(rules))

    def test_admin_has_everything(self):

        self.assertTrue(
            EffectivePermissions(role="ADMIN").allows("MANAGE_VPC", region="us-east-1")
        )

    def test_no_rule_means_denied(self):

        self.assertFalse(self.perms().allows("VIEW_FINDINGS"))

    def test_deny_overrides_allow(self):

        perms = self.perms(
            PermissionRule("VIEW_FINDINGS", "ALLOW"),
            PermissionRule("VIEW_FINDINGS", "DENY"),
        )

        self.assertFalse(perms.allows("VIEW_FINDINGS"))

    def test_scoped_allow_matches_only_its_scope(self):

        perms = self.perms(
            PermissionRule("MANAGE_VPC", "ALLOW", account_id=ACCOUNT, region="ap-southeast-2")
        )

        self.assertTrue(perms.allows("MANAGE_VPC", account_id=ACCOUNT, region="ap-southeast-2"))
        self.assertFalse(perms.allows("MANAGE_VPC", account_id=ACCOUNT, region="us-east-1"))
        self.assertFalse(perms.allows("MANAGE_VPC", account_id="111111111111"))
        # Kiem tra muc trang (khong neu pham vi): co quyen o it nhat mot pham vi.
        self.assertTrue(perms.allows("MANAGE_VPC"))

    def test_scoped_deny_blocks_only_its_scope(self):

        perms = self.perms(
            PermissionRule("MANAGE_SECURITY_GROUPS", "ALLOW"),
            PermissionRule("MANAGE_SECURITY_GROUPS", "DENY", resource_id="sg-0123456789abcdef0"),
        )

        self.assertFalse(perms.allows("MANAGE_SECURITY_GROUPS", resource_id="sg-0123456789abcdef0"))
        self.assertTrue(perms.allows("MANAGE_SECURITY_GROUPS", resource_id="sg-0aaaaaaaaaaaaaaa0"))

    def test_action_type_scope(self):

        perms = self.perms(PermissionRule("MANAGE_SUBNETS", "ALLOW", action_type="CREATE"))

        self.assertTrue(perms.allows("MANAGE_SUBNETS", action_type="CREATE"))
        self.assertFalse(perms.allows("MANAGE_SUBNETS", action_type="DELETE"))

    def test_unknown_scope_field_rejected(self):

        with self.assertRaises(ValueError):
            self.perms().allows("MANAGE_VPC", vpc="x")

    def test_normalize_scope_validation(self):

        self.assertEqual(
            normalize_scope({"region": " ap-southeast-2 "}, True)["region"],
            "ap-southeast-2"
        )

        for payload in (
            {"region": "Sydney"},
            {"account_id": "12345"},
            {"resource_id": "vpc-XYZ"},
            {"action_type": "drop table"},
            {"region": ["ap-southeast-2"]},
        ):
            with self.assertRaises(ValueError, msg=payload):
                normalize_scope(payload, True)

        with self.assertRaises(ValueError):
            normalize_scope({"region": "ap-southeast-2"}, False)


# ==================================================
# B. ENDPOINT ENFORCEMENT (SYNTHETIC USERS)
# ==================================================

class EndpointPermissionTests(unittest.TestCase):

    def setUp(self):

        self.rows = {
            1: dict(UserID=1, Username="admin.t", FullName="Admin T", Role="ADMIN",
                    IsActive=True, PasswordHash="h1", LastLoginAt=None,
                    MustChangePassword=False),
            2: dict(UserID=2, Username="emp.t", FullName="Emp T", Role="EMPLOYEE",
                    IsActive=True, PasswordHash="h2", LastLoginAt=None,
                    MustChangePassword=False),
        }

        self.rules = [PermissionRule("VIEW_DASHBOARD", "ALLOW")]

        patches = [
            patch.object(web_access, "load_user",
                         lambda uid: SimpleNamespace(**self.rows[uid]) if uid in self.rows else None),
            patch.object(web_app, "load_permissions",
                         lambda uid, role: EffectivePermissions(role=role, rules=list(self.rules))),
            patch.object(web_app, "log_activity", lambda *a, **k: None),
            patch.object(web_app, "load_catalog", lambda: []),
            patch.object(web_app, "recent_logins", lambda uid: []),
            patch.object(web_app, "recent_activities", lambda uid: []),
        ]

        for item in patches:
            item.start()
            self.addCleanup(item.stop)

        web_app.app.config.update(TESTING=True)
        self.client = web_app.app.test_client()

    def sign_in(self, user_id):

        row = self.rows[user_id]

        with self.client.session_transaction() as sess:
            sess.update({
                "user_id": user_id,
                "username": row["Username"],
                "full_name": row["FullName"],
                "role": row["Role"],
                "pwd_fp": hashlib.sha256(row["PasswordHash"].encode()).hexdigest(),
                "csrf_token": "t" * 64,
            })

    def test_employee_without_permission_is_blocked(self):

        self.sign_in(2)

        self.assertEqual(self.client.get("/findings").status_code, 403)
        self.assertEqual(self.client.get("/api/findings").status_code, 403)
        self.assertEqual(self.client.get("/api/reports").status_code, 403)

    def test_menu_hides_links_without_permission(self):

        self.sign_in(2)

        html = self.client.get("/employee/dashboard").get_data(as_text=True)

        self.assertNotIn('href="/findings"', html)
        self.assertNotIn('href="/reports"', html)

        self.rules.append(PermissionRule("VIEW_FINDINGS", "ALLOW"))

        html = self.client.get("/employee/dashboard").get_data(as_text=True)

        self.assertIn('href="/findings"', html)

    def test_user_level_deny_removes_role_default(self):

        self.sign_in(2)

        self.rules[:] = [
            PermissionRule("VIEW_DASHBOARD", "ALLOW"),
            PermissionRule("RUN_AUDIT", "ALLOW"),
            PermissionRule("RUN_AUDIT", "DENY"),
        ]

        with patch.object(web_app, "start_audit") as start:

            response = self.client.post(
                "/api/audit/start",
                json={},
                headers={"Origin": ORIGIN, "X-CSRF-Token": "t" * 64},
            )

            start.assert_not_called()

        self.assertEqual(response.status_code, 403)

    def test_employee_cannot_use_any_admin_api(self):

        self.sign_in(2)

        get_urls = (
            "/api/admin/users", "/api/admin/users/1", "/api/admin/permissions/catalog",
            "/api/admin/activity", "/api/admin/activity/verify",
            "/api/admin/logins", "/api/admin/overview",
        )

        for url in get_urls:
            self.assertEqual(self.client.get(url).status_code, 403, url)

        headers = {"Origin": ORIGIN, "X-CSRF-Token": "t" * 64}

        for method, url, body in (
            ("post", "/api/admin/users", {"username": "x.y", "full_name": "X Y", "role": "ADMIN"}),
            ("patch", "/api/admin/users/2", {"role": "ADMIN"}),
            ("post", "/api/admin/users/1/reset-password", {}),
            ("post", "/api/admin/users/2/permissions", {"permission_code": "MANAGE_VPC"}),
            ("post", "/api/admin/users/2/permissions/1/revoke", {}),
        ):
            response = getattr(self.client, method)(url, json=body, headers=headers)
            self.assertEqual(response.status_code, 403, url)

    def test_employee_redirected_from_admin_pages(self):

        self.sign_in(2)

        for url in ("/admin/users", "/admin/activity", "/admin/profile"):

            response = self.client.get(url)

            self.assertEqual(response.status_code, 302, url)
            self.assertTrue(response.location.endswith("/employee/dashboard"), url)

    def test_must_change_password_restricts_access(self):

        self.rows[2]["MustChangePassword"] = True

        self.sign_in(2)

        response = self.client.get("/employee/dashboard")

        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.location.endswith("/employee/profile"))

        self.assertEqual(self.client.get("/api/dashboard").status_code, 403)
        self.assertEqual(self.client.get("/employee/profile").status_code, 200)
        self.assertEqual(self.client.get("/api/me").status_code, 200)

    def test_admin_pages_render(self):

        self.sign_in(1)

        for url, marker in (
            ("/admin/users", 'id="users-body"'),
            ("/admin/activity", 'id="activity-body"'),
            ("/admin/profile", 'id="change-password-form"'),
            ("/admin/dashboard", 'id="ov-timeline"'),
        ):
            html = self.client.get(url).get_data(as_text=True)
            self.assertIn(marker, html, url)
            self.assertIn("ADMIN CONSOLE", html, url)


# ==================================================
# C. ADMIN API ON REAL SQL SERVER (ROLLED BACK)
# ==================================================

class SharedConnection:
    """Mot ket noi duy nhat: commit/rollback/close la no-op de test rollback."""

    def __init__(self, connection):
        object.__setattr__(self, "_connection", connection)

    def __getattr__(self, name):
        return getattr(self._connection, name)

    def __setattr__(self, name, value):
        if name != "autocommit":
            setattr(self._connection, name, value)

    def commit(self):
        pass

    def rollback(self):
        pass

    def close(self):
        pass


class AdminApiDatabaseTests(unittest.TestCase):

    def setUp(self):

        from database.database import get_connection

        try:
            real = get_connection()
        except Exception as error:  # pragma: no cover
            self.skipTest(f"SQL Server unavailable: {error}")

        real.autocommit = False

        self.real = real
        self.shared = SharedConnection(real)

        cursor = real.cursor()

        cursor.execute(
            "SELECT TOP 1 UserID, Username, FullName, PasswordHash FROM dbo.Users "
            "WHERE Role = 'ADMIN' AND IsActive = 1 ORDER BY UserID"
        )

        admin = cursor.fetchone()

        if admin is None:
            self.skipTest("No active ADMIN account.")

        cursor.execute("SELECT COUNT(*) FROM dbo.Users")
        self.user_count = cursor.fetchone()[0]

        self.admin = admin

        for module in (web_access, web_admin, web_permissions):
            item = patch.object(module, "get_connection", lambda: self.shared)
            item.start()
            self.addCleanup(item.stop)

        web_app.app.config.update(TESTING=True)
        self.client = web_app.app.test_client()

        with self.client.session_transaction() as sess:
            sess.update({
                "user_id": admin.UserID,
                "username": admin.Username,
                "full_name": admin.FullName,
                "role": "ADMIN",
                "pwd_fp": hashlib.sha256(admin.PasswordHash.encode()).hexdigest(),
                "csrf_token": "c" * 64,
            })

    def tearDown(self):

        self.real.rollback()

        cursor = self.real.cursor()
        cursor.execute("SELECT COUNT(*) FROM dbo.Users")
        count = cursor.fetchone()[0]

        self.real.close()

        self.assertEqual(count, self.user_count, "Test data leaked into dbo.Users")

    # ---------- helpers ----------

    def call(self, method, url, body=None):

        return getattr(self.client, method)(
            url,
            json=body if body is not None else {},
            headers={"Origin": ORIGIN, "X-CSRF-Token": "c" * 64},
        )

    def last_activity(self, action):

        cursor = self.real.cursor()
        cursor.execute(
            "SELECT TOP 1 Details FROM dbo.UserActivityLogs WHERE Action = ? "
            "ORDER BY ActivityID DESC",
            (action,)
        )
        row = cursor.fetchone()
        return json.loads(row.Details) if row else None

    def create_employee(self, username="phase2.test.emp"):

        response = self.call("post", "/api/admin/users", {
            "username": username,
            "full_name": "Phase Two Test",
            "role": "EMPLOYEE",
        })

        self.assertEqual(response.status_code, 201, response.get_json())

        return response.get_json()["data"]

    # ---------- tests ----------

    def test_create_user_and_audit_log(self):

        data = self.create_employee()

        self.assertGreaterEqual(len(data["temporary_password"]), 16)

        cursor = self.real.cursor()
        cursor.execute(
            "SELECT Role, IsActive, MustChangePassword, CreatedBy, PasswordHash "
            "FROM dbo.Users WHERE UserID = ?",
            (data["user_id"],)
        )
        row = cursor.fetchone()

        self.assertEqual(row.Role, "EMPLOYEE")
        self.assertTrue(row.IsActive)
        self.assertTrue(row.MustChangePassword)
        self.assertEqual(row.CreatedBy, self.admin.UserID)
        self.assertTrue(row.PasswordHash.startswith("scrypt:"))

        log = self.last_activity("USER_CREATED")

        self.assertEqual(log["target_user_id"], data["user_id"])
        self.assertNotIn(data["temporary_password"], json.dumps(log))

        ok, _, broken = web_access.verify_activity_chain(self.real.cursor())

        self.assertTrue(ok, broken)

    def test_create_user_validation(self):

        self.create_employee("phase2.dup")

        cases = (
            ({"username": "phase2.dup", "full_name": "Dup", "role": "EMPLOYEE"}, 409),
            ({"username": "a", "full_name": "Short", "role": "EMPLOYEE"}, 400),
            ({"username": "bad name!", "full_name": "Bad", "role": "EMPLOYEE"}, 400),
            ({"username": "phase2.role", "full_name": "Role", "role": "ROOT"}, 400),
            ({"username": "phase2.admin", "full_name": "No Confirm", "role": "ADMIN"}, 400),
        )

        for body, status in cases:
            self.assertEqual(self.call("post", "/api/admin/users", body).status_code, status, body)

    def test_grant_scoped_permission_and_revoke(self):

        user_id = self.create_employee()["user_id"]

        url = f"/api/admin/users/{user_id}/permissions"

        response = self.call("post", url, {
            "permission_code": "MANAGE_VPC",
            "account_id": ACCOUNT,
            "region": "ap-southeast-2",
        })

        if response.status_code == 400 and "AWS Account" in response.get_json()["message"]:
            self.skipTest("Seed AWS account not present.")

        self.assertEqual(response.status_code, 201, response.get_json())

        grant_id = response.get_json()["data"]["id"]

        perms = web_permissions.load_permissions(user_id, "EMPLOYEE", self.real.cursor())

        self.assertTrue(perms.allows("MANAGE_VPC", account_id=ACCOUNT, region="ap-southeast-2"))
        self.assertFalse(perms.allows("MANAGE_VPC", account_id=ACCOUNT, region="us-east-1"))
        self.assertTrue(perms.allows("VIEW_FINDINGS"))  # mac dinh EMPLOYEE

        # Trung lap, sai dinh dang, quyen khong ho tro pham vi, account la.
        for body, status in (
            ({"permission_code": "MANAGE_VPC", "account_id": ACCOUNT, "region": "ap-southeast-2"}, 409),
            ({"permission_code": "MANAGE_VPC", "region": "Sydney"}, 400),
            ({"permission_code": "VIEW_FINDINGS", "region": "ap-southeast-2"}, 400),
            ({"permission_code": "MANAGE_VPC", "account_id": "999999999999"}, 400),
            ({"permission_code": "NOT_A_PERMISSION"}, 404),
            ({"permission_code": "MANAGE_VPC", "effect": "MAYBE"}, 400),
        ):
            self.assertEqual(self.call("post", url, body).status_code, status, body)

        response = self.call("post", f"{url}/{grant_id}/revoke")

        self.assertEqual(response.status_code, 200)

        perms = web_permissions.load_permissions(user_id, "EMPLOYEE", self.real.cursor())

        self.assertFalse(perms.allows("MANAGE_VPC"))

        # Thu hoi lan hai: khong con hieu luc.
        self.assertEqual(self.call("post", f"{url}/{grant_id}/revoke").status_code, 404)

        self.assertEqual(self.last_activity("PERMISSION_REVOKED")["grant_id"], grant_id)

    def test_grant_multiple_permissions_at_once(self):

        user_id = self.create_employee()["user_id"]

        url = f"/api/admin/users/{user_id}/permissions"

        codes = ["MANAGE_VPC", "MANAGE_SUBNETS", "MANAGE_SECURITY_GROUPS"]

        response = self.call("post", url, {"permission_codes": codes})

        self.assertEqual(response.status_code, 201, response.get_json())

        data = response.get_json()["data"]

        self.assertEqual([g["permission_code"] for g in data["granted"]], codes)
        self.assertEqual(data["skipped"], [])

        perms = web_permissions.load_permissions(user_id, "EMPLOYEE", self.real.cursor())

        for code in codes:
            self.assertTrue(perms.allows(code), code)

        # Mot quyen da co + mot quyen moi: cap quyen moi, bo qua quyen da co.
        response = self.call("post", url, {"permission_codes": ["MANAGE_VPC", "VIEW_AWS_RESOURCES"]})

        self.assertEqual(response.status_code, 201)
        self.assertEqual(response.get_json()["data"]["skipped"], ["MANAGE_VPC"])

        # Tat ca da co: 409.
        self.assertEqual(self.call("post", url, {"permission_codes": codes}).status_code, 409)

        # Danh sach sai: rong, trung, qua dai, ma la, pham vi khong ho tro (ca lo bi huy).
        for body, status in (
            ({"permission_codes": []}, 400),
            ({"permission_codes": ["MANAGE_VPC", "MANAGE_VPC"]}, 400),
            ({"permission_codes": ["MANAGE_VPC"] * 31}, 400),
            ({"permission_codes": "MANAGE_VPC"}, 400),
            ({"permission_codes": ["EXECUTE_AI_REMEDIATION", "NOT_A_PERMISSION"]}, 404),
            ({"permission_codes": ["EXECUTE_AI_REMEDIATION", "VIEW_FINDINGS"],
              "region": "ap-southeast-2"}, 400),
        ):
            self.assertEqual(self.call("post", url, body).status_code, status, body)

        # Lo bi tu choi khong de lai quyen nao (transaction bi huy).
        perms = web_permissions.load_permissions(user_id, "EMPLOYEE", self.real.cursor())

        self.assertFalse(perms.allows("EXECUTE_AI_REMEDIATION"))

    def test_permissions_of_disabled_actions_are_hidden_and_refused(self):

        catalog = self.call("get", "/api/admin/permissions/catalog").get_json()["data"]
        codes = {p["code"] for p in catalog["permissions"]}

        disabled = {"MANAGE_AWS_TAGS"}

        self.assertFalse(codes & disabled)
        self.assertTrue({"MANAGE_VPC", "MANAGE_SUBNETS", "MANAGE_SECURITY_GROUPS", "MANAGE_ROUTE_TABLES",
                         "MANAGE_NETWORK_ACL", "MANAGE_GATEWAYS", "MANAGE_ELASTIC_IP"} <= codes)

        user_id = self.create_employee()["user_id"]
        url = f"/api/admin/users/{user_id}/permissions"

        for code in disabled:
            self.assertEqual(self.call("post", url, {"permission_code": code}).status_code, 400, code)

        # Ca lo bi huy neu co mot quyen da tat.
        response = self.call("post", url, {"permission_codes": ["MANAGE_VPC", "MANAGE_AWS_TAGS"]})

        self.assertEqual(response.status_code, 400)

        perms = web_permissions.load_permissions(user_id, "EMPLOYEE", self.real.cursor())

        self.assertFalse(perms.allows("MANAGE_VPC"))

    def test_deny_rule_overrides_role_default(self):

        user_id = self.create_employee()["user_id"]

        response = self.call("post", f"/api/admin/users/{user_id}/permissions", {
            "permission_code": "RUN_AUDIT",
            "effect": "DENY",
        })

        self.assertEqual(response.status_code, 201)

        perms = web_permissions.load_permissions(user_id, "EMPLOYEE", self.real.cursor())

        self.assertFalse(perms.allows("RUN_AUDIT"))
        self.assertTrue(perms.allows("VIEW_DASHBOARD"))

    def test_admin_cannot_receive_user_permissions(self):

        response = self.call(
            "post",
            f"/api/admin/users/{self.admin.UserID}/permissions",
            {"permission_code": "MANAGE_VPC"},
        )

        self.assertEqual(response.status_code, 409)

    def test_update_user_rules(self):

        user_id = self.create_employee()["user_id"]

        url = f"/api/admin/users/{user_id}"

        response = self.call("patch", url, {"full_name": "  Tên   Mới  "})

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["data"]["full_name"], "Tên Mới")

        response = self.call("patch", url, {"is_active": False})

        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            self.last_activity("USER_DISABLED")["changes"]["is_active"],
            {"before": True, "after": False},
        )

        self.assertEqual(self.call("patch", url, {"username": "hack"}).status_code, 400)
        self.assertEqual(self.call("patch", url, {"is_active": "no"}).status_code, 400)
        self.assertEqual(self.call("patch", "/api/admin/users/999999999", {"is_active": True}).status_code, 404)

    def test_admin_cannot_demote_or_disable_self(self):

        url = f"/api/admin/users/{self.admin.UserID}"

        self.assertEqual(self.call("patch", url, {"role": "EMPLOYEE"}).status_code, 403)
        self.assertEqual(self.call("patch", url, {"is_active": False}).status_code, 403)
        self.assertEqual(
            self.call("post", f"{url}/reset-password").status_code, 403
        )

    def test_role_change_revokes_user_permissions(self):

        user_id = self.create_employee()["user_id"]

        self.call("post", f"/api/admin/users/{user_id}/permissions",
                  {"permission_code": "MANAGE_SUBNETS"})

        response = self.call("patch", f"/api/admin/users/{user_id}", {"role": "ADMIN"})

        self.assertEqual(response.status_code, 200)

        log = self.last_activity("USER_ROLE_CHANGED")

        self.assertEqual(log["revoked_user_permissions"], 1)

        cursor = self.real.cursor()
        cursor.execute(
            "SELECT COUNT(*) FROM dbo.UserPermissions WHERE UserID = ? AND IsActive = 1",
            (user_id,)
        )

        self.assertEqual(cursor.fetchone()[0], 0)

    def test_reset_password(self):

        user_id = self.create_employee()["user_id"]

        cursor = self.real.cursor()

        cursor.execute("UPDATE dbo.Users SET MustChangePassword = 0 WHERE UserID = ?", (user_id,))
        cursor.execute("SELECT PasswordHash FROM dbo.Users WHERE UserID = ?", (user_id,))
        old_hash = cursor.fetchone()[0]

        response = self.call("post", f"/api/admin/users/{user_id}/reset-password")

        self.assertEqual(response.status_code, 200)

        temp = response.get_json()["data"]["temporary_password"]

        cursor.execute(
            "SELECT PasswordHash, MustChangePassword FROM dbo.Users WHERE UserID = ?",
            (user_id,)
        )
        row = cursor.fetchone()

        self.assertNotEqual(row.PasswordHash, old_hash)
        self.assertTrue(row.MustChangePassword)
        self.assertNotIn(temp, json.dumps(self.last_activity("USER_PASSWORD_RESET")))

    def test_real_session_and_pages(self):
        """Khong mock: nap tai khoan, quyen va render trang tu SQL Server that.
        (Hoi quy loi pyodbc khong doc duoc cot DATETIMEOFFSET.)"""

        row = web_access.load_user(self.admin.UserID)

        self.assertEqual(row.UserID, self.admin.UserID)

        for url in ("/admin/dashboard", "/admin/users", "/admin/activity",
                    "/admin/profile", "/api/me"):

            response = self.client.get(url)

            self.assertEqual(response.status_code, 200, url)

        self.assertEqual(self.client.get("/").status_code, 302)

    def test_read_endpoints(self):

        self.create_employee()

        for url in (
            "/api/admin/users?q=phase2&role=EMPLOYEE&status=active",
            "/api/admin/permissions/catalog",
            "/api/admin/activity?action=USER_&page=1&page_size=10",
            "/api/admin/activity/verify",
            "/api/admin/logins?result=failure",
            "/api/admin/overview",
        ):
            response = self.client.get(url)
            self.assertEqual(response.status_code, 200, (url, response.get_json()))

        users = self.client.get("/api/admin/users?q=phase2.test").get_json()["data"]

        self.assertEqual(users["total"], 1)

        self.assertEqual(
            self.client.get("/api/admin/activity/verify").get_json()["data"]["integrity"],
            "PASS",
        )

        for url in (
            "/api/admin/users?page=0",
            "/api/admin/users?page_size=1000",
            "/api/admin/users?status=deleted",
            "/api/admin/activity?date_from=2026-13-45",
            "/api/admin/activity?action=DROP%20TABLE",
        ):
            self.assertEqual(self.client.get(url).status_code, 400, url)


if __name__ == "__main__":
    unittest.main(verbosity=2)
