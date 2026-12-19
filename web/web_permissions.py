"""Phan quyen chi tiet - Phase 2.

Mo hinh:
    Quyen hieu luc = RolePermissions(Role)  [ALLOW, khong gioi han pham vi]
                   + UserPermissions ALLOW   [co the gioi han pham vi]
                   - UserPermissions DENY    [DENY luon thang]

Pham vi (NULL = moi gia tri): AccountID, Region, ResourceType,
ResourceID, ActionType.

ADMIN co toan bo quyen (khong the tu thu hoi bang UserPermissions).
"""

import re

from contextlib import closing
from dataclasses import dataclass, field

from database.database import get_connection


SCOPE_FIELDS = (
    "account_id",
    "region",
    "resource_type",
    "resource_id",
    "action_type",
)

ACCOUNT_PATTERN = re.compile(r"^[0-9]{12}$")
REGION_PATTERN = re.compile(r"^[a-z]{2}(-gov)?-[a-z]+-[0-9]$")
RESOURCE_TYPE_PATTERN = re.compile(r"^[A-Za-z][A-Za-z0-9_]{1,49}$")
RESOURCE_ID_PATTERN = re.compile(r"^[a-z]+-[0-9a-f]{8,17}$")
ACTION_TYPE_PATTERN = re.compile(r"^[A-Z][A-Z_]{1,49}$")

SCOPE_PATTERNS = {
    "account_id": ACCOUNT_PATTERN,
    "region": REGION_PATTERN,
    "resource_type": RESOURCE_TYPE_PATTERN,
    "resource_id": RESOURCE_ID_PATTERN,
    "action_type": ACTION_TYPE_PATTERN,
}


@dataclass(frozen=True)
class PermissionRule:

    code: str
    effect: str
    account_id: str = None
    region: str = None
    resource_type: str = None
    resource_id: str = None
    action_type: str = None

    def matches(self, scope, wildcard_request):
        """Rule khop voi request.

        wildcard_request=True: request khong neu gia tri pham vi -> chi can
        rule tuong ung co ton tai (dung cho ALLOW o muc trang / API doc).
        """

        for name in SCOPE_FIELDS:

            rule_value = getattr(self, name)
            request_value = scope.get(name)

            if rule_value is None:
                continue

            if request_value is None:
                if wildcard_request:
                    continue
                return False

            if rule_value != request_value:
                return False

        return True


@dataclass
class EffectivePermissions:

    role: str
    rules: list = field(default_factory=list)

    @property
    def is_admin(self):

        return self.role == "ADMIN"

    def allows(self, code, **scope):

        unknown = set(scope) - set(SCOPE_FIELDS)

        if unknown:
            raise ValueError(f"Unknown scope fields: {sorted(unknown)}")

        if self.is_admin:
            return True

        for rule in self.rules:
            if (
                rule.code == code
                and rule.effect == "DENY"
                and rule.matches(scope, wildcard_request=False)
            ):
                return False

        return any(
            rule.code == code
            and rule.effect == "ALLOW"
            and rule.matches(scope, wildcard_request=True)
            for rule in self.rules
        )

    def codes(self):

        return sorted({
            rule.code
            for rule in self.rules
            if rule.effect == "ALLOW" and self.allows(rule.code)
        })


def load_permissions(user_id, role, cursor=None):

    if role == "ADMIN":
        return EffectivePermissions(role=role)

    if cursor is None:

        with closing(get_connection()) as connection:
            with closing(connection.cursor()) as own_cursor:
                return load_permissions(user_id, role, own_cursor)

    cursor.execute(
        """
        SELECT PermissionCode, 'ALLOW', NULL, NULL, NULL, NULL, NULL
        FROM dbo.RolePermissions
        WHERE Role = ?

        UNION ALL

        SELECT PermissionCode, Effect, AccountID, Region,
               ResourceType, ResourceID, ActionType
        FROM dbo.UserPermissions
        WHERE UserID = ? AND IsActive = 1
        """,
        (role, user_id)
    )

    rules = [
        PermissionRule(
            code=row[0],
            effect=row[1],
            account_id=row[2],
            region=row[3],
            resource_type=row[4],
            resource_id=row[5],
            action_type=row[6],
        )
        for row in cursor.fetchall()
    ]

    return EffectivePermissions(role=role, rules=rules)


def load_catalog(cursor=None):

    if cursor is None:

        with closing(get_connection()) as connection:
            with closing(connection.cursor()) as own_cursor:
                return load_catalog(own_cursor)

    cursor.execute(
        """
        SELECT PermissionCode, DisplayName, Category,
               Description, SupportsScope
        FROM dbo.Permissions
        ORDER BY SortOrder
        """
    )

    return [
        {
            "code": row.PermissionCode,
            "name": row.DisplayName,
            "category": row.Category,
            "description": row.Description,
            "supports_scope": bool(row.SupportsScope),
        }
        for row in cursor.fetchall()
    ]


def normalize_scope(payload, supports_scope):
    """Kiem tra va chuan hoa pham vi tu du lieu nguoi dung gui len."""

    scope = {}

    for name in SCOPE_FIELDS:

        value = payload.get(name)

        if value in (None, ""):
            scope[name] = None
            continue

        if not isinstance(value, str):
            raise ValueError(f"Phạm vi không hợp lệ: {name}")

        value = value.strip()

        if not SCOPE_PATTERNS[name].fullmatch(value):
            raise ValueError(f"Phạm vi không hợp lệ: {name}")

        scope[name] = value

    if not supports_scope and any(scope.values()):
        raise ValueError("Quyền này không hỗ trợ giới hạn phạm vi.")

    return scope
