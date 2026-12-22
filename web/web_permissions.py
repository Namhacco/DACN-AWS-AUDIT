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

def canonical_resource_type(value):
    """'SecurityGroup', 'security_group', 'security-group' -> 'securitygroup'."""

    return re.sub(r"[^a-z0-9]", "", value.lower()) if isinstance(value, str) else value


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
        Gia tri request co the la tuple cac ten tuong duong (vd. action_type =
        (ma hanh dong, loai thao tac)): khop neu rule trung mot trong so do.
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

            candidates = request_value if isinstance(request_value, tuple) else (request_value,)

            if name == "resource_type":
                rule_value = canonical_resource_type(rule_value)
                candidates = tuple(canonical_resource_type(v) for v in candidates)

            if rule_value not in candidates:
                return False

        return True


@dataclass
class EffectivePermissions:

    role: str
    rules: list = field(default_factory=list)

    @property
    def is_admin(self):

        return self.role == "ADMIN"

    def allows(self, code, strict=False, **scope):
        """strict=True (khi tao/duyet/thuc thi thay doi): ALLOW co gioi han pham vi
        chi khop khi request neu dung gia tri do; request thieu gia tri -> khong khop."""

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
            and rule.matches(scope, wildcard_request=not strict)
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

        if name == "resource_type":
            value = _known_resource_type(value)

        if name == "action_type":
            _check_action_type(value)

        scope[name] = value

    if not supports_scope and any(scope.values()):
        raise ValueError("Quyền này không hỗ trợ giới hạn phạm vi.")

    return scope


def _known_resource_type(value):
    """Doi ve gia tri Resource Type ma Execution Engine dung (vd. security_group)."""

    from aws_management import actions

    for known in actions.resource_types():
        if canonical_resource_type(known) == canonical_resource_type(value):
            return known

    raise ValueError("Phạm vi không hợp lệ: resource_type")


def _check_action_type(value):
    """Action Type phai la loai thao tac (CREATE/MODIFY/...) hoac ma hanh dong co that."""

    from aws_management import actions

    if value not in actions.ACTION_VERBS and value not in actions.CATALOG:
        raise ValueError("Phạm vi không hợp lệ: action_type")
