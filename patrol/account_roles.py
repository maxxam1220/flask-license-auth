"""Personnel choices; inspector titles select point teams, never admin routes."""
from typing import NamedTuple


class AccountChoice(NamedTuple):
    label: str
    role: str
    category: str | None
    manager_title: bool = False
    engineering_title: bool = False


ACCOUNT_CHOICES = {
    "safety": AccountChoice("職安巡檢員", "inspector", "safety"),
    "general_executor": AccountChoice("總務執行人員", "executor", "general"),
    "general": AccountChoice("總務巡檢員", "inspector", "general"),
    "general_manager": AccountChoice("總務管理員", "inspector", "general", True),
    "engineering": AccountChoice("工務巡檢員", "inspector", "general", False, True),
    "quality_auditor": AccountChoice("品管稽核員", "quality_auditor", None),
    "production_worker": AccountChoice("製造報工員", "production_worker", None),
    "packaging_line": AccountChoice("包裝產線", "packaging_line", None),
    "packaging_admin": AccountChoice("包裝行政", "packaging_admin", None),
    "packaging_supervisor": AccountChoice("包裝主管", "packaging_supervisor", None),
    "manager": AccountChoice("管理員", "manager", None),
    "admin": AccountChoice("系統管理員", "admin", None),
}
ACCOUNT_ROLE_LABELS = {key: choice.label for key, choice in ACCOUNT_CHOICES.items()}
_CHOICE_KEYS = {(c.role, c.category, c.manager_title, c.engineering_title): key for key, c in ACCOUNT_CHOICES.items()}
_PACKAGING_STATUS_ROLES = ("packaging_admin", "packaging_supervisor")


def is_workspace_admin(user):
    """Full patrol operations only. System settings still require the admin role."""
    return bool(user and user.role in ("admin", "manager"))


def is_production_worker(user):
    return bool(user and user.role == "production_worker")


def is_quality_auditor(user):
    return bool(user and user.role == "quality_auditor")


def is_packaging_user(user):
    return bool(user and (user.role == "packaging_line" or user.role in _PACKAGING_STATUS_ROLES))


def can_access_scales(user):
    return is_workspace_admin(user) or is_packaging_user(user)


def can_view_scale_status(user):
    return bool(user and (is_workspace_admin(user) or user.role in _PACKAGING_STATUS_ROLES))


def account_role_choice(account):
    if account is None:
        return None
    if is_workspace_admin(account):
        return account.role
    titled = account.role == "inspector" and account.patrol_category == "general" and bool(account.general_manager_title)
    engineering = account.role == "inspector" and account.patrol_category == "general" and bool(account.engineering_inspector_title)
    return _CHOICE_KEYS.get((account.role, account.patrol_category, titled, engineering))


def role_label(account):
    return ACCOUNT_ROLE_LABELS.get(account_role_choice(account), "尚未指派")
