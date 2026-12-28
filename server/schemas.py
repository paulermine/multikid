"""Version 1 HTTP/WS payload validation. OpenAPI is generated from these models."""
import re
from datetime import date, datetime
from typing import Literal
from pydantic import BaseModel, ConfigDict, Field, field_validator

CATEGORIES = {"educational", "entertainment", "social", "games", "age_restricted", "unclassified"}
EVENT_TYPES = {"app_start", "app_stop", "domain_query", "blocked_app", "blocked_domain", "quota_warning", "locked", "unlock_request", "override_granted"}


def domain(value):
    if not isinstance(value, str) or any(x in value for x in "/:@?# "):
        raise ValueError("Use a domain name, without URL, port or credentials")
    try:
        result = value.rstrip(".").encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ValueError("Invalid domain") from exc
    if not 1 <= len(result) <= 253 or not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", x) for x in result.split(".")):
        raise ValueError("Invalid domain")
    return result


def registrable(value):
    from publicsuffix2 import get_sld
    host = domain(value)
    labels = host.split(".")
    # Reserved test domains are not in the bundled PSL. Never return their subdomains.
    if labels[-1] in {"example", "test", "invalid", "localhost"}:
        return ".".join(labels[-2:])
    return get_sld(host) or ".".join(labels[-2:])


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Login(StrictModel):
    username: str = Field(min_length=1, max_length=100)
    password: str = Field(min_length=1, max_length=256)


class ChildCreate(StrictModel):
    name: str = Field(min_length=1, max_length=80)


class EnrollCode(StrictModel):
    child_id: int = Field(gt=0)


class Enroll(StrictModel):
    code: str = Field(pattern=r"^[A-Z2-9]{8}$")
    fingerprint: str = Field(min_length=8, max_length=1024)


class Refresh(StrictModel):
    device_id: str
    refresh_token: str = Field(min_length=20, max_length=200)


class AppRule(StrictModel):
    name: str = Field(min_length=1, max_length=200)
    sha256: str = Field(pattern=r"^[a-fA-F0-9]{64}$")
    action: Literal["allow", "block"]
    group: Literal["study", "games", "general"] = "general"

    @field_validator("name")
    @classmethod
    def basename(cls, value):
        if any(x in value for x in "/\\:\n\r"):
            raise ValueError("Use executable basename")
        return value.lower()


class PolicyInput(StrictModel):
    quota_weekday_min: int = Field(default=90, ge=0, le=1440)
    quota_weekend_min: int = Field(default=120, ge=0, le=1440)
    schedule: list[list[bool]] = Field(default_factory=lambda: [[True] * 48 for _ in range(7)])
    restricted_sites: list[str] = Field(default_factory=list, max_length=1000)
    app_rules: list[AppRule] = Field(default_factory=list, max_length=200)
    app_group_budgets_min: dict[str, int | None] = Field(default_factory=lambda: {"study": None, "games": 45})
    quiet_hours: dict[str, str] = Field(default_factory=lambda: {"start": "21:00", "end": "07:00"})
    expires_days: int = Field(default=7, ge=1, le=30)

    @field_validator("schedule", mode="before")
    @classmethod
    def matrix(cls, value):
        if not isinstance(value, list) or len(value) != 7 or any(not isinstance(row, list) or len(row) != 48 or any(type(x) is not bool for x in row) for row in value):
            raise ValueError("Schedule must contain 7 × 48 booleans")
        return value

    @field_validator("restricted_sites")
    @classmethod
    def sites(cls, value):
        return sorted(set(domain(x) for x in value))

    @field_validator("app_group_budgets_min")
    @classmethod
    def budgets(cls, value):
        allowed = {"study", "games", "general"}
        if not isinstance(value, dict) or set(value) - allowed:
            raise ValueError("Unknown app group budget")
        for key, mins in value.items():
            if mins is not None and (type(mins) is not int or not 0 <= mins <= 1440):
                raise ValueError(f"Budget for {key} must be null or 0–1440 minutes")
        return value

    @field_validator("quiet_hours")
    @classmethod
    def quiet(cls, value):
        if set(value) != {"start", "end"} or any(not re.fullmatch(r"(?:[01][0-9]|2[0-3]):[0-5][0-9]", x) for x in value.values()):
            raise ValueError("quiet_hours requires HH:MM start and end")
        return value


class SiteInput(StrictModel):
    child_id: int | None = Field(default=None, gt=0)
    domain: str
    category: str = "unclassified"

    @field_validator("domain")
    @classmethod
    def host(cls, value):
        return domain(value)

    @field_validator("category")
    @classmethod
    def category_check(cls, value):
        if value not in CATEGORIES:
            raise ValueError("Unknown category")
        return value


class EventInput(StrictModel):
    ts: datetime
    device_id: str = Field(max_length=80)
    child_id: int = Field(gt=0)
    type: Literal["app_start", "app_stop", "domain_query", "blocked_app", "blocked_domain", "quota_warning", "locked", "unlock_request", "override_granted"]
    subject: str = Field(max_length=253)
    duration_sec: float = Field(ge=0, le=86400, allow_inf_nan=False)
    policy_id: int = Field(ge=1)

    @field_validator("ts")
    @classmethod
    def timezone_required(cls, value):
        if value.tzinfo is None:
            raise ValueError("Timestamp must include timezone")
        return value

    @field_validator("subject")
    @classmethod
    def private_subject(cls, value):
        if any(x in value for x in "/\\:@?#\n\r"):
            raise ValueError("Subject may contain only an app basename or domain, never a URL")
        return value


class EventBatch(StrictModel):
    batch_id: str = Field(min_length=8, max_length=100)
    events: list[EventInput] = Field(min_length=1, max_length=500)


class Heartbeat(StrictModel):
    policy_version: int = Field(ge=0)
    used_sec: float = Field(ge=0, le=86400, allow_inf_nan=False)
    status: str = Field(default="online", max_length=30)
    ui_visible: bool = True
    usage_date: date | None = None


class CommandInput(StrictModel):
    child_id: int = Field(gt=0)
    kind: Literal["lock", "unlock", "add_time"]
    data: dict = Field(default_factory=dict)

    @field_validator("data")
    @classmethod
    def bounded(cls, value):
        if set(value) - {"seconds"} or ("seconds" in value and (type(value["seconds"]) is not int or not 1 <= value["seconds"] <= 7200)):
            raise ValueError("Command seconds must be an integer from 1 to 7200")
        return value


class Resolve(StrictModel):
    approved: bool
    seconds: int = Field(default=900, ge=60, le=7200)


class ChildAccount(StrictModel):
    username: str = Field(min_length=1, max_length=100)
    password: str = Field(min_length=10, max_length=256)
