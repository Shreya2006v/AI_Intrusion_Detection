"""Typed Pydantic schemas for normalized events, rule matches, and correlated incidents."""

from datetime import datetime
from typing import Literal, Optional

from pydantic import BaseModel, Field

SourceFormat = Literal["apache_combined", "nginx", "jsonl"]
UserIdentityTrust = Literal["unverified_log_field", "absent"]
AuthOutcome = Literal["success", "failure", "not_applicable", "unknown"]
RuleCategory = Literal[
    "sqli",
    "xss",
    "path_traversal",
    "auth_failure_burst",
    "auth_request_burst",
    "dir_scan",
]
SeverityLevel = Literal["Low", "Medium", "High", "Critical"]
IncidentStatus = Literal["open", "acknowledged", "resolved", "false_positive"]


class NormalizedEvent(BaseModel):
    event_id: str
    ingestion_id: str
    line_number: int = Field(..., ge=1)
    line_hash: str
    original_line_length: int = Field(..., ge=0)
    raw_line_truncated: bool
    source_format: SourceFormat
    timestamp_utc: datetime
    timestamp_parsed: bool
    src_ip: str
    target_service: str
    reported_user: Optional[str] = None
    user_identity_trust: UserIdentityTrust
    method: str
    raw_path: str = Field(..., max_length=2048)
    normalized_path: str
    query_string: str = Field(..., max_length=4096)
    decoded_query: str
    encoding_depth: int = Field(..., ge=0, le=2)
    malformed_encoding: bool
    status_code: Optional[int] = Field(default=None, ge=100, le=599)
    auth_outcome: AuthOutcome
    user_agent: Optional[str] = Field(default=None, max_length=512)
    raw_line: str = Field(..., max_length=8192)


class RuleMatch(BaseModel):
    hit_id: str
    event_id: str
    rule_id: str
    rule_version: str
    category: RuleCategory
    matched_field: str
    matched_span: str = Field(..., max_length=256)
    explanation: str


class Incident(BaseModel):
    incident_id: str
    ingestion_id: str
    dedup_key: str
    ruleset_version: str
    title: str
    category: RuleCategory
    src_ip: str
    target_service: str
    reported_user: Optional[str] = None
    user_identity_trust: UserIdentityTrust
    first_seen_utc: datetime
    last_seen_utc: datetime
    event_count: int = Field(..., ge=1)
    distinct_paths: int = Field(..., ge=1)
    rule_ids: list[str]
    is_multi_category_source: bool = False
    risk_score: int = Field(..., ge=0, le=100)
    severity: SeverityLevel
    score_breakdown: dict[str, int]
    status: IncidentStatus = "open"
    recommended_action: str
    ai_summary: Optional[str] = None


class CorrelationResult(BaseModel):
    stateful_hits: list[RuleMatch]
    incidents: list[Incident]
    incident_event_links: list[tuple[str, str]]
    correlation_incomplete: bool = False
    correlation_overflow_count: int = 0
