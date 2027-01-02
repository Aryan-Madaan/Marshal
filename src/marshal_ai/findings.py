"""Security alerts a cloud, or another tool, has already raised, read from its JSON export.

AWS Security Hub (ASFF and OCSF) and GuardDuty, Microsoft Defender for Cloud, Google Security Command Center,
Oracle Cloud Guard, Alibaba Security Center, and OCSF findings from anything else. `marshal_ai.logs.read_logs`
reads them and `marshal_ai.defend.detect` shows them. Marshal does not judge them again: the severity, the
title and the advice are the vendor's own words, cut short and made safe to print.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any, Callable, Optional

from marshal_ai._fields import _clean, _dict, _epoch, _flat, _list

__all__ = ["VendorAlert"]

# The report's order, from the vendor's own word. A word not listed here is shown as the vendor wrote it.
_RANK = {"critical": "critical", "fatal": "critical", "high": "high", "serious": "high", "medium": "medium",
         "suspicious": "medium"}


@dataclass(frozen=True)
class VendorAlert:
    """One alert as its vendor raised it. Satisfies `AuditableEvent`."""

    timestamp: float  # when the vendor last updated or saw it
    principal_id: str  # the resource it is about
    vendor: str
    finding_id: str  # the same alert exported twice has the same one
    title: str
    severity: str  # "critical" | "high" | "medium" | "low", for ordering only
    vendor_severity: str  # the vendor's word, "" if it gave none
    description: str = ""
    advice: str = ""
    closed: bool = False  # the vendor marks it resolved, suppressed, archived, muted or passed

    def to_dict(self) -> dict[str, Any]:
        return {"kind": "vendor_alert", **asdict(self)}


def _alert(
    at: Any, vendor: Any, finding_id: Any, title: Any, severity: Any, resource: Any, closed: bool,
    description: Any = "", advice: Any = "",
) -> list[VendorAlert]:
    word = _clean(severity, 40)
    title, resource = _clean(title), _clean(resource, 512)
    return [VendorAlert(
        _epoch(at), resource or "unknown resource", _clean(vendor), _clean(finding_id, 512) or f"{title} {resource}",
        title or "(no title)", _RANK.get(word.split(" ")[0].lower(), "low"), word, _clean(description, 600),
        _clean(advice, 600), closed,
    )]


def _first(value: Any) -> dict:
    items = _list(value)
    return _dict(items[0]) if items else {}


def _asff(record: dict) -> list[VendorAlert]:
    severity = _dict(record.get("Severity"))
    word = severity.get("Label")
    if not word and isinstance(severity.get("Normalized"), int):
        score = severity["Normalized"]
        word = ("CRITICAL" if score >= 90 else "HIGH" if score >= 70 else "MEDIUM" if score >= 40
                else "LOW" if score >= 1 else "INFORMATIONAL")
    advice = _dict(_dict(record.get("Remediation")).get("Recommendation"))
    closed = (
        _dict(record.get("Workflow")).get("Status") in ("RESOLVED", "SUPPRESSED")
        or record.get("RecordState") == "ARCHIVED"
        or _dict(record.get("Compliance")).get("Status") == "PASSED"
    )
    product = record.get("ProductName") or str(record.get("ProductArn")).rsplit("/", 1)[-1]
    return _alert(
        record.get("UpdatedAt"), f"AWS Security Hub ({product})", record.get("Id"), record.get("Title"), word,
        _first(record.get("Resources")).get("Id"), closed, record.get("Description"),
        " ".join(filter(None, (str(advice.get("Text") or ""), str(advice.get("Url") or "")))),
    )


def _guardduty(record: dict) -> list[VendorAlert]:
    found = _flat(record)
    score = found["severity"]
    if isinstance(score, bool) or not isinstance(score, (int, float)):
        raise TypeError("GuardDuty severity is a number")
    band = "Critical" if score >= 9 else "High" if score >= 7 else "Medium" if score >= 4 else "Low"
    resource = _flat(found.get("resource"))
    what = (_flat(resource.get("instancedetails")).get("instanceid")
            or _flat(resource.get("accesskeydetails")).get("username")
            or _flat(_first(resource.get("s3bucketdetails"))).get("name")
            or resource.get("resourcetype"))
    return _alert(
        found.get("updatedat"), "AWS GuardDuty", found.get("arn"), found.get("title"), f"{band} ({score})", what,
        _flat(found.get("service")).get("archived") is True, found.get("description"),
    )


def _ocsf(record: dict) -> list[VendorAlert]:
    info = _dict(record.get("finding_info") or record.get("finding")) or _first(record.get("finding_info_list"))
    product = _dict(_dict(record.get("metadata")).get("product"))
    resource = _first(record.get("resources")) or _dict(record.get("resource"))
    severity_id = record.get("severity_id")
    word = {1: "Informational", 2: "Low", 3: "Medium", 4: "High", 5: "Critical", 6: "Fatal"}.get(severity_id)
    # status_id: Suppressed, Resolved, Archived, Deleted. compliance.status_id 1 is a check that passed.
    closed = record.get("status_id") in (3, 4, 5, 6) or _dict(record.get("compliance")).get("status_id") == 1
    remediation = _dict(record.get("remediation"))
    references = _list(remediation.get("references"))
    vendor = " ".join(filter(None, (str(product.get("vendor_name") or ""), str(product.get("name") or ""))))
    return _alert(
        info.get("modified_time") or record.get("time") or record.get("time_dt"), vendor or "an OCSF source",
        info.get("uid"), info.get("title") or record.get("message"), word or record.get("severity"),
        resource.get("uid") or resource.get("name"), closed, info.get("desc") or record.get("message"),
        remediation.get("desc") or (references[0] if references else ""),
    )


def _defender(record: dict) -> list[VendorAlert]:
    alert = _dict(record.get("properties")) or record  # the REST API nests them; the CLI does not
    return _alert(
        alert.get("timeGeneratedUtc") or alert.get("endTimeUtc"), "Microsoft Defender for Cloud",
        record.get("id") or alert.get("systemAlertId"), alert.get("alertDisplayName"), alert.get("severity"),
        alert.get("compromisedEntity"), alert.get("status") in ("Resolved", "Dismissed"), alert.get("description"),
        " ".join(str(step) for step in _list(alert.get("remediationSteps"))[:10]),
    )


def _scc(record: dict) -> list[VendorAlert]:
    finding = _dict(record.get("finding")) or record
    return _alert(
        finding.get("eventTime") or finding.get("createTime"), "Google Security Command Center", finding.get("name"),
        finding.get("category"), finding.get("severity"), finding.get("resourceName"),
        finding.get("state") == "INACTIVE" or finding.get("mute") == "MUTED", finding.get("description"),
        finding.get("nextSteps"),
    )


def _cloud_guard(record: dict) -> list[VendorAlert]:
    problem = _flat(record)
    return _alert(
        problem.get("timelastdetected"), "Oracle Cloud Guard", problem.get("id"), problem.get("detectorruleid"),
        problem.get("risklevel"), problem.get("resourcename") or problem.get("resourceid"),
        problem.get("lifecycledetail") in ("RESOLVED", "DISMISSED", "DELETED")
        or problem.get("lifecyclestate") == "INACTIVE",
        problem.get("description"), problem.get("recommendation"),
    )


def _alibaba_alert(record: dict) -> list[VendorAlert]:
    return _alert(
        record.get("LastTimeStamp") or record.get("OccurrenceTimeStamp"), "Alibaba Security Center",
        record.get("AlarmUniqueInfo") or str(record.get("Id") or ""),
        record.get("AlarmEventNameDisplay") or record.get("AlarmEventName"), record.get("Level"),
        record.get("InstanceName") or record.get("InstanceId"),
        # Ignored, false positive, handled, expired, false positive by the system.
        record.get("EventStatus") in (2, 8, 32, 64, 604), record.get("Desc"),
    )


def _alert_parser(record: dict) -> Optional[Callable[[dict], list[VendorAlert]]]:
    if "ProductArn" in record and "Title" in record:
        return _asff
    if record.get("class_uid") in range(2001, 2008):  # OCSF's Findings category
        return _ocsf
    if ("AlarmEventName" in record or "AlarmEventNameDisplay" in record) and "Level" in record:
        return _alibaba_alert
    finding = _dict(record.get("finding")) or record
    if "/findings/" in str(finding.get("name")) and "category" in finding:
        return _scc
    if "alertDisplayName" in (_dict(record.get("properties")) or record):
        return _defender
    # Looked for by name first: this runs on every log record, and flattening each one would be the main cost.
    if "risk-level" in record or "riskLevel" in record:
        return _cloud_guard if "lifecycledetail" in _flat(record) else None
    if "Arn" in record or "arn" in record:
        return _guardduty if {"accountid", "severity", "service", "type", "title"} <= _flat(record).keys() else None
    return None
