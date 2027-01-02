"""Read log files a customer exported from their cloud, code host and servers.

    from marshal_ai.defend import detect
    from marshal_ai.logs import read_logs

    read = read_logs("cloudtrail-folder/")     # a file or a folder; no credentials, no network
    detections = detect({"aws": read.events})  # check read.problems before trusting "nothing found"

AWS CloudTrail, Azure Activity Log, Microsoft Entra sign-in logs, Google Cloud Audit Logs, the GitHub
organisation audit log and Linux sshd `auth.log`/`secure`, recognised by content, plain or gzip.

Only what a rule uses is kept. A raw record is never stored: request parameters contain secrets. Everything
in these files can be chosen by an attacker, so each kept string is cut short and made safe to print, reading
is bounded, and whatever cannot be read or recognised is reported instead of skipped.

A classic syslog time ("Jan  2 10:00:00") has no year and no zone. It is read as UTC, in the latest year that
does not put it after the file's modification time, so copy logs with their times preserved (`cp -p`).
"""

from __future__ import annotations

import gzip
import json
import os
import re
import stat
import zlib
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, BinaryIO, Callable, Iterator, Optional, Union

from marshal_ai._terminal import _terminal_safe

__all__ = ["LogEvent", "LogRead", "read_logs"]

MAX_DOCUMENT_BYTES = 128 * 1024 * 1024  # one JSON document is parsed whole
MAX_STREAM_BYTES = 2 * 1024 * 1024 * 1024  # a line format, after decompression
MAX_SYSLOG_LINE = 64 * 1024
MAX_EVENTS = 1_000_000  # kept events, over one read_logs call
_MAX_REPEATS = 1000  # "message repeated N times" counts at most this often

# Ports where being reachable from the whole internet is rarely meant: remote login, databases, admin APIs.
_ADMIN_PORTS = (22, 23, 1433, 1521, 2375, 3306, 3389, 5432, 5984, 6379, 9200, 11211, 27017)
_EVERYWHERE = ("0.0.0.0/0", "::/0")


@dataclass(frozen=True)
class LogEvent:
    """One thing that happened, as far as the rules need to know. Satisfies `AuditableEvent`.

    `action` is "signin" (a password could have been guessed), "key_signin", "denied", "logging_off",
    "admin", "key_for_other", "grant" (only telling after a suspicious sign-in), "public", "secret_read",
    "delete" or "other" (kept because the root user did it). `name` is the vendor's own operation name."""

    timestamp: float
    principal_id: str  # the account that did it
    action: str
    outcome: str  # "success" | "failure"
    source: str = ""  # address
    provider: str = ""  # "aws" | "azure" | "entra" | "gcp" | "github" | "ssh"
    name: str = ""
    target: str = ""
    event_id: str = ""  # the same event delivered twice has the same one
    root: bool = False  # the AWS root user, or root by password over ssh
    automatic: bool = False  # a cloud service acting itself: bursts from it say nothing
    console: bool = False  # made by a web console page, which is refused many things just by loading
    terraform: bool = False  # the caller's user agent names Terraform (Google Cloud only; the caller chooses it)

    def to_dict(self) -> dict[str, Any]:
        return {"kind": "log", **asdict(self)}


@dataclass
class LogRead:
    """What `read_logs` got. Anything in `problems` means the events do not cover everything it was given."""

    events: list[LogEvent] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)
    files: int = 0
    records: int = 0  # records or lines understood, whether or not a rule uses them
    unreadable: int = 0  # records or lines that were not understood
    first: Optional[float] = None
    last: Optional[float] = None
    assumed_utc: bool = False  # some times had no year or zone

    def _saw(self, at: float) -> None:
        self.records += 1
        self.first = at if self.first is None else min(at, self.first)
        self.last = at if self.last is None else max(at, self.last)


# --- field helpers ---------------------------------------------------------------------------------


def _clean(value: Any) -> str:
    """A string from a log, short and unable to break or forge a printed line."""
    if not isinstance(value, str):
        return ""
    text = _terminal_safe(value[:256]).replace("\u2028", " ").replace("\u2029", " ")
    return text.encode("utf-8", "backslashreplace").decode("utf-8")


def _dict(value: Any) -> dict:
    """A nested object, whether logged as one or as JSON text; {} for anything else."""
    if isinstance(value, str) and value.lstrip().startswith("{"):
        try:
            value = json.loads(value)
        except (ValueError, RecursionError):
            return {}
    return value if isinstance(value, dict) else {}


def _list(value: Any) -> list:
    return value if isinstance(value, list) else []


def _epoch(value: Any) -> float:
    """ISO 8601 text, or GitHub's milliseconds. Raises ValueError for anything else."""
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        at = value / 1000.0
    elif isinstance(value, str):
        moment = datetime.fromisoformat(value)
        at = (moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)).timestamp()
    else:
        raise ValueError("no time")
    if not 0 < at < 10_000_000_000:
        raise ValueError("time out of range")
    return at


def _event(at: float, account: Any, action: str, provider: str, outcome: str = "success", **extra: Any) -> LogEvent:
    for name in ("source", "name", "target", "event_id"):
        extra[name] = _clean(extra.get(name))
    return LogEvent(at, _clean(account) or "unknown", action, outcome, provider=provider, **extra)


def _covers(low: Any, high: Any) -> list[int]:
    try:
        low, high = int(low), int(high)
    except (TypeError, ValueError, OverflowError):
        return []
    return [port for port in _ADMIN_PORTS if low <= port <= high]


def _span(text: Any) -> list[int]:
    """Admin ports in "*", "22" or "20-30"."""
    if text == "*":
        return list(_ADMIN_PORTS)
    low, _, high = str(text).partition("-")
    return _covers(low, high or low)


def _ports(ports: list[int]) -> str:
    return "all ports" if len(ports) == len(_ADMIN_PORTS) else "port " + ",".join(map(str, sorted(set(ports))))


# --- AWS CloudTrail ----------------------------------------------------------------------------------

_AWS_DELETES = {  # destroys data: operation -> the request parameter naming what
    ("s3", "DeleteBucket"): "bucketName",
    ("rds", "DeleteDBInstance"): "dBInstanceIdentifier",
    ("rds", "DeleteDBCluster"): "dBClusterIdentifier",
    ("dynamodb", "DeleteTable"): "tableName",
    ("elasticfilesystem", "DeleteFileSystem"): "fileSystemId",
    ("kms", "ScheduleKeyDeletion"): "keyId",
}


def _aws_account(identity: dict) -> str:
    account, name = identity.get("accountId"), identity.get("userName")
    if identity.get("type") == "Root":
        return f"arn:aws:iam::{account}:root"
    if identity.get("arn"):
        return identity["arn"]
    if identity.get("type") == "IAMUser" and isinstance(name, str) and name != "HIDDEN_DUE_TO_SECURITY_REASONS":
        return f"arn:aws:iam::{account}:user/{name}"  # a failed sign-in has no ARN; match the successful one
    return identity.get("invokedBy") or identity.get("principalId") or ""


def _public_policy(policy: dict) -> bool:
    statements = policy.get("Statement")
    for statement in statements if isinstance(statements, list) else [statements]:
        statement = _dict(statement)
        who = statement.get("Principal")
        if isinstance(who, dict):
            who = who.get("AWS")
        if (statement.get("Effect") == "Allow" and not statement.get("Condition")
                and (who == "*" or "*" in _list(who))):
            return True
    return False


def _aws_open_ports(request: dict) -> list[int]:
    found: list[int] = []
    for permission in _list(_dict(request.get("ipPermissions")).get("items")):
        permission = _dict(permission)
        cidrs = [_dict(r).get("cidrIp") for r in _list(_dict(permission.get("ipRanges")).get("items"))]
        cidrs += [_dict(r).get("cidrIpv6") for r in _list(_dict(permission.get("ipv6Ranges")).get("items"))]
        if not any(cidr in _EVERYWHERE for cidr in cidrs):
            continue
        protocol = str(permission.get("ipProtocol"))
        if protocol == "-1":
            found += _ADMIN_PORTS
        elif protocol in ("tcp", "6"):
            found += _covers(permission.get("fromPort"), permission.get("toPort"))
    return found


def _aws_change(service: str, name: str, identity: dict, request: dict) -> Optional[tuple[str, str]]:
    """(action, target) for an operation that succeeded and matters."""
    if service == "cloudtrail" and name in ("StopLogging", "DeleteTrail"):
        return "logging_off", request.get("name")
    if service == "iam":
        who = request.get("userName") or request.get("roleName") or request.get("groupName")
        if name in ("AttachUserPolicy", "AttachRolePolicy", "AttachGroupPolicy"):
            admin = str(request.get("policyArn")).endswith(":iam::aws:policy/AdministratorAccess")
            return ("admin" if admin else "grant"), who
        if name == "CreateAccessKey":
            other = request.get("userName") and request.get("userName") != identity.get("userName")
            return ("key_for_other" if other else "grant"), who or identity.get("userName")
        if name in ("PutUserPolicy", "PutRolePolicy", "PutGroupPolicy", "CreateLoginProfile",
                    "UpdateLoginProfile", "AddUserToGroup"):
            return "grant", who
    if service == "s3":
        if name == "DeleteAccountPublicAccessBlock":
            return "public", "the account-wide S3 public access block"
        if name == "PutBucketPolicy" and _public_policy(_dict(request.get("bucketPolicy"))):
            return "public", request.get("bucketName")
    if service == "ec2" and name == "AuthorizeSecurityGroupIngress":
        ports = _aws_open_ports(request)
        if ports:
            return "public", f"{request.get('groupId')} {_ports(ports)}"
    if service == "secretsmanager" and name == "GetSecretValue":
        return "secret_read", request.get("secretId")
    if (service, name) in _AWS_DELETES:
        return "delete", request.get(_AWS_DELETES[service, name])
    return None


def _cloudtrail(record: dict) -> list[LogEvent]:
    at = _epoch(record.get("eventTime"))
    name, source = record["eventName"], record["eventSource"]
    service = source.split(".", 1)[0]
    identity, request = _dict(record.get("userIdentity")), _dict(record.get("requestParameters"))
    account = _aws_account(identity)
    automatic = bool(
        identity.get("invokedBy") or identity.get("type") == "AWSService"
        or record.get("eventType") == "AwsServiceEvent" or "/AWSServiceRoleFor" in str(account)
    )
    root = identity.get("type") == "Root" and not identity.get("invokedBy") and not automatic
    address = record.get("sourceIPAddress")
    common: dict[str, Any] = {
        "source": address, "name": name, "event_id": record.get("eventID"), "root": root, "automatic": automatic,
        "console": str(record.get("sessionCredentialFromConsole")).lower() == "true",
    }
    if name == "ConsoleLogin" and service == "signin":
        result = _dict(record.get("responseElements")).get("ConsoleLogin")
        if result not in ("Success", "Failure"):
            return []
        return [_event(at, account, "signin", "aws", result.lower(), **common)]
    error = record.get("errorCode")
    if error:
        if str(error).endswith("UnauthorizedOperation") or str(error).startswith("AccessDenied"):
            return [_event(at, account, "denied", "aws", "failure", **{**common, "name": f"{service}:{name}"})]
        return []
    change = _aws_change(service, name, identity, request)
    if change is None:
        return [_event(at, account, "other", "aws", **common)] if root else []
    return [_event(at, account, change[0], "aws", target=change[1], **common)]


# --- Azure Activity Log and Entra sign-ins -------------------------------------------------------------

# Owner, User Access Administrator, Role Based Access Control Administrator.
_AZURE_ADMIN_ROLES = (
    "8e3af657-a8ff-443c-a75c-2fe8c4bcb635", "18d7d88d-d35e-4fb5-a5c3-7773c20a72d9",
    "f58310d9-a9f6-439a-9e8d-f62e7b41a168",
)
_AZURE_DELETES = (
    "microsoft.resources/subscriptions/resourcegroups/delete", "microsoft.storage/storageaccounts/delete",
    "microsoft.sql/servers/delete", "microsoft.sql/servers/databases/delete", "microsoft.keyvault/vaults/delete",
)
_ENTRA_BAD_PASSWORD = (50126, 50053)  # wrong name or password; locked out after too many
# The Activity Log's own categories; a storage export names the last three. Anything else that looks alike (Entra
# audit logs, resource logs) is not read, and must be reported rather than taken as quiet.
_AZURE_CATEGORIES = frozenset(("", "administrative", "servicehealth", "resourcehealth", "alert", "autoscale",
                               "recommendation", "security", "policy", "write", "delete", "action"))


def _value(value: Any) -> Any:
    """The CLI and REST shapes wrap names as {"value": ..., "localizedValue": ...}."""
    return value.get("value") if isinstance(value, dict) else value


def _lower_keys(value: Any) -> dict:
    return {key.lower(): item for key, item in _dict(value).items()}


def _azure_open_ports(body: dict) -> list[int]:
    properties = _dict(body.get("properties"))
    rules = [_dict(rule).get("properties") for rule in _list(properties.get("securityRules"))] or [properties]
    found: list[int] = []
    for rule in map(_dict, rules):
        sources = [rule.get("sourceAddressPrefix"), *_list(rule.get("sourceAddressPrefixes"))]
        if (str(rule.get("access")).lower() == "allow" and str(rule.get("direction")).lower() == "inbound"
                and str(rule.get("protocol")).lower() not in ("udp", "icmp")
                and any(str(s).lower() in ("*", "internet", *_EVERYWHERE) for s in sources)):
            for span in [rule.get("destinationPortRange"), *_list(rule.get("destinationPortRanges"))]:
                if span:
                    found += _span(span)
    return found


def _azure(record: dict) -> list[LogEvent]:
    at = _epoch(record.get("eventTimestamp") or record.get("time"))
    operation = _value(record.get("operationName"))
    op = operation.lower()
    status = str(_value(record.get("status")) or record.get("resultType")).lower()
    if status in ("failed", "failure"):
        return []
    identity = _dict(record.get("identity"))
    claims = _dict(record.get("claims")) or _dict(identity.get("claims"))
    account = (record.get("caller") or claims.get("http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn")
               or claims.get("appid") or _dict(_dict(identity.get("authorization")).get("evidence")).get("principalId"))
    resource = str(record.get("resourceId") or "")
    body = _lower_keys(_dict(record.get("properties")).get("requestbody")
                       or _lower_keys(record.get("properties")).get("requestbody"))
    done = status in ("succeeded", "success")
    action, target = "", resource
    if op == "microsoft.insights/diagnosticsettings/delete" and done:
        action = "logging_off"
    elif op == "microsoft.authorization/roleassignments/write":
        role = str(_lower_keys(body.get("properties")).get("roledefinitionid", "")).rsplit("/", 1)[-1].lower()
        action = "admin" if role in _AZURE_ADMIN_ROLES else "grant"
    elif op in ("microsoft.network/networksecuritygroups/write",
                "microsoft.network/networksecuritygroups/securityrules/write"):
        ports = _azure_open_ports(body)
        if ports:
            action, target = "public", f"{resource.rsplit('/', 1)[-1]} {_ports(ports)}"
    elif op in _AZURE_DELETES and done:
        action = "delete"
    if not action:
        return []
    # One operation is logged as it starts and again as it ends.
    correlation = record.get("correlationId") or record.get("eventDataId") or at
    address = (_dict(record.get("httpRequest")).get("clientIpAddress") or record.get("callerIpAddress")
               or claims.get("ipaddr"))
    return [_event(at, str(account or "").lower(), action, "azure", source=address, name=operation,
                   target=target, event_id=f"{correlation} {op} {resource.lower()} {action}"[-256:])]


def _entra(record: dict) -> list[LogEvent]:
    properties = _dict(record.get("properties")) or record
    at = _epoch(properties.get("createdDateTime") or record.get("time"))
    code = _dict(properties.get("status")).get("errorCode")
    code = int(record["resultType"] if code is None else code)
    account = properties.get("userPrincipalName")
    if not account or (code != 0 and code not in _ENTRA_BAD_PASSWORD):
        return []  # applications signing in, and prompts that are not a wrong password
    if code == 0 and "noninteractive" in str(record.get("category", "")).lower():
        return []  # a token being refreshed is not somebody getting in
    return [_event(at, account.lower(), "signin", "entra", "failure" if code else "success",
                   source=properties.get("ipAddress") or record.get("callerIpAddress"),
                   name="sign-in", event_id=properties.get("id"))]


# --- Google Cloud Audit Logs -------------------------------------------------------------------------


def _gcp_open_ports(request: dict) -> list[int]:
    if str(request.get("direction")).upper() == "EGRESS":
        return []
    if not any(cidr in _EVERYWHERE for cidr in _list(request.get("sourceRanges"))):
        return []
    found: list[int] = []
    for allowed in _list(request.get("allowed")) or _list(request.get("alloweds")):
        allowed = _dict(allowed)
        if str(allowed.get("IPProtocol")).lower() in ("tcp", "6", "all"):
            for span in _list(allowed.get("ports")) or ["*"]:  # no ports means all of them
                found += _span(span)
    return found


def _gcp_changes(method: str, payload: dict) -> Iterator[tuple[str, str]]:
    request, resource = _dict(payload.get("request")), str(payload.get("resourceName") or "")
    low = method.lower()
    if method == "google.logging.v2.ConfigServiceV2.DeleteSink":
        yield "logging_off", resource
    elif low.endswith(("setiampolicy", "setiampermissions")):
        delta = _dict(_dict(payload.get("serviceData")).get("policyDelta"))
        for change in map(_dict, _list(delta.get("bindingDeltas"))):
            if change.get("action") != "ADD":
                continue
            if change.get("member") in ("allUsers", "allAuthenticatedUsers"):
                yield "public", f"{resource} {change.get('role')}"
            else:
                action = "admin" if change.get("role") == "roles/owner" else "grant"
                yield action, f"{change.get('role')} to {change.get('member')}"
    elif method == "google.iam.admin.v1.CreateServiceAccountKey":
        yield "key_for_other", str(request.get("name") or resource).rsplit("/", 1)[-1]
    elif low.endswith(("compute.firewalls.insert", "compute.firewalls.patch", "compute.firewalls.update")):
        ports = _gcp_open_ports(request)
        if ports:
            yield "public", f"{resource.rsplit('/', 1)[-1]} {_ports(ports)}"
    elif method.endswith("SecretManagerService.AccessSecretVersion"):
        yield "secret_read", resource.split("/versions/")[0]
    elif method == "storage.buckets.delete":
        yield "delete", resource


def _gcp(record: dict) -> list[LogEvent]:
    at = _epoch(record.get("timestamp"))
    payload = record["protoPayload"]
    method = payload["methodName"]
    if not isinstance(method, str):
        raise TypeError("not an audit log entry")
    metadata = _dict(payload.get("requestMetadata"))
    account = str(_dict(payload.get("authenticationInfo")).get("principalEmail") or "")
    local, _, domain = account.partition("@")
    common: dict[str, Any] = {
        "source": metadata.get("callerIp"), "name": method,
        "terraform": "terraform" in str(metadata.get("callerSuppliedUserAgent")).lower(),
        "automatic": domain == "cloudservices.gserviceaccount.com"
        or (local.startswith("service-") and domain.endswith(".iam.gserviceaccount.com")),
    }
    insert = f"{record.get('insertId')} {record.get('timestamp')}" if record.get("insertId") else ""
    code = _dict(payload.get("status")).get("code")
    if code:
        if code != 7:  # google.rpc.Code PERMISSION_DENIED
            return []
        service = str(payload.get("serviceName")).split(".", 1)[0]
        return [_event(at, account, "denied", "gcp", "failure", event_id=insert,
                       **{**common, "name": f"{service}:{method}"})]
    return [
        _event(at, account, action, "gcp", target=target, event_id=insert and f"{insert} {i}", **common)
        for i, (action, target) in enumerate(_gcp_changes(method, payload))
    ]


# --- GitHub organisation audit log -------------------------------------------------------------------


def _github(record: dict) -> list[LogEvent]:
    at = _epoch(record.get("created_at") or record.get("@timestamp"))
    name = record["action"]
    repo, user, org = record.get("repo"), record.get("user"), record.get("org")
    action, target = "", repo or org
    if name in ("org.disable_two_factor_requirement", "org.disable_saml"):
        action = "logging_off"
    elif name == "repo.access" and record.get("visibility") == "public":
        action = "public"
    elif name in ("org.update_member", "org.add_member"):
        action, target = ("admin" if record.get("permission") == "admin" else "grant"), user
    elif name in ("repo.add_member", "public_key.create"):
        action, target = "grant", user or repo
    elif name == "repo.destroy":
        action = "delete"
    if not action:
        return []
    return [_event(at, record.get("actor"), action, "github", source=record.get("actor_ip"), name=name,
                   target=target, event_id=record.get("_document_id"))]


# --- which vendor wrote a JSON record ------------------------------------------------------------------


def _parser(record: Any) -> Optional[Callable[[dict], list[LogEvent]]]:
    if not isinstance(record, dict) or ("kind" in record and "principal_id" in record):  # Marshal's own trail
        return None
    if "eventSource" in record and "eventName" in record and "eventTime" in record:
        return _cloudtrail
    if isinstance(record.get("protoPayload"), dict):
        return _gcp
    category = str(_value(record.get("category")) or "")
    if category.endswith("SignInLogs") or ("createdDateTime" in record and "userPrincipalName" in record):
        return _entra
    if (isinstance(_value(record.get("operationName")), str) and ("eventTimestamp" in record or "time" in record)
            and category.lower() in _AZURE_CATEGORIES):
        return _azure
    action = record.get("action")
    if isinstance(action, str) and "." in action and ("created_at" in record or "@timestamp" in record):
        return _github
    return None


def _records(value: Any) -> Iterator[Any]:
    """The records in one parsed document or line, out of whichever wrapper the export used."""
    if isinstance(value, dict):
        if "digestStartTime" in value:  # CloudTrail's integrity digest files sit beside the logs; no events
            return
        for key in ("Records", "records", "value"):
            if isinstance(value.get(key), list):
                yield from value[key]
                return
    if isinstance(value, list):
        yield from value
    else:
        yield value


# --- sshd ------------------------------------------------------------------------------------------

_MONTHS = {m: i for i, m in enumerate("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(), 1)}
_CLASSIC = re.compile(r"([A-Z][a-z]{2}) ([ \d]\d) (\d\d):(\d\d):(\d\d) (\S+) (.*)")
_ISO = re.compile(r"(\d{4}-\d\d-\d\dT[\d:.,+Z-]+) (\S+) (.*)")
_SSHD = re.compile(r"sshd(?:-session)?\[\d+\]: (.*)")
_REPEATED = re.compile(r"message repeated (\d{1,9}) times: \[ (.*)\]")
# Every pattern is matched from the start of the message, so a user name cannot begin a line of its own. In a
# failure the name is whatever the caller typed, even "x from 1.2.3.4 port 5 ssh2": the greedy group leaves only
# the last "from ... port ... ssh2", which sshd wrote itself.
_FAILED = re.compile(
    r"Failed (?:password|keyboard-interactive(?:/[\w-]+)?) for (?:invalid user )?(.*) from (\S+) port \d{1,5} ssh2"
)
_ACCEPTED = re.compile(r"Accepted (\S+) for (\S+) from (\S+) port \d{1,5} ssh2(?:: .*)?")
_SSH_RESULT = re.compile(r"(?:Accepted (?!key )\S+|Failed (?:password|keyboard-interactive\S*)) for ")


def _syslog_time(match: "re.Match[str]", modified: float) -> float:
    month, day, hour, minute, second = _MONTHS[match[1]], *map(int, match.group(2, 3, 4, 5))
    newest = datetime.fromtimestamp(modified, timezone.utc).year
    for year in range(newest, newest - 5, -1):  # five, so that 29 February finds its leap year
        try:
            at = datetime(year, month, day, hour, minute, second, tzinfo=timezone.utc).timestamp()
        except ValueError:
            continue
        if at <= modified + 86_400:  # a day of slack for a server ahead of UTC
            return at
    raise ValueError("no such date")


def _syslog_header(line: str) -> Optional[tuple["re.Match[str]", bool]]:
    classic = _CLASSIC.match(line)
    if classic and classic[1] in _MONTHS:
        return classic, True
    iso = _ISO.match(line)
    return (iso, False) if iso else None


def _sshd_line(line: str, modified: float, out: LogRead, seen: dict[str, int]) -> None:
    header = _syslog_header(line)
    if header is None:
        out.unreadable += 1
        return
    match, classic = header
    at = _syslog_time(match, modified) if classic else _epoch(match[1])
    out.assumed_utc = out.assumed_utc or classic
    out._saw(at)
    host, rest = match.group(6, 7) if classic else match.group(2, 3)
    sshd = _SSHD.match(rest)
    if not sshd:
        return
    message, times = sshd[1], 1
    repeated = _REPEATED.fullmatch(message)
    if repeated:
        message, times = repeated[2], min(int(repeated[1]), _MAX_REPEATS)
    if failed := _FAILED.fullmatch(message):
        user, address, action, outcome, password = failed[1], failed[2], "signin", "failure", True
    elif accepted := _ACCEPTED.fullmatch(message):
        method, user, address = accepted.group(1, 2, 3)
        password = method.startswith(("password", "keyboard-interactive"))
        action, outcome = ("signin" if password else "key_signin"), "success"
    else:
        if _SSH_RESULT.match(message):
            out.unreadable += 1
        return
    for _ in range(times):
        # Identical lines in one file are separate attempts; the same file twice is the same attempts.
        seen[line] = count = seen.get(line, 0) + 1
        out.events.append(_event(
            at, f"{user}@{host}", action, "ssh", outcome, source=address, name=f"ssh {outcome}",
            event_id=f"{hash(line)} {count}", root=user == "root" and password,
        ))


# --- files -----------------------------------------------------------------------------------------


class _TooBig(Exception):
    pass


def _lines(stream: BinaryIO, limit: int, total: int) -> Iterator[Optional[bytes]]:
    """Lines split on newline only, so nothing else in a logged name can start one. None is an over-long line."""
    read = 0
    while chunk := stream.readline(limit + 1):
        read += len(chunk)
        long = len(chunk) > limit
        while len(chunk) > limit and not chunk.endswith(b"\n"):
            chunk = stream.readline(limit)
            read += len(chunk)
            if read > total:
                raise _TooBig
        if read > total:
            raise _TooBig
        yield None if long else chunk.rstrip(b"\r\n")


def _take(value: Any, out: LogRead) -> None:
    for record in _records(value):
        try:
            parse = _parser(record)
            if parse is None:
                out.unreadable += 1
                continue
            events = parse(record)
            at = _epoch(next(filter(None, map(record.get, (
                "eventTime", "eventTimestamp", "time", "timestamp", "createdDateTime", "created_at", "@timestamp",
            )))))
        except (AttributeError, KeyError, TypeError, ValueError, OverflowError, RecursionError, StopIteration):
            out.unreadable += 1
            continue
        out._saw(at)
        out.events += events


def _read_stream(stream: BinaryIO, modified: float, out: LogRead) -> None:
    head = stream.readline(MAX_SYSLOG_LINE)
    while head and not head.strip():
        head = stream.readline(MAX_SYSLOG_LINE)
    head = head.removeprefix(b"\xef\xbb\xbf")
    if not head:
        raise ValueError("is empty")
    if head.lstrip()[:1] not in (b"{", b"["):
        if _syslog_header(head.decode("utf-8", "replace").rstrip("\r\n")) is None:
            raise ValueError("is not a log format Marshal knows")
        stream.seek(0)
        seen: dict[str, int] = {}
        for line in _lines(stream, MAX_SYSLOG_LINE, MAX_STREAM_BYTES):
            if line is None:
                out.unreadable += 1
            elif line.strip():
                try:
                    _sshd_line(line.decode("utf-8", "replace"), modified, out, seen)
                except (ValueError, OverflowError):
                    out.unreadable += 1
            if len(out.events) > MAX_EVENTS:
                raise _TooBig
        return
    if not head.endswith(b"\n"):  # one line, however long
        head += stream.read(max(MAX_DOCUMENT_BYTES - len(head), 0) + 1)
        if len(head) > MAX_DOCUMENT_BYTES:
            raise _TooBig
    first, _, rest = head.partition(b"\n")
    try:
        value = json.loads(first)
    except (ValueError, RecursionError):  # one document over many lines
        document = head + stream.read(max(MAX_DOCUMENT_BYTES - len(head), 0) + 1)
        if len(document) > MAX_DOCUMENT_BYTES:
            raise _TooBig
        try:
            _take(json.loads(document), out)
        except (ValueError, RecursionError):
            raise ValueError("is not valid JSON (cut off, or damaged)") from None
        return
    _take(value, out)
    if rest.strip():
        out.unreadable += 1
    for line in _lines(stream, MAX_DOCUMENT_BYTES, MAX_STREAM_BYTES):
        if line is None:
            out.unreadable += 1
        elif line.strip():
            try:
                _take(json.loads(line), out)
            except (ValueError, RecursionError):
                out.unreadable += 1
        if len(out.events) > MAX_EVENTS:
            raise _TooBig


def _read_file(path: str, flags: int, out: LogRead) -> None:
    unreadable = out.unreadable
    try:
        # Non-blocking, so that a named pipe in the folder is refused rather than waited on.
        flags |= os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
        with os.fdopen(os.open(path, flags), "rb") as raw:
            status = os.fstat(raw.fileno())
            if not stat.S_ISREG(status.st_mode):
                raise ValueError("is not a regular file")
            zipped = raw.read(2) == b"\x1f\x8b"
            raw.seek(0)
            _read_stream(gzip.GzipFile(fileobj=raw) if zipped else raw, status.st_mtime, out)
        out.files += 1
    except _TooBig:
        out.problems.append(f"{_clean(path)}: too large to read in full; split the export into smaller files")
    except ValueError as exc:
        out.problems.append(f"{_clean(path)}: {exc}")
    except (OSError, EOFError, zlib.error) as exc:
        out.problems.append(f"{_clean(path)}: could not be read ({type(exc).__name__})")
    if out.unreadable > unreadable:
        out.problems.append(f"{_clean(path)}: {out.unreadable - unreadable} record(s) or line(s) not recognised")


def read_logs(path: Union[str, Path]) -> LogRead:
    """Every log file at `path` (a file, or a folder and its subfolders). Never raises for bad content: read
    `problems`. Symlinks inside a folder are not followed."""
    out = LogRead()
    path = str(path)
    if not os.path.isdir(path):
        _read_file(path, 0, out)
        return out
    root = os.path.realpath(path)

    def failed(exc: OSError) -> None:
        out.problems.append(f"{_clean(str(exc.filename))}: could not be listed ({type(exc).__name__})")

    found = False
    for folder, folders, files in os.walk(path, onerror=failed):
        folders.sort()
        for name in sorted(folders + files):
            full = os.path.join(folder, name)
            if os.path.islink(full):
                # A target inside the folder is read under its own name; one outside was not asked for.
                if os.path.commonpath([root, os.path.realpath(full)]) != root:
                    out.problems.append(f"{_clean(full)}: a link leading outside the folder, not followed")
            elif name in files and name != ".DS_Store":
                found = True
                _read_file(full, getattr(os, "O_NOFOLLOW", 0), out)
    if not found:
        out.problems.append(f"{_clean(path)}: no log files in this folder")
    return out


def _looks_like_logs(path: Union[str, Path]) -> bool:
    """Whether a file or folder given to `defend` is exported logs rather than one of Marshal's audit trails."""
    path = str(path)
    if os.path.isdir(path):
        return True
    try:
        if not stat.S_ISREG(os.stat(path).st_mode):
            return False
        with open(path, "rb") as raw:
            if raw.read(2) == b"\x1f\x8b":
                return True
            raw.seek(0)
            head = raw.readline(MAX_SYSLOG_LINE)
            while head and not head.strip():
                head = raw.readline(MAX_SYSLOG_LINE)
    except OSError:
        return False
    if not head:
        return not path.endswith(".jsonl")  # an empty audit trail is a quiet one; an empty export is a gap
    line = head.removeprefix(b"\xef\xbb\xbf").decode("utf-8", "replace").strip()
    if _syslog_header(line):
        return True
    if not line.startswith(("{", "[")):
        return False
    try:
        value = json.loads(line)
    except (ValueError, RecursionError):
        if len(head) >= MAX_SYSLOG_LINE:  # a one-line export too long to have been read whole
            return not path.endswith(".jsonl")
        # The first line of a document laid out over many; an audit trail has one whole record per line.
        return '"principal_id"' not in line and (line.startswith("[") or line.endswith(("{", "[", ",")))
    return any(_parser(record) for record in _records(value)) or value in ([], {"Records": []})
