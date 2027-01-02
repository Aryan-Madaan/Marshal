"""What a Terraform change would do to your cloud, in plain language, before you apply it.

    terraform plan -out=plan.bin && terraform show -json plan.bin > plan.json
    marshal-ai plan plan.json --fail-on high

Only Terraform's JSON plan is read: nothing is run, no login, no network.
Each change is judged on what it does (the risk after, minus the risk
before), so problems that were already there are not reported again.
`resource_drift` is judged the same way: it is what somebody changed outside
Terraform.

A rule is written once. What differs between clouds is data: the tables
further down say which resource types and attributes each rule reads. A
resource from a provider with no table is counted and named as NOT checked.

A plan holds secrets in clear text. Findings quote only resource addresses,
roles, principals, ports and address ranges, never a value Terraform marked
sensitive. The plan is treated as hostile (it may come from a pull request):
its size is capped and terminal escaping happens at render time.
"""

from __future__ import annotations

import ipaddress
import json
import re
from pathlib import Path
from typing import Any, Callable, Iterable, Iterator, NamedTuple, Optional

from marshal_ai.scan import SEVERITIES, ScanFinding, ScanReport, _clean

__all__ = ["PlanError", "check_plan", "check_plan_file", "load_plan"]

MAX_PLAN_BYTES = 50_000_000
_UNKNOWN = object()  # "known after apply"


class PlanError(ValueError):
    """The input is not a Terraform JSON plan that can be checked."""


# -- reading values -------------------------------------------------------------


class Value(NamedTuple):
    raw: Any
    sensitive: bool

    def shown(self) -> str:
        """The only way a plan value reaches a finding."""
        if self.raw is _UNKNOWN:
            return "(known after apply)"
        if self.sensitive:
            return "(sensitive, not shown)"
        return _clean(str(self.raw))[:200]


def _item(node: Any, index: int) -> Any:
    return node[index] if isinstance(node, list) and index < len(node) else (node if node is True else None)


class Side:
    """One side (before or after) of a change, with its "unknown" and "sensitive" masks.

    Paths are dotted; lists (Terraform writes every nested block as one) are
    walked through. `asked` and `unknown` record what the rules looked at.
    """

    def __init__(self, value: Any, unknown: Any = None, sensitive: Any = None,
                 asked: Optional[set[str]] = None, unread: Optional[set[str]] = None, prefix: str = "") -> None:
        self.value, self.mask, self.secret = value, unknown, sensitive
        self.asked: set[str] = set() if asked is None else asked
        self.unread: set[str] = set() if unread is None else unread  # attributes that were unknown
        self.prefix = prefix

    def _walk(self, value: Any, mask: Any, secret: Any, parts: list[str], hidden: bool) -> Iterator[tuple]:
        hidden = hidden or secret is True
        if mask is True:
            yield _UNKNOWN, None, None, hidden
        elif isinstance(value, list) or isinstance(mask, list):
            size = max(len(value) if isinstance(value, list) else 0, len(mask) if isinstance(mask, list) else 0)
            for i in range(size):
                yield from self._walk(_item(value, i), _item(mask, i), _item(secret, i), parts, hidden)
        elif parts:
            def down(node: Any) -> Any:
                return node.get(parts[0]) if isinstance(node, dict) else None
            yield from self._walk(down(value), down(mask), down(secret), parts[1:], hidden)
        elif value is not None:
            yield value, mask, secret, hidden

    def _find(self, path: str) -> Iterator[tuple]:
        full = self.prefix + path
        self.asked.add(full)
        for found in self._walk(self.value, self.mask, self.secret, path.split("."), False):
            if found[0] is _UNKNOWN:
                self.unread.add(full)
            yield found

    def get(self, path: str) -> list[Value]:
        # Objects are blocks, not values: keeping them out means every value compared or hashed is a scalar.
        return [Value(value, hidden) for value, _, _, hidden in self._find(path) if not isinstance(value, dict)]

    def one(self, path: str, default: Any = None) -> Any:
        found = self.get(path)
        return found[0].raw if found else default

    def blocks(self, path: str) -> list["Side"]:
        return [Side(value, mask, True if hidden else secret, self.asked, self.unread, self.prefix + path + ".")
                for value, mask, secret, hidden in self._find(path) if value is not _UNKNOWN]


# -- what a rule reports ---------------------------------------------------------


class Risk(NamedTuple):
    key: tuple  # equal keys before and after mean "this was already so"
    rule: str
    severity: str
    title: str
    why: str
    fix: str


def _public(who: str, role: str, admin: bool, signed_in: bool = False) -> Risk:
    audience = "anyone with any account at this cloud" if signed_in else "anyone on the internet"
    return Risk(("public", who, role), "TFP001", "critical" if admin else "high",
                f"Opens access to {audience}: {who} gets {role}",
                f"After this change {audience} can use it. Data can be read, changed or run up as cost by strangers.",
                "Name the people or services that need access instead. Keep it public only if this really is meant "
                "to be a public website or download.")


def _admin(who: str, role: str) -> Risk:
    return Risk(("admin", who, role), "TFP002", "high", f"Grants a very powerful role: {role} to {who}",
                "Whoever holds this role (or steals that account) can take over much of your cloud, including "
                "giving themselves more access.",
                "Grant a narrower role that covers only the job. If it must be this one, confirm who asked for it.")


# -- IAM: who gets what ----------------------------------------------------------

_GCP_PUBLIC = {"allUsers": False, "allAuthenticatedUsers": True}  # value: only signed-in users
_GCP_ADMIN = frozenset({
    "roles/owner", "roles/editor", "roles/iam.serviceAccountTokenCreator", "roles/iam.serviceAccountKeyAdmin",
    "roles/iam.securityAdmin", "roles/resourcemanager.projectIamAdmin", "roles/resourcemanager.organizationAdmin",
})
# What a grant is attached to; a grant moved to another target is a new grant.
_TARGETS = (
    "project", "folder", "org_id", "bucket", "dataset_id", "table_id", "secret_id", "crypto_key_id", "key_ring_id",
    "topic", "subscription", "service", "cloud_function", "name", "service_account_id", "repository", "scope",
    "object", "role_name", "user_name",
)


def _target(side: Side) -> tuple[str, ...]:
    return tuple(str(v.raw) for path in _TARGETS for v in side.get(path) if v.raw is not _UNKNOWN)


def _gcp_grant(who: Value, role: Value, target: tuple) -> Iterator[Risk]:
    member, name = who.shown(), role.shown()
    public = who.raw in _GCP_PUBLIC
    if public:
        yield _public(str(who.raw), name, role.raw in _GCP_ADMIN, _GCP_PUBLIC[who.raw])
    if role.raw in _GCP_ADMIN:
        risk = _admin(member, str(role.raw))
        yield risk._replace(key=risk.key + (target, str(who.raw)))


def gcp_iam(side: Side) -> Iterator[Risk]:
    """google_*_iam_member / _binding / _policy."""
    target = _target(side)
    for role in side.get("role")[:1]:
        for who in side.get("member") + side.get("members"):
            for risk in _gcp_grant(who, role, target):
                yield risk._replace(key=risk.key + (target,))
    for document in side.get("policy_data"):
        for binding in _list(_document(side, "policy_data", document).get("bindings")):
            for member in _list(binding.get("members") if isinstance(binding, dict) else None):
                role = binding.get("role")
                if not (isinstance(member, str) and isinstance(role, str)):
                    continue
                grant = Value(member, document.sensitive), Value(role, document.sensitive)
                for risk in _gcp_grant(*grant, target):
                    yield risk._replace(key=risk.key + (target,))


def gcp_dataset(side: Side) -> Iterator[Risk]:
    """BigQuery dataset access: inline `access` blocks or google_bigquery_dataset_access."""
    for block in side.blocks("access") + [side]:
        roles = block.get("role") or [Value("access", False)]
        for who in block.get("special_group") + block.get("iam_member"):
            if who.raw in _GCP_PUBLIC:
                yield _public(str(who.raw), roles[0].shown(), roles[0].raw == "OWNER", _GCP_PUBLIC[who.raw])


def gcp_acl(side: Side) -> Iterator[Risk]:
    """Legacy Cloud Storage access-control entries."""
    for who in side.get("entity"):
        if who.raw in _GCP_PUBLIC:
            role = (side.get("role") or [Value("access", False)])[0]
            yield _public(str(who.raw), role.shown(), role.raw == "OWNER", _GCP_PUBLIC[who.raw])


def gcp_run(side: Side) -> Iterator[Risk]:
    if side.one("invoker_iam_disabled") is True:
        yield _public("everyone", "the right to call this service (invoker check turned off)", False)


def _list(node: Any) -> list:
    return node if isinstance(node, list) else [] if node is None else [node]


def _document(side: Side, path: str, value: Value) -> dict:
    """A policy written as a JSON string. Unreadable ones are reported as not checked."""
    if value.raw is _UNKNOWN or value.raw == "":
        return {}
    try:
        parsed = json.loads(value.raw) if isinstance(value.raw, str) else None
    except (ValueError, RecursionError):
        parsed = None
    if not isinstance(parsed, dict):
        side.unread.add(f"!{side.prefix}{path}")
        return {}
    return parsed


# A condition on one of these, with a real value, keeps a "*" principal from meaning everyone.
_NARROWING = re.compile(
    r"(?i)(?:aws|acs|sts|lambda|kms):(?:principalorgid|principalorgpaths|principalaccount|principalarn|sourceaccount|"
    r"sourcearn|sourceowner|sourceorgid|sourceorgpaths|sourcevpc|sourcevpce|sourceip|calleraccount|"
    r"functionurlauthtype|sourceowneraccount)"
)


def _narrowed(condition: Any) -> bool:
    if not isinstance(condition, dict):
        return False
    for operator, tests in condition.items():
        # Negated, optional and for-all operators also match requests that lack the key.
        if re.search(r"(?i)not|ifexists|forallvalues|^null", str(operator)) or not isinstance(tests, dict):
            continue
        for key, wanted in tests.items():
            values = [str(v) for v in _list(wanted)]
            if _NARROWING.fullmatch(str(key)) and values and not any(v in ("*", "0.0.0.0/0", "::/0") for v in values):
                return True
    return False


def _principals(statement: dict) -> list[str]:
    principal = statement.get("Principal")
    if isinstance(principal, dict):
        return [str(p) for key in ("AWS", "RAM") for p in _list(principal.get(key))]
    return [str(p) for p in _list(principal)]


def _statements(side: Side, path: str) -> Iterator[tuple[dict, bool]]:
    for value in side.get(path):
        for statement in _list(_document(side, path, value).get("Statement")):
            if isinstance(statement, dict) and statement.get("Effect") == "Allow":
                yield statement, value.sensitive


def _resource_policy(*paths: str) -> Callable[[Side], Iterator[Risk]]:
    """AWS / Alibaba policy attached to a thing (bucket, queue, key, role trust): who may use it."""
    def check(side: Side) -> Iterator[Risk]:
        target = _target(side)
        for path in paths:
            for statement, sensitive in _statements(side, path):
                if "*" not in _principals(statement) and "NotPrincipal" not in statement:
                    continue
                condition = statement.get("Condition")
                if _narrowed(condition):
                    continue
                actions = [str(a) for a in _list(statement.get("Action"))]
                shown = Value(", ".join(actions[:4]) or "access", sensitive).shown()
                risk = _public('Principal "*"', shown, any(a == "*" or a.endswith(":*") for a in actions))
                if condition:
                    risk = risk._replace(
                        severity="medium", why=risk.why + " It has a condition, but not one that is known to limit "
                        "who can call: check it.")
                yield risk._replace(key=risk.key + (target, bool(condition)))
    return check


def _identity_policy(*paths: str) -> Callable[[Side], Iterator[Risk]]:
    """AWS / Alibaba policy given to a user or role: does it hand over everything?"""
    def check(side: Side) -> Iterator[Risk]:
        target = _target(side)
        for path in paths:
            for statement, sensitive in _statements(side, path):
                actions = [str(a).lower() for a in _list(statement.get("Action"))]
                broad = [a for a in actions if a in ("*", "*:*", "iam:*", "ram:*")]
                if broad and "*" in _list(statement.get("Resource")) and not statement.get("Condition"):
                    names = [v.shown() for n in ("role", "user", "group", "role_name", "name") for v in side.get(n)]
                    who = ", ".join(names[:3]) or "whoever this policy is attached to"
                    risk = _admin(who, Value(f"{broad[0]} on every resource", sensitive).shown())
                    yield risk._replace(key=("admin", target, broad[0]))
    return check


def _attachment(attribute: str, admin: frozenset[str], who: tuple[str, ...]) -> Callable[[Side], Iterator[Risk]]:
    """A ready-made policy attached by name or ARN."""
    def check(side: Side) -> Iterator[Risk]:
        holders = [v for path in who for v in side.get(path)] or [Value("this role", False)]
        for policy in side.get(attribute):
            if policy.raw in admin and side.one("policy_type", "System") == "System":
                for holder in holders[:50]:
                    risk = _admin(holder.shown(), str(policy.raw).rsplit("/", 1)[-1])
                    yield risk._replace(key=("admin", str(holder.raw), policy.raw))
    return check


_AWS_ADMIN = frozenset(f"arn:aws:iam::aws:policy/{n}" for n in ("AdministratorAccess", "IAMFullAccess", "PowerUserAccess"))
_ALI_ADMIN = frozenset({"AdministratorAccess", "AliyunRAMFullAccess"})
_aws_attached = _attachment("policy_arn", _AWS_ADMIN, ("role", "user", "group", "roles", "users", "groups"))
_aws_managed = _attachment("managed_policy_arns", _AWS_ADMIN, ("name",))
_ali_attached = _attachment("policy_name", _ALI_ADMIN, ("role_name", "user_name", "group_name", "principal_name"))


def _canned_acl(side: Side) -> Iterator[Risk]:
    """S3 and OSS ACLs: canned names, or S3 grants to the two everyone-groups."""
    target = _target(side)
    for acl in side.get("acl"):
        if acl.raw in ("public-read", "public-read-write", "authenticated-read"):
            risk = _public("everyone (ACL)", str(acl.raw), acl.raw == "public-read-write",
                           acl.raw == "authenticated-read")
            yield risk._replace(key=risk.key + (target,))
    for grant in side.blocks("access_control_policy.grant") + side.blocks("grant"):
        for uri in grant.get("grantee.uri") + grant.get("uri"):
            group = str(uri.raw).rsplit("/", 1)[-1]
            if str(uri.raw).startswith("http://acs.amazonaws.com/groups/global/") and group in (
                    "AllUsers", "AuthenticatedUsers"):
                permissions = grant.get("permission") + grant.get("permissions")
                shown = ", ".join(p.shown() for p in permissions) or "access"
                risk = _public(f"{group} (ACL)", shown, any(p.raw != "READ" for p in permissions),
                               group == "AuthenticatedUsers")
                yield risk._replace(key=risk.key + (target,))


def aws_lambda_permission(side: Side) -> Iterator[Risk]:
    restricted = any(side.get(p) for p in ("source_arn", "source_account", "principal_org_id"))
    url_checks_iam = side.one("function_url_auth_type") == "AWS_IAM"
    if side.one("principal") == "*" and not restricted and not url_checks_iam:
        yield _public('principal "*"', (side.get("action") or [Value("lambda:InvokeFunction", False)])[0].shown(), False)


def aws_function_url(side: Side) -> Iterator[Risk]:
    if side.one("authorization_type") == "NONE":
        yield _public("everyone", "a function address that asks for no login", False)


_AZURE_ADMIN = {
    "8e3af657-a8ff-443c-a75c-2fe8c4bcb635": "Owner",
    "b24988ac-6180-42a0-ab88-20f7382dd24c": "Contributor",
    "18d7d88d-d35e-4fb5-a5c3-7773c20a72d9": "User Access Administrator",
    "f58310d9-a9f6-439a-9e8d-f62e7b41a168": "Role Based Access Control Administrator",
}


def azure_role(side: Side) -> Iterator[Risk]:
    names = [v for v in side.get("role_definition_name") if v.raw in _AZURE_ADMIN.values()]
    names += [Value(_AZURE_ADMIN[guid], v.sensitive) for v in side.get("role_definition_id")
              if (guid := str(v.raw).rsplit("/", 1)[-1].lower()) in _AZURE_ADMIN]
    for role in names[:1]:
        who = (side.get("principal_id") or [Value("someone", False)])[0]
        risk = _admin(who.shown(), str(role.raw))
        yield risk._replace(key=("admin", str(who.raw), role.raw, _target(side)))


def azure_container(side: Side) -> Iterator[Risk]:
    level = side.one("container_access_type")
    if level in ("blob", "container"):
        yield _public("everyone", f"read access to this storage container ({level})", False)


def azure_account(side: Side) -> Iterator[Risk]:
    if side.one("allow_nested_items_to_be_public") is True:
        yield _public("everyone", "the ability to make containers and files in this storage account public", False)


def oci_bucket(side: Side) -> Iterator[Risk]:
    level = side.one("access_type")
    if level in ("ObjectRead", "ObjectReadWithoutList"):
        yield _public("everyone", f"read access to this bucket ({level})", False)


def oci_preauth(side: Side) -> Iterator[Risk]:
    level = side.one("access_type")
    if level in ("ObjectWrite", "ObjectReadWrite", "AnyObjectRead", "AnyObjectReadWrite"):
        yield _public("anyone holding the link", f"a pre-authenticated request ({level})", False)


def _oci_statement(text: str) -> Optional[tuple[str, str, str, str, str]]:
    """(subject kind, subject, verb, resource, location) of `Allow <subject> to <verb> <resource> in <location>`,
    or None for anything else. Splitting on words keeps it linear."""
    words = text.split()
    lowered = [w.lower() for w in words]
    if len(words) < 7 or lowered[0] != "allow" or "to" not in lowered[2:]:
        return None
    at = lowered.index("to", 2)
    if len(words) < at + 5 or lowered[at + 1] not in ("inspect", "read", "use", "manage") or lowered[at + 3] != "in" \
            or lowered[at + 4] not in ("tenancy", "compartment") \
            or lowered[1] not in ("group", "dynamic-group", "any-user", "any-group", "service"):
        return None
    return lowered[1], " ".join(words[1:at]), lowered[at + 1], lowered[at + 2], lowered[at + 4]


def oci_policy(side: Side) -> Iterator[Risk]:
    for value in side.get("statements"):
        if value.raw is _UNKNOWN:
            continue
        parsed = _oci_statement(value.raw) if isinstance(value.raw, str) and len(value.raw) <= 4000 else None
        if parsed is None:
            side.unread.add("!statements")
            continue
        kind, subject, verb, resource, location = parsed
        who = Value(subject, value.sensitive).shown()
        grant = Value(f"{verb} {resource} in {location}", value.sensitive).shown()
        anyone = kind in ("any-user", "any-group") and verb in ("use", "manage")
        if anyone:
            yield Risk(("any", value.raw), "TFP002", "high", f"Grants power to every identity: {who} may {grant}",
                       "Every user and service in your tenancy gets this, including any that is later taken over.",
                       "Name the group or dynamic group that needs it.")
        elif verb == "manage" and resource == "all-resources":
            risk = _admin(who, grant)
            yield risk._replace(key=("admin", value.raw))


# -- open to the internet --------------------------------------------------------

_PORTS = {
    22: "SSH", 23: "Telnet", 445: "file sharing", 1433: "SQL Server", 1521: "Oracle database", 2375: "Docker",
    2376: "Docker", 3306: "MySQL", 3389: "Remote Desktop", 5432: "PostgreSQL", 5900: "VNC", 5984: "CouchDB",
    5985: "Windows remote management", 5986: "Windows remote management", 6379: "Redis", 6443: "Kubernetes API",
    9042: "Cassandra", 9200: "Elasticsearch", 10250: "Kubernetes node", 11211: "Memcached", 27017: "MongoDB",
}


def _everywhere(source: Any) -> bool:
    if not isinstance(source, str):
        return False
    if source in ("*", "Internet"):
        return True
    try:
        return ipaddress.ip_network(source, strict=False).prefixlen == 0
    except ValueError:
        return False


class Opening(NamedTuple):
    sources: list[Value]
    ranges: list[tuple[int, int]]  # empty: the protocol has no ports (ICMP and the like)


def _span(value: Any) -> Optional[tuple[int, int]]:
    """A port or a range written as 22, "22", "20-30" or "20/30"."""
    match = re.fullmatch(r"(\d{1,5})(?:[-/](\d{1,5}))?", str(value))
    return (int(match[1]), int(match[2] or match[1])) if match else None


_EVERY_PORT = [(0, 65535)]


def _port_protocol(protocol: Any) -> str:
    text = str(protocol).lower()
    return "all" if text in ("all", "-1", "*") else "port" if text in ("tcp", "udp", "6", "17") else "none"


def _between(low: Any, high: Any) -> list[tuple[int, int]]:
    return [(low, high)] if isinstance(low, int) and isinstance(high, int) else []


def gcp_firewall(side: Side) -> Iterator[Opening]:
    # An unset direction is "known after apply" in a new rule's plan, so only a stated EGRESS is skipped.
    if side.one("direction") == "EGRESS" or side.one("disabled") is True:
        return
    sources = side.get("source_ranges")
    for allow in side.blocks("allow"):
        kind = _port_protocol(allow.one("protocol"))
        ports = [span for v in allow.get("ports") if (span := _span(v.raw))]
        yield Opening(sources, _EVERY_PORT if kind == "all" or (kind == "port" and not allow.get("ports")) else ports)


def _aws_rule(rule: Side, protocol: str, sources: tuple[str, ...]) -> Opening:
    kind = _port_protocol(rule.one(protocol))
    ranges = _EVERY_PORT if kind == "all" else _between(rule.one("from_port"), rule.one("to_port")) if kind == "port" \
        else []
    return Opening([v for path in sources for v in rule.get(path)], ranges)


def aws_security_group(side: Side) -> Iterator[Opening]:
    for rule in side.blocks("ingress"):
        yield _aws_rule(rule, "protocol", ("cidr_blocks", "ipv6_cidr_blocks"))


def aws_group_rule(side: Side) -> Iterator[Opening]:
    if side.one("type") == "ingress":
        yield _aws_rule(side, "protocol", ("cidr_blocks", "ipv6_cidr_blocks"))


def aws_vpc_rule(side: Side) -> Iterator[Opening]:
    yield _aws_rule(side, "ip_protocol", ("cidr_ipv4", "cidr_ipv6"))


def _azure_rule(rule: Side) -> Iterator[Opening]:
    if rule.one("direction") == "Inbound" and rule.one("access") == "Allow":
        if str(rule.one("protocol")).lower() not in ("icmp", "esp", "ah"):
            found = rule.get("destination_port_range") + rule.get("destination_port_ranges")
            ranges = [span for v in found if (span := (0, 65535) if v.raw == "*" else _span(v.raw))]
            yield Opening(rule.get("source_address_prefix") + rule.get("source_address_prefixes"), ranges)


def azure_group(side: Side) -> Iterator[Opening]:
    for rule in side.blocks("security_rule"):
        yield from _azure_rule(rule)


def ali_group_rule(side: Side) -> Iterator[Opening]:
    if side.one("type") == "ingress" and side.one("policy") != "drop":
        kind = _port_protocol(side.one("ip_protocol"))
        span = _span(side.one("port_range", ""))  # "-1/-1" means "no ports" and matches nothing
        ranges = _EVERY_PORT if kind == "all" else [span] if span and kind == "port" else []
        yield Opening(side.get("cidr_ip") + side.get("ipv6_cidr_ip"), ranges)


def _oci_rule(rule: Side, options: str) -> Iterator[Opening]:
    if rule.one("source_type") in ("SERVICE_CIDR_BLOCK", "NETWORK_SECURITY_GROUP"):
        return
    protocol = str(rule.one("protocol")).lower()
    kind = _port_protocol(protocol)
    ranges = _EVERY_PORT if kind == "all" else []
    if kind == "port":
        name = "tcp_options" if protocol in ("6", "tcp") else "udp_options"
        spans = [span for block in rule.blocks(name) for inner in (block.blocks(options) if options else [block])
                 for span in _between(inner.one("min"), inner.one("max"))]
        ranges = spans or ([] if rule.get(name + (f".{options}" if options else ".min")) else _EVERY_PORT)
    yield Opening(rule.get("source"), ranges)


def oci_security_list(side: Side) -> Iterator[Opening]:
    for rule in side.blocks("ingress_security_rules"):
        yield from _oci_rule(rule, "")  # this resource puts min/max directly in tcp_options


def oci_group_rule(side: Side) -> Iterator[Opening]:
    if side.one("direction") == "INGRESS":
        yield from _oci_rule(side, "destination_port_range")


def _network(openings: Callable[[Side], Iterator[Opening]]) -> Callable[[Side], Iterator[Risk]]:
    """Firewalls of every cloud: the sensitive ports the whole internet can reach."""
    def check(side: Side) -> Iterator[Risk]:
        for sources, ranges in openings(side):
            world = next((s for s in sources if _everywhere(s.raw)), None)
            if world is None:
                continue
            if any(low <= 1 and high >= 65535 for low, high in ranges):
                exposed = [("all", "every port")]
            else:
                exposed = [(port, f"port {port} ({name})") for port, name in _PORTS.items()
                           if any(low <= port <= high for low, high in ranges)]
            for port, label in exposed:
                yield Risk(("open", port), "TFP004", "critical", f"Opens {label} to the whole internet",
                           f"Anyone can now try to connect ({world.shown()}). Automated attackers find open admin and "
                           "database ports within minutes.",
                           "Limit the source to your office or VPN addresses, or reach the machine through the "
                           "cloud's private tunnel or bastion service.")
    return check


def _database_open(source: str) -> Risk:
    return Risk(("db-open",), "TFP004", "critical", "Opens a database to the whole internet",
                f"Any address ({source}) can now try to log in to this database.",
                "List only the addresses that need it, or connect over a private network.")


def _allow_list(*paths: str) -> Callable[[Side], Iterator[Risk]]:
    """A database's own list of allowed addresses."""
    def check(side: Side) -> Iterator[Risk]:
        for path in paths:
            for source in side.get(path):
                if _everywhere(source.raw):
                    yield _database_open(source.shown())
    return check


def azure_db_rule(side: Side) -> Iterator[Risk]:
    try:
        start, end = (int(ipaddress.IPv4Address(str(side.one(f"{n}_ip_address")))) for n in ("start", "end"))
    except ValueError:
        return
    if start == end == 0:
        yield Risk(("db-azure",), "TFP005", "medium", "Lets any Azure customer's services reach this database",
                   "The 0.0.0.0 rule is Azure's \"allow Azure services\" switch: it is not limited to your own account.",
                   "Use a private endpoint, or list the addresses your services use.")
    elif end - start >= 2**31:
        yield _database_open(f"{side.get('start_ip_address')[0].shown()} to {side.get('end_ip_address')[0].shown()}")


def _public_address(attribute: str) -> Callable[[Side], Iterator[Risk]]:
    def check(side: Side) -> Iterator[Risk]:
        if side.one(attribute) is True:
            yield Risk(("db-public",), "TFP005", "medium", "Gives a database a public internet address",
                       "The database becomes reachable from outside your network; only its firewall and password "
                       "stand between it and everyone else.",
                       f"Set `{attribute} = false` and connect over a private network.")
    return check


def gcp_sql(side: Side) -> Iterator[Risk]:
    yield from _allow_list("settings.ip_configuration.authorized_networks.value")(side)
    for ip in side.blocks("settings.ip_configuration"):
        if ip.one("ipv4_enabled", True) is True and ip.one("ssl_mode") not in (
                "ENCRYPTED_ONLY", "TRUSTED_CLIENT_CERTIFICATE_REQUIRED", _UNKNOWN):
            yield Risk(("db-tls",), "TFP005", "medium", "Database has a public address and does not require TLS",
                       "Logins and data can cross the internet unencrypted.",
                       'Set `ssl_mode = "ENCRYPTED_ONLY"`, or turn the public address off (`ipv4_enabled = false`).')


# -- keys that do not expire by themselves ----------------------------------------


def new_key(side: Side) -> Iterator[Risk]:
    yield Risk(("key",), "TFP003", "medium", "Creates a long-lived secret key",
               "A key like this keeps working until someone deletes it, and Terraform keeps a copy in its state file.",
               "Use short-lived access (workload identity, roles) where you can; otherwise protect the state file and "
               "plan to rotate the key.")


# -- safeguards that must not be switched off --------------------------------------


class Keep(NamedTuple):
    """A setting that was safe before and must still be safe after."""

    path: str
    safe: Callable[[Any], bool]
    default: Any  # what an unset value means
    rule: str  # "TFP006" logging and detection, "TFP008" other safeguards
    what: str


_WHY_KEEP = {
    "TFP006": ("high", "You would no longer see, or be warned about, what happens here. Attackers switch this off first.",
               "Keep it on. If the change is intended, make sure the same events are still recorded somewhere."),
    "TFP008": ("medium", "This safeguard stops a mistake or an intruder from doing lasting damage.",
               "Keep it on unless you are removing it on purpose right now, and put it back afterwards."),
}


def _safeguard(key: tuple, rule: str, what: str, severity: str = "") -> Risk:
    default, why, fix = _WHY_KEEP[rule]
    return Risk(key, rule, severity or default, what, why, fix)


def _on(path: str, what: str, rule: str = "TFP008", default: Any = False, want: Any = True) -> Keep:
    return Keep(path, lambda v: v == want, default, rule, what)


def _off(path: str, what: str) -> Keep:
    """Something that should stay closed."""
    return Keep(path, lambda v: v is False, True, "TFP008", what)


def _protection(path: str = "deletion_protection", want: Any = True) -> Keep:
    return _on(path, "Turns off deletion protection", want=want)


def _no_public_block(path: str) -> Keep:
    return Keep(path, lambda v: v is True, False, "TFP008", f"Turns off public access blocking (`{path}`)")


def _lost(before: Side, after: Optional[Side], keep: Keep) -> Iterator[Risk]:
    if not keep.safe(before.one(keep.path, keep.default)):
        return
    now = keep.default if after is None else after.one(keep.path, keep.default)
    if now is not _UNKNOWN and not keep.safe(now):
        risk = _safeguard(("keep", keep.path), keep.rule, keep.what)
        if "public access" in keep.what:
            risk = risk._replace(severity="high")
        yield risk


def _fewer_days(path: str) -> Callable[[Side, Side], Iterator[Risk]]:
    def check(before: Side, after: Side) -> Iterator[Risk]:
        old, new = before.one(path), after.one(path)
        if isinstance(old, int) and isinstance(new, int) and new < old:
            yield _safeguard(("days", path), "TFP006", f"Keeps audit logs for less time: {old} days down to {new}")
    return check


def _dropped(path: str, what: str) -> Callable[[Side, Side], Iterator[Risk]]:
    """Fewer things recorded: entries present before and gone after."""
    def check(before: Side, after: Side) -> Iterator[Risk]:
        old, new = before.get(path), after.get(path)
        if any(v.raw is _UNKNOWN for v in new):
            return
        kept = {str(v.raw) for v in new}
        gone = {str(v.raw): v for v in old if str(v.raw) not in kept}
        if gone:
            names = ", ".join(sorted(v.shown() for v in gone.values())[:6])
            yield _safeguard(("dropped", path), "TFP006", f"{what}: {names}")
    return check


def _hole(what: str, key: Any) -> Risk:
    return _safeguard(("hole", key), "TFP006", what)


def gcp_audit_exemptions(side: Side) -> Iterator[Risk]:
    for block in side.blocks("audit_log_config"):
        for member in block.get("exempted_members"):
            yield _hole(f"Stops audit logging for {member.shown()}", str(member.raw))


def gcp_exclusion(side: Side) -> Iterator[Risk]:
    if side.one("disabled") is not True:
        yield _hole("Adds a log exclusion: matching log entries are thrown away", str(side.get("filter")))


def gcp_sink_exclusions(side: Side) -> Iterator[Risk]:
    for block in side.blocks("exclusions"):
        if block.one("disabled") is not True:
            yield _hole("Adds a filter that keeps log entries out of a log export", str(block.get("filter")))


# -- the tables: what each rule reads, per cloud ---------------------------------

_SINKS = tuple(f"google_logging_{n}_sink" for n in ("project", "organization", "folder", "billing_account"))
_AUDIT_CONFIGS = tuple(f"google_{n}_iam_audit_config" for n in ("project", "folder", "organization"))
_ALI_DB_LISTS = ("security_ips", "db_instance_ip_arrays.security_ips")

# Rules that read one side of a change; what is new after it gets reported.
_EXPOSURE: dict[str, tuple[Callable[[Side], Iterator[Risk]], ...]] = {
    # Google Cloud (every google_*_iam_member/_binding/_policy is matched by name, see _rules_for)
    "google_bigquery_dataset": (gcp_dataset,),
    "google_bigquery_dataset_access": (gcp_dataset,),
    "google_storage_bucket_access_control": (gcp_acl,),
    "google_storage_default_object_access_control": (gcp_acl,),
    "google_storage_object_access_control": (gcp_acl,),
    "google_cloud_run_v2_service": (gcp_run,),
    "google_compute_firewall": (_network(gcp_firewall),),
    "google_sql_database_instance": (gcp_sql,),
    "google_service_account_key": (new_key,),
    "google_logging_project_exclusion": (gcp_exclusion,),
    **{name: (gcp_sink_exclusions,) for name in _SINKS},
    **{name: (gcp_audit_exemptions,) for name in _AUDIT_CONFIGS},
    # AWS
    "aws_s3_bucket_policy": (_resource_policy("policy"),),
    "aws_s3_bucket": (_canned_acl, _resource_policy("policy")),
    "aws_s3_bucket_acl": (_canned_acl,),
    "aws_sqs_queue_policy": (_resource_policy("policy"),),
    "aws_sns_topic_policy": (_resource_policy("policy"),),
    "aws_kms_key": (_resource_policy("policy"),),
    "aws_kms_key_policy": (_resource_policy("policy"),),
    "aws_secretsmanager_secret_policy": (_resource_policy("policy"),),
    "aws_ecr_repository_policy": (_resource_policy("policy"),),
    "aws_lambda_permission": (aws_lambda_permission,),
    "aws_lambda_function_url": (aws_function_url,),
    "aws_iam_role": (_resource_policy("assume_role_policy"), _aws_managed, _identity_policy("inline_policy.policy")),
    "aws_iam_role_policy_attachment": (_aws_attached,),
    "aws_iam_user_policy_attachment": (_aws_attached,),
    "aws_iam_group_policy_attachment": (_aws_attached,),
    "aws_iam_policy_attachment": (_aws_attached,),
    "aws_iam_policy": (_identity_policy("policy"),),
    "aws_iam_role_policy": (_identity_policy("policy"),),
    "aws_iam_user_policy": (_identity_policy("policy"),),
    "aws_iam_group_policy": (_identity_policy("policy"),),
    "aws_iam_access_key": (new_key,),
    "aws_security_group": (_network(aws_security_group),),
    "aws_security_group_rule": (_network(aws_group_rule),),
    "aws_vpc_security_group_ingress_rule": (_network(aws_vpc_rule),),
    "aws_db_instance": (_public_address("publicly_accessible"),),
    "aws_rds_cluster": (_public_address("publicly_accessible"),),
    "aws_rds_cluster_instance": (_public_address("publicly_accessible"),),
    "aws_redshift_cluster": (_public_address("publicly_accessible"),),
    # Azure
    "azurerm_role_assignment": (azure_role,),
    "azurerm_storage_container": (azure_container,),
    "azurerm_storage_account": (azure_account,),
    "azurerm_network_security_group": (_network(azure_group),),
    "azurerm_network_security_rule": (_network(_azure_rule),),
    "azurerm_mssql_firewall_rule": (azure_db_rule,),
    "azurerm_postgresql_flexible_server_firewall_rule": (azure_db_rule,),
    "azurerm_mysql_flexible_server_firewall_rule": (azure_db_rule,),
    "azuread_application_password": (new_key,),
    "azuread_service_principal_password": (new_key,),
    # Oracle Cloud
    "oci_objectstorage_bucket": (oci_bucket,),
    "oci_objectstorage_preauthrequest": (oci_preauth,),
    "oci_identity_policy": (oci_policy,),
    "oci_identity_api_key": (new_key,),
    "oci_identity_customer_secret_key": (new_key,),
    "oci_identity_auth_token": (new_key,),
    "oci_core_security_list": (_network(oci_security_list),),
    "oci_core_network_security_group_security_rule": (_network(oci_group_rule),),
    "oci_database_autonomous_database": (_allow_list("whitelisted_ips"),),
    # Alibaba Cloud
    "alicloud_oss_bucket": (_canned_acl, _resource_policy("policy")),
    "alicloud_oss_bucket_acl": (_canned_acl,),
    "alicloud_oss_bucket_policy": (_resource_policy("policy"),),
    "alicloud_kms_key": (_resource_policy("policy"),),
    "alicloud_kms_secret": (_resource_policy("policy"),),
    "alicloud_ram_role": (_resource_policy("assume_role_policy_document", "document"),),
    "alicloud_ram_policy": (_identity_policy("policy_document", "document"),),
    "alicloud_ram_role_policy_attachment": (_ali_attached,),
    "alicloud_ram_user_policy_attachment": (_ali_attached,),
    "alicloud_ram_group_policy_attachment": (_ali_attached,),
    "alicloud_resource_manager_policy_attachment": (_ali_attached,),
    "alicloud_ram_access_key": (new_key,),
    "alicloud_security_group_rule": (_network(ali_group_rule),),
    "alicloud_db_instance": (_allow_list(*_ALI_DB_LISTS),),
    "alicloud_polardb_cluster": (_allow_list("security_ips", "db_cluster_ip_array.security_ips"),),
    "alicloud_mongodb_instance": (_allow_list("security_ip_list", "security_ip_groups.security_ip_list"),),
    "alicloud_kvstore_instance": (_allow_list("security_ips"),),
}

_LOG = "TFP006"
_KEEP: dict[str, tuple[Keep, ...]] = {
    "google_storage_bucket": (
        _on("public_access_prevention", "Turns off public access blocking (`public_access_prevention`)",
            default="inherited", want="enforced"),),
    "google_sql_database_instance": (_protection(), _protection("settings.deletion_protection_enabled")),
    "google_spanner_database": (_protection(),),
    "google_bigquery_table": (_protection(),),
    "google_bigtable_instance": (_protection(),),
    "google_container_cluster": (_protection(),),
    "google_alloydb_cluster": (_protection(),),
    "google_firestore_database": (_protection("delete_protection_state", "DELETE_PROTECTION_ENABLED"),),
    "google_project": (_protection("deletion_policy", "PREVENT"),),
    "google_kms_crypto_key": (_protection("deletion_policy", "PREVENT"),),
    **{name: (Keep("disabled", lambda v: v is not True, False, _LOG, "Disables a log export"),) for name in _SINKS},
    "aws_s3_bucket_public_access_block": tuple(map(_no_public_block, (
        "block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets"))),
    "aws_s3_account_public_access_block": tuple(map(_no_public_block, (
        "block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets"))),
    "aws_db_instance": (_protection(),),
    "aws_rds_cluster": (_protection(),),
    "aws_docdb_cluster": (_protection(),),
    "aws_neptune_cluster": (_protection(),),
    "aws_dynamodb_table": (_protection("deletion_protection_enabled"),),
    "aws_cloudtrail": (
        _on("enable_logging", "Stops CloudTrail audit logging", _LOG, default=True),
        _on("is_multi_region_trail", "Limits CloudTrail audit logging to one region", _LOG),
        _on("include_global_service_events", "Drops sign-in and permission events from CloudTrail", _LOG, default=True),
        _on("enable_log_file_validation", "Turns off tamper detection for audit logs", _LOG),
    ),
    "aws_guardduty_detector": (_on("enable", "Suspends GuardDuty threat detection", _LOG, default=True),),
    "aws_config_configuration_recorder_status": (_on("is_enabled", "Stops the AWS Config recorder", _LOG),),
    "azurerm_key_vault": (
        _on("purge_protection_enabled", "Turns off purge protection for a key vault"),
        _off("public_network_access_enabled", "Opens a key vault to public networks"),
    ),
    "azurerm_storage_account": (_off("public_network_access_enabled", "Opens a storage account to public networks"),),
    "azurerm_mssql_server": (_off("public_network_access_enabled", "Opens a database server to public networks"),),
    "azurerm_postgresql_flexible_server": (
        _off("public_network_access_enabled", "Opens a database server to public networks"),),
    "azurerm_cosmosdb_account": (_off("public_network_access_enabled", "Opens a database to public networks"),),
    "azurerm_security_center_subscription_pricing": (
        _on("tier", "Downgrades Defender for Cloud threat protection to Free", _LOG, default="Free", want="Standard"),),
    "azurerm_mssql_server_extended_auditing_policy": (
        _on("enabled", "Turns off database auditing", _LOG, default=True),),
    "azurerm_monitor_activity_log_alert": (_on("enabled", "Disables a security alert", _LOG, default=True),),
    "oci_mysql_mysql_db_system": (_protection("deletion_policy.is_delete_protected"),),
    "oci_cloud_guard_cloud_guard_configuration": (
        _on("status", "Turns off Cloud Guard threat detection", _LOG, default="DISABLED", want="ENABLED"),),
    "oci_logging_log": (_on("is_enabled", "Turns off a log", _LOG),),
    "alicloud_oss_bucket_public_access_block": (_no_public_block("block_public_access"),),
    "alicloud_actiontrail_trail": (
        _on("status", "Stops ActionTrail audit logging", _LOG, default="Enable", want="Enable"),),
    "alicloud_db_instance": (_protection(),),
    "alicloud_polardb_cluster": (_protection("deletion_lock", 1),),
    "alicloud_kvstore_instance": (_protection("instance_release_protection"),),
    "alicloud_kms_key": (_protection("deletion_protection", "Enabled"),),
}
# Resources that are themselves the safeguard: deleting one switches it off.
_GUARDS = frozenset({
    "aws_s3_bucket_public_access_block", "aws_s3_account_public_access_block",
    "alicloud_oss_bucket_public_access_block",
})

# Other ways a safeguard shrinks, comparing both sides.
_LESS: dict[str, tuple[Callable[[Side, Side], Iterator[Risk]], ...]] = {
    "google_logging_project_bucket_config": (_fewer_days("retention_days"),),
    "oci_audit_configuration": (_fewer_days("retention_period_days"),),
    **{name: (_dropped("audit_log_config.log_type", "Stops audit logging of"),) for name in _AUDIT_CONFIGS},
    "azurerm_monitor_diagnostic_setting": (
        _dropped("enabled_log.category", "Stops sending these logs"),
        _dropped("enabled_log.category_group", "Stops sending these logs"),
    ),
}

# Deleting one of these stops logging or detection.
_WATCHERS = frozenset({
    *_SINKS, *_AUDIT_CONFIGS, "google_scc_project_notification_config", "google_scc_organization_custom_module",
    "google_scc_management_project_security_health_analytics_custom_module",
    "aws_cloudtrail", "aws_guardduty_detector", "aws_config_configuration_recorder",
    "aws_config_configuration_recorder_status", "aws_securityhub_account", "aws_flow_log",
    "azurerm_monitor_diagnostic_setting", "azurerm_monitor_activity_log_alert",
    "azurerm_security_center_subscription_pricing", "azurerm_mssql_server_extended_auditing_policy",
    "azurerm_log_analytics_workspace",
    "oci_logging_log", "oci_cloud_guard_target", "oci_cloud_guard_cloud_guard_configuration",
    "alicloud_actiontrail_trail", "alicloud_threat_detection_instance",
})
_LOCKS = frozenset({"azurerm_management_lock"})

# Deleting or replacing one of these loses data, or the keys to it.
_DATA = frozenset({
    "google_sql_database_instance", "google_spanner_database", "google_bigquery_dataset", "google_bigquery_table",
    "google_bigtable_instance", "google_firestore_database", "google_alloydb_cluster", "google_redis_instance",
    "google_storage_bucket", "google_kms_crypto_key", "google_kms_key_ring", "google_project",
    "google_secret_manager_secret",
    "aws_s3_bucket", "aws_db_instance", "aws_rds_cluster", "aws_dynamodb_table", "aws_kms_key",
    "aws_redshift_cluster", "aws_docdb_cluster", "aws_neptune_cluster", "aws_efs_file_system",
    "azurerm_storage_account", "azurerm_storage_container", "azurerm_mssql_server", "azurerm_mssql_database",
    "azurerm_postgresql_flexible_server", "azurerm_mysql_flexible_server", "azurerm_cosmosdb_account",
    "azurerm_key_vault", "azurerm_resource_group",
    "oci_objectstorage_bucket", "oci_database_autonomous_database", "oci_database_db_system",
    "oci_mysql_mysql_db_system", "oci_kms_key", "oci_kms_vault", "oci_identity_compartment",
    "alicloud_oss_bucket", "alicloud_db_instance", "alicloud_polardb_cluster", "alicloud_mongodb_instance",
    "alicloud_kvstore_instance", "alicloud_ots_table", "alicloud_nas_file_system", "alicloud_kms_key",
    "alicloud_kms_secret",
})

# Resource-type prefixes with tables above; anything else is named as not checked.
_CLOUDS = {"google": "Google Cloud", "aws": "AWS", "azurerm": "Azure", "azuread": "Microsoft Entra ID",
           "oci": "Oracle Cloud", "alicloud": "Alibaba Cloud"}
_GCP_IAM = re.compile(r"google_\w+_iam_(?:member|binding|policy)")


def _rules_for(kind: str) -> tuple[Callable[[Side], Iterator[Risk]], ...]:
    return (gcp_iam,) if _GCP_IAM.fullmatch(kind) else _EXPOSURE.get(kind, ())


def _known(kind: str) -> bool:
    return bool(_rules_for(kind)) or any(kind in table for table in (_KEEP, _LESS, _DATA, _WATCHERS, _LOCKS))


# -- judging one change ------------------------------------------------------------


def _judge(kind: str, actions: list[str], change: dict) -> tuple[list[Risk], Optional[Side], Optional[Side]]:
    """The risks this change introduces, with the two sides (for what was unreadable or looked at)."""
    before = after = None
    if isinstance(change.get("before"), dict):
        before = Side(change["before"], None, change.get("before_sensitive"))
    if "delete" not in actions or "create" in actions:
        after = Side(change.get("after") or {}, change.get("after_unknown"), change.get("after_sensitive"))
    risks: list[Risk] = []
    if "delete" in actions:
        again = ("deletes it and creates a new, empty one" if "create" in actions else "deletes it")
        if kind in _DATA:
            risks.append(Risk(("destroy",), "TFP007", "high", f"{'Replaces' if after else 'Deletes'} a data store or key",
                              f"Terraform {again}. What is stored there (or encrypted with that key) can be lost for good.",
                              "Check that a backup exists and that this is intended. `prevent_destroy` in the resource's "
                              "`lifecycle` block stops accidents."))
        if kind in _WATCHERS and after is None:
            risks.append(_safeguard(("gone",), "TFP006", "Removes logging or threat detection"))
        if kind in _LOCKS and after is None:
            risks.append(_safeguard(("unlock",), "TFP008", "Removes a lock that protects resources from deletion"))
    old: list[Risk] = []
    new: list[Risk] = []
    for check in _rules_for(kind):
        if before is not None:
            old.extend(check(before))
        if after is not None:
            new.extend(check(after))
    had = {r.key for r in old}
    # Every port already open covers any single one.
    if ("open", "all") in had:
        had |= {("open", port) for port in _PORTS}
    risks += [r for r in new if r.key not in had]
    if before is not None:
        if after is not None or kind in _GUARDS:
            for keep in _KEEP.get(kind, ()):
                risks += _lost(before, after, keep)
        if after is not None:
            for less in _LESS.get(kind, ()):
                risks += less(before, after)
    return list({r.key: r for r in risks}.values()), before, after


def _differs(before: Side, after: Side, path: str) -> bool:
    def flat(side: Side) -> str:
        found = []
        for value in side.get(path):
            raw = value.raw
            if isinstance(raw, str) and raw.startswith("{"):
                try:
                    raw = json.loads(raw)
                except ValueError:
                    pass
            found.append(json.dumps(raw, sort_keys=True, default=str))
        return "\n".join(sorted(found))
    return flat(before) != flat(after)


# -- the plan -----------------------------------------------------------------------


def load_plan(data: bytes, name: str = "the input") -> dict:
    """Parse `terraform show -json` output, with a helpful message for the usual mix-ups."""
    if len(data) > MAX_PLAN_BYTES:
        raise PlanError(f"{name} is larger than {MAX_PLAN_BYTES // 1_000_000} MB; check a smaller part of your setup")
    how = ("make the JSON form of a plan with:\n"
           "  terraform plan -out=plan.bin && terraform show -json plan.bin > plan.json")
    if data.startswith(b"PK"):
        raise PlanError(f"{name} is the binary plan file; {how}")
    if name.endswith((".tf", ".tfstate", ".hcl")) or re.match(
            rb"\s*(?:#|//|/\*|(?:resource|terraform|provider|module|variable|data|locals|output)\b)", data[:200]):
        raise PlanError(f"{name} is Terraform source or state, not a plan; {how}")
    try:
        # PowerShell's `>` writes UTF-16.
        plan = json.loads(data.decode("utf-16" if data[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig"))
    except RecursionError:
        raise PlanError(f"{name} is nested too deeply to be a Terraform plan") from None
    except ValueError:
        raise PlanError(f"{name} is not complete, valid JSON (cut off, or not `terraform show -json` output); {how}") \
            from None
    version = plan.get("format_version") if isinstance(plan, dict) else None
    if not isinstance(version, str):
        raise PlanError(f"{name} is not a Terraform JSON plan (no format_version); {how}")
    if version.split(".")[0] != "1":
        raise PlanError(f"{name} uses plan format {_clean(version)[:20]}; only format 1.x is understood")
    if "resource_changes" not in plan and "planned_values" not in plan:
        raise PlanError(f"{name} holds Terraform state, not a plan; {how}")
    return plan


def _entries(plan: dict, section: str) -> Iterator[tuple[str, str, list[str], dict]]:
    entries = plan.get(section, [])
    if not isinstance(entries, list):
        raise PlanError(f"`{section}` is not a list: this is not a valid plan")
    for entry in entries:
        change = entry.get("change") if isinstance(entry, dict) else None
        actions = change.get("actions") if isinstance(change, dict) else None
        address, kind = (entry.get("address"), entry.get("type")) if isinstance(entry, dict) else (None, None)
        if not (isinstance(address, str) and isinstance(kind, str) and isinstance(actions, list) and actions
                and all(a in ("no-op", "create", "read", "update", "delete", "forget") for a in actions)):
            raise PlanError(f"an entry in `{section}` is missing its address, type or actions, or has an unknown action")
        if entry.get("mode", "managed") == "managed" and set(actions) & {"create", "update", "delete"}:
            yield address, kind, actions, change


def _written(plan: dict) -> dict[str, set[str]]:
    """Which attributes each resource block sets itself, by address without indexes."""
    found: dict[str, set[str]] = {}
    configuration = plan.get("configuration")
    pending = [("", configuration.get("root_module") if isinstance(configuration, dict) else None)]
    while pending:
        prefix, module = pending.pop()
        if not isinstance(module, dict):
            continue
        for resource in _list(module.get("resources")):
            if isinstance(resource, dict) and isinstance(resource.get("expressions"), dict):
                found[f"{prefix}{resource.get('address')}"] = set(resource["expressions"])
        calls = module.get("module_calls")
        for name, call in (calls.items() if isinstance(calls, dict) else ()):
            if len(prefix) < 500 and isinstance(call, dict):
                pending.append((f"{prefix}module.{name}.", call.get("module")))
    return found


def _names(items: Iterable[str]) -> str:
    unique = sorted({_clean(i)[:80] for i in items})
    return ", ".join(unique[:8]) + (f" and {len(unique) - 8} more" if len(unique) > 8 else "")


def check_plan(plan: dict) -> ScanReport:
    """Findings for what the plan changes (and what drifted), worst first. Raises `PlanError`."""
    try:
        return _check(plan)
    except RecursionError:
        raise PlanError("the plan is nested too deeply to be read") from None
    except (TypeError, ValueError, AttributeError, KeyError) as exc:  # a shape no real plan has: never "all clear"
        raise PlanError(f"the plan holds something unexpected ({type(exc).__name__}) and could not be checked") from None


def _check(plan: dict) -> ScanReport:
    findings: list[ScanFinding] = []
    written = _written(plan)
    foreign: dict[str, int] = {}
    unruled: list[str] = []
    checked_count = drift_count = 0

    def add(risk: Risk, address: str, drift: bool) -> None:
        title = f"Changed outside Terraform: {risk.title}" if drift else risk.title
        why = risk.why + (" Someone or something changed this without going through Terraform." if drift else "")
        findings.append(ScanFinding(risk.rule, risk.severity, title, _clean(address)[:300], 0, why, risk.fix))

    for section, drift in (("resource_changes", False), ("resource_drift", True)):
        for address, kind, actions, change in _entries(plan, section):
            prefix = kind.split("_")[0]
            if prefix not in _CLOUDS:
                if not drift:
                    foreign[prefix] = foreign.get(prefix, 0) + 1
                continue
            if not _known(kind):
                if not drift:
                    unruled.append(kind)
                continue
            checked_count += not drift
            drift_count += drift
            risks, before, after = _judge(kind, actions, change)
            if drift and after is None:
                risks = []  # the wording of planned deletions does not fit one that already happened
            for risk in risks:
                add(risk, address, drift)
            if drift:
                if not risks and before is not None:
                    paths = before.asked | (after.asked if after else set())
                    changed = sorted({p.split(".")[0] for p in paths if after and _differs(before, after, p)})
                    if after is None or changed:
                        what = "it was deleted" if after is None else "changed: " + ", ".join(changed)
                        severity = "high" if after is None and kind in _DATA | _WATCHERS | _GUARDS else "medium"
                        add(Risk(("drift",), "TFP009", severity, f"A security-relevant resource was edited ({what})",
                                 "What is running no longer matches your Terraform files.",
                                 "Find out who made the change (your cloud's audit log shows it). Then apply to undo "
                                 "it, or write it into the files."), address, drift)
                continue
            if after is None:
                continue
            # An attribute the provider fills in by itself is "unknown" without being anybody's choice.
            own = written.get(re.sub(r"\[[^\[\]]*\]", "", address))
            unknown = change.get("after_unknown")
            hidden = sorted({
                p for p in after.unread if not p.startswith("!")
                and not (own is not None and isinstance(unknown, dict) and unknown.get(p.split(".")[0]) is True
                         and p.split(".")[0] not in own)
                and not (p in _TARGETS and p != "scope")
            })
            unread = sorted(p[1:] for p in after.unread if p.startswith("!"))
            if unread:
                add(Risk(("unread",), "TFP010", "low", f"Could not read `{', '.join(unread)}`",
                         "It is not in a form this check understands, so it was NOT checked.",
                         "Review it by hand."), address, drift)
            if hidden:
                add(Risk(("unknown",), "TFP010", "low", f"Can't tell until apply: `{', '.join(hidden)}`",
                         "Terraform does not know this value yet, so it was not checked and could be risky.",
                         "Review where the value comes from, or run this check again on the next plan after apply."),
                    address, drift)

    not_checked = [
        "resources that are not managed by this Terraform configuration, and changes made in the console to anything "
        "Terraform does not track",
        "risk that was already there before this change (this is a check of the change, not an audit of your cloud)",
        "whether deny rules, firewall priorities or organization policies elsewhere block what is reported, or what a "
        "custom role really allows",
        "what your code, containers and startup scripts do once deployed",
        "drift that Terraform did not see (nothing to compare with `-refresh=false`)",
    ]
    for prefix, count in sorted(foreign.items()):
        not_checked.insert(0, f"{count} change(s) from the provider `{_clean(prefix)[:40]}`: this tool has no rules "
                              "for it")
    if unruled:
        not_checked.insert(0, f"{len(unruled)} change(s) to resource types without a rule: {_names(unruled)}")
    if plan.get("errored") is True:
        not_checked.insert(0, "the rest of your setup: Terraform reported an error, so this plan is partial")
    elif plan.get("complete") is False:
        not_checked.insert(0, "later changes: Terraform says this plan is incomplete and needs another round")
    findings.sort(key=lambda f: (SEVERITIES.index(f.severity), f.file, f.id, f.title))
    checked = [
        f"{checked_count} planned change(s) and {drift_count} outside change(s) for public access, powerful roles and "
        "new keys, open admin and database ports, audit logging and threat detection, deleted data and safeguards "
        f"({', '.join(_CLOUDS.values())})",
    ]
    return ScanReport(findings, checked, not_checked)


def _read(source: str, stdin: Any) -> bytes:
    if source == "-":
        return stdin.read(MAX_PLAN_BYTES + 1)
    path = Path(source)
    if path.exists() and not path.is_file():
        raise PlanError(f"{source} is not a file")
    with path.open("rb") as handle:
        return handle.read(MAX_PLAN_BYTES + 1)


def check_plan_file(source: str, stdin: Any = None) -> ScanReport:
    """`check_plan` for a file path, or `-` with a binary `stdin`."""
    return check_plan(load_plan(_read(source, stdin), "standard input" if source == "-" else source))
