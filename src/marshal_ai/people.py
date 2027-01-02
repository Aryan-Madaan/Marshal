"""The people who approve held calls: who they are, and what each may decide.

In the decision service's config (`marshal-ai serve --clients service.yaml`)::

    roles:
      payments-lead: {approve: [issue_refund]}     # may see and decide these tools
      on-call: {approve: ["*"]}
      auditor: {view: ["*"]}                       # may see, never decide
    people:
      maria: {token_sha256: "<from serve-token>", roles: [payments-lead]}

A person proves who they are with their own token, and the service checks the
role before a decision is stored:

    export MARSHAL_APPROVER_TOKEN=...
    marshal-ai approvals list http://127.0.0.1:8787
    marshal-ai approvals approve http://127.0.0.1:8787 apr-1234

Nothing is allowed unless a role says so. People and agents never share a
token: an agent's token can't approve, and a person's can't act as an agent.
The queue's file must be writable by the service alone, since whoever can write
it can forge a decision.
"""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any, Iterable, Mapping, Optional
from urllib.parse import urlsplit

__all__ = ["ApprovalsClient", "Person", "Role"]

ANY = "*"
_HEX64 = re.compile(r"[0-9a-f]{64}")


def _names(value: Any, what: str) -> frozenset[str]:
    # A bare string is iterable too, and would become a set of letters.
    if isinstance(value, str) or not isinstance(value, Iterable):
        raise ValueError(f"{what} must be a list of names")
    names = list(value)
    if not all(isinstance(n, str) and n for n in names):
        raise ValueError(f"{what} must be a list of names")
    return frozenset(names)


@dataclass(frozen=True)
class Role:
    """Tools by exact name, or "*" for all. Approving includes seeing."""

    approve: frozenset[str] = frozenset()
    view: frozenset[str] = frozenset()

    def __post_init__(self) -> None:
        for name in ("approve", "view"):
            object.__setattr__(self, name, _names(getattr(self, name), name))
        if not self.approve | self.view:
            raise ValueError("a role needs approve or view")


@dataclass(frozen=True)
class Person:
    """Someone who may sign in to the approvals of a decision service."""

    name: str
    token_sha256: str
    roles: tuple[Role, ...]

    def __post_init__(self) -> None:
        if not isinstance(self.token_sha256, str) or not _HEX64.fullmatch(self.token_sha256.lower()):
            raise ValueError("token_sha256 must be the 64-character hex SHA-256 of the person's token")
        object.__setattr__(self, "token_sha256", self.token_sha256.lower())
        if not self.roles:
            raise ValueError("roles: name at least one")

    def may_approve(self, tool: str) -> bool:
        return any(tool in role.approve or ANY in role.approve for role in self.roles)

    def may_view(self, tool: str) -> bool:
        return self.may_approve(tool) or any(tool in role.view or ANY in role.view for role in self.roles)


def read_people(people: Mapping[str, Any], roles: Mapping[str, Any]) -> dict[str, Person]:
    """The `people` and `roles` sections. Raises `ValueError` naming the entry."""
    known: dict[str, Role] = {}
    for name, spec in roles.items():
        if not isinstance(spec, dict) or set(spec) - {"approve", "view"}:
            raise ValueError(f"roles.{name}: takes approve and view, each a list of tool names")
        try:
            known[name] = Role(**spec)
        except ValueError as exc:
            raise ValueError(f"roles.{name}: {exc}") from exc
    found: dict[str, Person] = {}
    for name, spec in people.items():
        if not name.isprintable() or len(name) > 100:
            raise ValueError("people: a name must be printable and at most 100 characters")
        if not isinstance(spec, dict) or set(spec) != {"token_sha256", "roles"}:
            raise ValueError(f"people.{name}: needs token_sha256 and roles, and nothing else")
        try:
            wanted = spec["roles"]
            if missing := sorted(_names(wanted, "roles") - set(known)):
                raise ValueError(f"there is no role {missing[0]!r}")
            found[name] = Person(name, spec["token_sha256"], tuple(known[r] for r in wanted))
        except ValueError as exc:
            raise ValueError(f"people.{name}: {exc}") from exc
    return found


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None  # a redirect would carry the token elsewhere


class ApprovalsClient:
    """Lists and decides held calls through a decision service, signed in with
    a person's token."""

    def __init__(self, url: str, token: str, timeout_seconds: float = 10.0) -> None:
        parts = urlsplit(url)
        local = parts.hostname in ("127.0.0.1", "localhost", "::1")
        if parts.scheme != "https" and not (parts.scheme == "http" and local):
            raise ValueError("the address must be https, or http on this computer: the token would travel in the clear")
        if parts.username or parts.password or parts.query or parts.fragment or not parts.hostname:
            raise ValueError("the address must be like https://marshal.example, with nothing else in it")
        if not token or not token.isascii() or not token.isprintable() or " " in token:
            raise ValueError("the token is missing or not readable")
        self._url = url.rstrip("/")
        self._token = token
        self._timeout = timeout_seconds
        # No proxy for a local address: it would see the token.
        handlers: list[Any] = [_NoRedirect(), *([urllib.request.ProxyHandler({})] if local else [])]
        self._opener = urllib.request.build_opener(*handlers)

    def _post(self, path: str, body: dict[str, Any]) -> dict[str, Any]:
        request = urllib.request.Request(
            self._url + path, data=json.dumps(body).encode(), method="POST",
            headers={"Authorization": f"Bearer {self._token}", "Content-Type": "application/json"})
        try:
            with self._opener.open(request, timeout=self._timeout) as response:
                return json.loads(response.read(4 * 1024 * 1024))
        except urllib.error.HTTPError as exc:
            try:
                reason = json.loads(exc.read(65536))["error"]
            except (ValueError, KeyError, TypeError, OSError):
                reason = "no reason given"
            raise ValueError(f"the service said no ({exc.code}): {reason}") from None
        except (OSError, ValueError) as exc:
            raise ValueError(f"the service could not be reached ({type(exc).__name__})") from None

    def pending(self) -> list[dict[str, Any]]:
        return self._post("/v1/approvals/list", {})["approvals"]

    def decide(self, approval_id: str, approve: bool, note: Optional[str] = None) -> dict[str, Any]:
        body: dict[str, Any] = {"approval_id": approval_id, "decision": "approve" if approve else "decline"}
        if note:
            body["note"] = note
        return self._post("/v1/approvals/decide", body)
