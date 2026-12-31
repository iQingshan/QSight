"""Task-scoped egress policy and target gate (pure control primitives).

Every outbound target of a task is checked against an explicit allowlist:

* ``hosts`` -- exact hostnames or ``*.example.com`` wildcards (subdomains only)
* ``cidrs`` -- IP networks; these also allow IP literals and constrain
  sensitive addresses returned by an optional resolver
* ``ports`` -- default ``{80, 443}``; ``ports=None`` means any port
* ``allow_loopback`` / ``allow_private`` / ``allow_metadata`` -- sensitive
  targets are *hard-denied* unless the matching flag is set, even when listed
* anything outside the scope is denied; a public out-of-scope target is
  reported with ``approval_required=True`` so a caller can route it to an
  operator instead of failing silently.  The worker-facing ``http_request``
  gate does exactly that via the persistent operator-handoff engine (phase
  ``egress``, see :mod:`qsight.core.egress_approval`): it opens/consults a
  handoff record and keeps denying until an operator approves that host+port.

The module does no network I/O and no DNS lookups on its own.  Pass
``resolve=callable`` (host -> iterable of IP strings) to also reject hostnames
that resolve into loopback/private/metadata space.  Without a resolver, known
local names (``localhost``, ``metadata.google.internal``, ...) are still
classified, but arbitrary DNS names are treated as ordinary hostnames.

``check_url`` / ``check_host`` / ``target_gate`` return an
:class:`EgressDecision` (truthy only when allowed) and never raise for policy
denials.  ``require_url`` / ``require_host`` raise :class:`EgressDenied`.
"""

from __future__ import annotations

import contextlib
import ipaddress
import re
from collections.abc import Mapping
from dataclasses import dataclass, replace
from typing import Any
from urllib.parse import urlsplit

__all__ = [
    "ALLOWED_SCHEMES",
    "DEFAULT_PORTS",
    "METADATA_IPS",
    "EgressDecision",
    "EgressDenied",
    "EgressPolicy",
    "classify_host",
    "denial_text",
    "merge_task_scope",
    "normalize_host",
    "policy_for_task",
    "policy_for_scope",
    "target_gate",
    "task_egress_decision",
    "task_egress_policy",
]

DEFAULT_PORTS = frozenset({80, 443})
ALLOWED_SCHEMES = frozenset({"http", "https", "ws", "wss"})
_SCHEME_PORTS = {"http": 80, "https": 443, "ws": 80, "wss": 443}

#: well-known cloud metadata endpoints (IMDS / ECS / Aliyun / GCP)
METADATA_IPS = frozenset(
    ipaddress.ip_address(x)
    for x in (
        "169.254.169.254",   # AWS / GCP / Azure / OpenStack / DigitalOcean
        "169.254.170.2",     # AWS ECS task metadata
        "169.254.170.23",    # AWS EKS Pod Identity
        "100.100.100.200",   # Aliyun
        "fd00:ec2::254",     # AWS IPv6 IMDS
        "fd20:ce::254",      # GCP IPv6 metadata
    )
)
_METADATA_HOSTS = frozenset(
    {
        "metadata.google.internal",
        "metadata.goog",
        "instance-data",
        "instance-data.ec2.internal",
        "metadata.tencentyun.com",
    }
)
_LOOPBACK_HOSTS = frozenset(
    {"localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback"}
)
_SENSITIVE = ("metadata", "loopback", "private")
_ALLOW_FLAG = {
    "metadata": "allow_metadata",
    "loopback": "allow_loopback",
    "private": "allow_private",
}
_LABEL_RE = re.compile(r"^[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?$")


# --------------------------------------------------------------------------- #
# Primitive helpers
# --------------------------------------------------------------------------- #
def _iter_entries(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, str):
        return [p for p in re.split(r"[\s,;]+", value.strip()) if p]
    if isinstance(value, (bytes, bytearray)):
        return [bytes(value).decode("utf-8", "ignore")]
    try:
        return list(value)
    except TypeError:
        return [value]


def _parse_ip(value: Any) -> Any:
    """Return an ``ip_address`` object or ``None``."""
    try:
        return ipaddress.ip_address(str(value).strip().strip("[]"))
    except ValueError:
        return None


def _valid_hostname(host: str) -> bool:
    if not host or len(host) > 253:
        return False
    return all(label and len(label) <= 63 and _LABEL_RE.match(label) for label in host.split("."))


def normalize_host(host: Any) -> str:
    """Lowercase, strip brackets/trailing dot and canonicalize IP literals."""
    h = str(host or "").strip().lower()
    if h.startswith("[") and h.endswith("]"):
        h = h[1:-1]
    h = h.rstrip(".")
    ip = _parse_ip(h)
    return str(ip) if ip is not None else h


def _classify_ip(ip: Any) -> str:
    mapped = getattr(ip, "ipv4_mapped", None)
    if mapped is not None:
        ip = mapped
    if ip in METADATA_IPS:
        return "metadata"
    if ip.is_loopback:
        return "loopback"
    if (
        ip.is_link_local
        or ip.is_private
        or ip.is_reserved
        or ip.is_multicast
        or ip.is_unspecified
        or not ip.is_global
    ):
        return "private"
    return "public"


def classify_host(host: Any) -> str:
    """Classify a host as metadata / loopback / private / public / unknown / invalid."""
    h = normalize_host(host)
    if not h:
        return "invalid"
    if h in _METADATA_HOSTS:
        return "metadata"
    if h in _LOOPBACK_HOSTS or h.endswith(".localhost"):
        return "loopback"
    ip = _parse_ip(h)
    if ip is not None:
        return _classify_ip(ip)
    return "unknown" if _valid_hostname(h) else "invalid"


def _ip_in_nets(ip: Any, nets: tuple) -> bool:
    candidates = [ip]
    mapped = getattr(ip, "ipv4_mapped", None)
    if mapped is not None:
        candidates.append(mapped)
    for net in nets:
        for candidate in candidates:
            if candidate.version == net.version and candidate in net:
                return True
    return False


def _coerce_port(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    try:
        port = int(str(value).strip())
    except (TypeError, ValueError):
        return None
    return port if 1 <= port <= 65535 else None


def _split_host_port(entry: str) -> tuple[str, int | None]:
    """Split ``host`` / ``host:port`` / ``[v6]:port``; raise ``ValueError`` if malformed."""
    e = entry.strip()
    if not e:
        raise ValueError("empty target")
    if e.startswith("["):
        host, sep, rest = e[1:].partition("]")
        if not sep or not host:
            raise ValueError(f"malformed IPv6 target {entry!r}")
        if not rest:
            return host, None
        if not rest.startswith(":") or not rest[1:].isdigit():
            raise ValueError(f"malformed port in target {entry!r}")
        return host, int(rest[1:])
    if e.count(":") == 1:
        host, _, port_s = e.partition(":")
        if not host or not port_s.isdigit():
            raise ValueError(f"malformed target {entry!r}; expected host or host:port")
        return host, int(port_s)
    return e, None  # bare host or bare IPv6


def _host_pattern(entry: Any) -> str:
    h = normalize_host(entry)
    if not h:
        raise ValueError("empty host entry")
    if _parse_ip(h) is not None:
        return h
    if h.startswith("*."):
        suffix = h[2:]
        if "." not in suffix or not _valid_hostname(suffix):
            raise ValueError(f"invalid wildcard host {entry!r}; use *.example.com")
        return "*." + suffix
    if "://" in h or "/" in h or ":" in h or "*" in h:
        raise ValueError(
            f"hosts entries must be bare hostnames/IPs (not URLs, CIDRs or ports): {entry!r}"
        )
    if not _valid_hostname(h):
        raise ValueError(f"invalid host name: {entry!r}")
    return h


def _parse_cidrs(value: Any) -> tuple:
    nets = []
    for raw in _iter_entries(value):
        try:
            nets.append(ipaddress.ip_network(str(raw).strip(), strict=False))
        except ValueError as exc:
            raise ValueError(f"invalid CIDR entry {raw!r}: {exc}") from None
    return tuple(nets)


def _parse_ports(value: Any) -> frozenset[int] | None:
    if value is None:
        return None  # explicit None -> any port
    if isinstance(value, bool):
        raise ValueError(f"invalid port: {value!r}")
    if isinstance(value, int):
        raw_list: list[Any] = [value]
    elif isinstance(value, str):
        raw_list = [p for p in re.split(r"[\s,;]+", value.strip()) if p]
    else:
        try:
            raw_list = list(value)
        except TypeError:
            raise ValueError(f"invalid ports: {value!r}") from None
    out: set[int] = set()
    for raw in raw_list:
        if isinstance(raw, bool):
            raise ValueError(f"invalid port: {raw!r}")
        try:
            port = int(str(raw).strip())
        except (TypeError, ValueError):
            raise ValueError(f"invalid port: {raw!r}") from None
        if not 1 <= port <= 65535:
            raise ValueError(f"port out of range (1-65535): {port}")
        out.add(port)
    return frozenset(out)


def _parse_schemes(value: Any) -> frozenset[str]:
    out = {str(s).strip().lower() for s in _iter_entries(value)}
    unknown = sorted(s for s in out if s not in _SCHEME_PORTS)
    if unknown:
        raise ValueError(f"unsupported scheme(s) {unknown}; allowed: {sorted(_SCHEME_PORTS)}")
    return frozenset(out)


def _target_text(host: str, port: int | None) -> str:
    h = f"[{host}]" if ":" in host else host
    return f"{h}:{port}" if port is not None else h


# --------------------------------------------------------------------------- #
# Decision
# --------------------------------------------------------------------------- #
@dataclass(frozen=True, slots=True)
class EgressDecision:
    """Result of a policy check.

    ``allowed`` is the only field a transport layer should trust.  When it is
    false, ``approval_required`` says whether asking an operator could still
    unblock the target (out-of-scope public host / port); sensitive targets are
    hard-denied and need an explicit policy flag instead.
    """

    allowed: bool
    code: str
    reason: str
    host: str = ""
    port: int | None = None
    scheme: str | None = None
    category: str = "public"
    approval_required: bool = False
    matched: str = ""
    target: str = ""

    def __bool__(self) -> bool:
        return self.allowed

    @property
    def outcome(self) -> str:
        if self.allowed:
            return "allow"
        return "approval_required" if self.approval_required else "deny"

    def as_dict(self) -> dict[str, Any]:
        return {
            "allowed": self.allowed,
            "outcome": self.outcome,
            "approval_required": self.approval_required,
            "code": self.code,
            "reason": self.reason,
            "host": self.host,
            "port": self.port,
            "scheme": self.scheme,
            "category": self.category,
            "matched": self.matched,
            "target": self.target,
        }


class EgressDenied(PermissionError):
    """Raised by the ``require_*`` helpers; carries the full decision."""

    def __init__(self, decision: EgressDecision) -> None:
        self.decision = decision
        super().__init__(decision.reason)


# --------------------------------------------------------------------------- #
# Policy
# --------------------------------------------------------------------------- #
class EgressPolicy:
    """A task-scoped egress allowlist; empty scope denies everything."""

    def __init__(
        self,
        *,
        hosts: Any = (),
        ports: Any = DEFAULT_PORTS,
        cidrs: Any = (),
        allow_loopback: bool = False,
        allow_private: bool = False,
        allow_metadata: bool = False,
        approval_out_of_scope: bool = True,
        schemes: Any = ALLOWED_SCHEMES,
    ) -> None:
        self.hosts = frozenset(_host_pattern(h) for h in _iter_entries(hosts))
        self._wildcards = tuple(sorted(h for h in self.hosts if h.startswith("*.")))
        self.cidrs = _parse_cidrs(cidrs)
        self.ports = _parse_ports(ports)
        self.allow_loopback = bool(allow_loopback)
        self.allow_private = bool(allow_private)
        self.allow_metadata = bool(allow_metadata)
        self.approval_out_of_scope = bool(approval_out_of_scope)
        self.schemes = _parse_schemes(schemes)

    @classmethod
    def from_scope(
        cls,
        scope: Any,
        *,
        allow_loopback: bool = False,
        allow_private: bool = False,
        allow_metadata: bool = False,
        ports: Any = None,
        approval_out_of_scope: bool = True,
        schemes: Any = ALLOWED_SCHEMES,
    ) -> "EgressPolicy":
        """Build a policy from task ``scope`` entries (same shapes as the task UI).

        Accepts ``https://host[:port][/path]``, ``host[:port]`` and CIDRs.
        URL entries contribute their effective port; ``host:port`` entries
        contribute that port; a bare host adds the default ports 80/443.  If
        ``ports`` is given explicitly it replaces the derived port set.  The
        sensitive-target flags stay opt-in (pass them from settings).
        """
        hosts: list[str] = []
        cidrs: list[Any] = []
        derived_ports: set[int] = set()
        bare_host = False
        for raw in _iter_entries(scope):
            entry = str(raw).strip()
            if not entry or entry.startswith("#"):
                continue
            if "://" in entry:
                try:
                    parts = urlsplit(entry)
                    scheme = (parts.scheme or "").lower()
                    host = parts.hostname or ""
                    explicit = parts.port
                except ValueError as exc:
                    raise ValueError(f"invalid scope URL {entry!r}: {exc}") from None
                if not host or scheme not in _SCHEME_PORTS:
                    raise ValueError(f"invalid scope URL {entry!r}")
                hosts.append(host)
                derived_ports.add(explicit if explicit is not None else _SCHEME_PORTS[scheme])
                continue
            if "/" in entry:
                try:
                    cidrs.append(ipaddress.ip_network(entry, strict=False))
                except ValueError as exc:
                    raise ValueError(f"invalid scope entry {entry!r}: {exc}") from None
                continue
            host, explicit = _split_host_port(entry)
            hosts.append(host)
            if explicit is not None:
                derived_ports.add(explicit)
            else:
                bare_host = True
        final_ports: Any = ports
        if final_ports is None:
            final_ports = set(derived_ports)
            if bare_host or not final_ports:
                final_ports |= set(DEFAULT_PORTS)
        return cls(
            hosts=hosts,
            ports=final_ports,
            cidrs=cidrs,
            allow_loopback=allow_loopback,
            allow_private=allow_private,
            allow_metadata=allow_metadata,
            approval_out_of_scope=approval_out_of_scope,
            schemes=schemes,
        )

    # ---------------- inspection ----------------
    def __repr__(self) -> str:
        return (
            f"EgressPolicy(hosts={sorted(self.hosts)!r}, "
            f"cidrs={[str(c) for c in self.cidrs]!r}, "
            f"ports={sorted(self.ports) if self.ports is not None else 'any'!r})"
        )

    def as_dict(self) -> dict[str, Any]:
        return {
            "hosts": sorted(self.hosts),
            "cidrs": [str(c) for c in self.cidrs],
            "ports": sorted(self.ports) if self.ports is not None else None,
            "allow_loopback": self.allow_loopback,
            "allow_private": self.allow_private,
            "allow_metadata": self.allow_metadata,
            "approval_out_of_scope": self.approval_out_of_scope,
            "schemes": sorted(self.schemes),
        }

    def _sensitive_allowed(self, category: str) -> bool:
        return bool(getattr(self, _ALLOW_FLAG.get(category, "allow_private")))

    def _port_allowed(self, port: int | None) -> bool:
        return port is None or self.ports is None or port in self.ports

    def _match_host(self, host: str) -> str:
        """Return the allowlist rule that covers ``host`` (or ``''``)."""
        if host in self.hosts:
            return "host"
        for pattern in self._wildcards:
            suffix = pattern[1:]  # ".example.com"
            # Match ScopePolicy semantics: "*.example.com" covers the apex
            # example.com as well as its subdomains.  Previously egress rejected
            # the apex while the scope policy allowed it (task scope "*.zt-g.cn"
            # could not fetch zt-g.cn even though it resolves).
            if host == pattern[2:] or host.endswith(suffix):
                return "wildcard"
        ip = _parse_ip(host)
        if ip is not None and _ip_in_nets(ip, self.cidrs):
            return "cidr"
        return ""

    # ---------------- evaluation ----------------
    def _evaluate(
        self,
        host: Any,
        port: int | None,
        *,
        scheme: str | None = None,
        resolver: Any = None,
        target: str = "",
    ) -> EgressDecision:
        raw_port = port
        if port is not None:
            port = _coerce_port(port)
            if port is None:
                return EgressDecision(
                    allowed=False, code="invalid_target", reason=f"invalid port {raw_port!r}",
                    host=normalize_host(host), category="invalid", target=target,
                )
        host = normalize_host(host)
        if not target:
            target = _target_text(host, port)
        if not host or not (_parse_ip(host) is not None or _valid_hostname(host)):
            return EgressDecision(
                allowed=False, code="invalid_target", reason=f"invalid host {host!r}",
                host=host, port=port, scheme=scheme, category="invalid", target=target,
            )
        category = classify_host(host)

        # 1) Sensitive destinations need an explicit opt-in flag, even in scope.
        if category in _SENSITIVE and not self._sensitive_allowed(category):
            flag = _ALLOW_FLAG[category]
            return EgressDecision(
                allowed=False, code="blocked_sensitive",
                reason=f"{category} target {host!r} is blocked; set {flag}=True to allow it explicitly",
                host=host, port=port, scheme=scheme, category=category, target=target,
            )

        # 2) Host/CIDR allowlist (default deny).
        matched = self._match_host(host)
        if not matched:
            return EgressDecision(
                allowed=False, code="out_of_scope",
                reason=f"host {host!r} is not in this task's egress allowlist",
                host=host, port=port, scheme=scheme, category=category,
                approval_required=self.approval_out_of_scope, target=target,
            )

        # 3) Port allowlist.
        if not self._port_allowed(port):
            allowed_ports = "any" if self.ports is None else str(sorted(self.ports))
            return EgressDecision(
                allowed=False, code="port_not_allowed",
                reason=f"port {port} is not allowed for {host!r} (allowed ports: {allowed_ports})",
                host=host, port=port, scheme=scheme, category=category, matched=matched,
                approval_required=self.approval_out_of_scope, target=target,
            )

        # 4) Optional DNS resolution: reject hostnames pointing into sensitive space.
        if resolver is not None and _parse_ip(host) is None:
            try:
                raw_addrs = list(resolver(host) or [])
            except Exception as exc:  # resolver failure is fail-closed
                return EgressDecision(
                    allowed=False, code="dns_unresolved",
                    reason=f"could not resolve {host!r}: {exc}",
                    host=host, port=port, scheme=scheme, category=category,
                    matched=matched, target=target,
                )
            addrs = []
            for raw in raw_addrs:
                ip = _parse_ip(str(raw).strip())
                if ip is None:
                    return EgressDecision(
                        allowed=False, code="dns_unresolved",
                        reason=f"resolver returned invalid address {raw!r} for {host!r}",
                        host=host, port=port, scheme=scheme, category=category,
                        matched=matched, target=target,
                    )
                addrs.append(ip)
            if not addrs:
                return EgressDecision(
                    allowed=False, code="dns_unresolved",
                    reason=f"{host!r} resolved to no addresses",
                    host=host, port=port, scheme=scheme, category=category,
                    matched=matched, target=target,
                )
            resolved_categories = [_classify_ip(ip) for ip in addrs]
            for ip, acat in zip(addrs, resolved_categories):
                if acat == "public":
                    continue
                if not self._sensitive_allowed(acat):
                    flag = _ALLOW_FLAG[acat]
                    return EgressDecision(
                        allowed=False, code="blocked_sensitive",
                        reason=(
                            f"{host!r} resolves to {acat} address {ip}; "
                            f"set {flag}=True to allow it explicitly"
                        ),
                        host=host, port=port, scheme=scheme, category=acat,
                        matched=matched, target=target,
                    )
                if self.cidrs and not _ip_in_nets(ip, self.cidrs):
                    return EgressDecision(
                        allowed=False, code="resolved_out_of_scope",
                        reason=f"{host!r} resolves to {ip}, outside the allowed CIDRs",
                        host=host, port=port, scheme=scheme, category=acat,
                        matched=matched, target=target,
                    )
            category = next((c for c in resolved_categories if c != "public"), "public")

        return EgressDecision(
            allowed=True, code="ok", reason=f"target {host!r} is in task scope",
            host=host, port=port, scheme=scheme, category=category,
            matched=matched, target=target,
        )

    # ---------------- public checks ----------------
    def check_url(self, url: Any, *, resolve: Any = None) -> EgressDecision:
        """Check a full URL (http/https/ws/wss).  Returns a decision, never raises."""
        raw = "" if url is None else str(url)
        if (
            not raw.strip()
            or "\\" in raw
            or any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw)
        ):
            return EgressDecision(
                allowed=False, code="invalid_target",
                reason="URL is empty or contains whitespace/control characters/backslashes",
                target=raw.strip(), category="invalid",
            )
        raw = raw.strip()
        try:
            parts = urlsplit(raw)
        except ValueError as exc:
            return EgressDecision(
                allowed=False, code="invalid_target", reason=f"unparseable URL: {exc}",
                target=raw, category="invalid",
            )
        scheme = (parts.scheme or "").lower()
        if scheme not in self.schemes:
            return EgressDecision(
                allowed=False, code="scheme_not_allowed",
                reason=f"scheme {scheme or '(empty)'!r} is not allowed",
                scheme=scheme or None, target=raw, category="invalid",
            )
        try:
            host = parts.hostname or ""
            explicit_port = parts.port
        except ValueError as exc:
            return EgressDecision(
                allowed=False, code="invalid_target", reason=f"invalid URL host/port: {exc}",
                scheme=scheme, target=raw, category="invalid",
            )
        port = explicit_port if explicit_port is not None else _SCHEME_PORTS[scheme]
        return self._evaluate(host, port, scheme=scheme, resolver=resolve, target=raw)

    def check_host(self, host: Any, port: Any = None, *,
                   resolve: Any = None) -> EgressDecision:
        """Check a bare host (+ optional port).  ``port=None`` skips the port gate."""
        decided_port = None
        if port is not None:
            decided_port = _coerce_port(port)
            if decided_port is None:
                return EgressDecision(
                    allowed=False, code="invalid_target", reason=f"invalid port {port!r}",
                    host=normalize_host(host), category="invalid",
                )
        return self._evaluate(host, decided_port, resolver=resolve)

    def require_url(self, url: Any, *, resolve: Any = None) -> EgressDecision:
        decision = self.check_url(url, resolve=resolve)
        if not decision.allowed:
            raise EgressDenied(decision)
        return decision

    def require_host(self, host: Any, port: Any = None, *,
                     resolve: Any = None) -> EgressDecision:
        decision = self.check_host(host, port, resolve=resolve)
        if not decision.allowed:
            raise EgressDenied(decision)
        return decision

    def gate(self, target: Any, *, port: Any = None, scheme: str | None = None,
             resolve: Any = None) -> EgressDecision:
        """Alias for the module-level :func:`target_gate` bound to this policy."""
        return target_gate(self, target, port=port, scheme=scheme, resolve=resolve)


def target_gate(
    policy: EgressPolicy,
    target: Any,
    *,
    port: Any = None,
    scheme: str | None = None,
    resolve: Any = None,
) -> EgressDecision:
    """Evaluate one target in any common shape and return its decision.

    Accepts a URL, ``host``, ``host:port``, ``[v6]:port``, ``(host, port)`` or a
    mapping with ``url`` -- or ``host`` plus optional ``port``/``scheme``.
    For URL targets the URL's own scheme/port are authoritative; ``scheme`` and
    ``port`` arguments only apply to bare host targets.  A bare host with
    neither port nor scheme is host-only checked (the port gate is skipped).
    """
    if isinstance(target, Mapping):
        if target.get("url"):
            target = target["url"]
        else:
            tgt_port = target.get("port")
            tgt_scheme = target.get("scheme")
            if tgt_port is not None:
                port = tgt_port
            if tgt_scheme is not None:
                scheme = tgt_scheme
            target = target.get("host") or target.get("hostname") or ""
    if isinstance(target, (tuple, list)):
        if len(target) != 2:
            return EgressDecision(
                allowed=False, code="invalid_target",
                reason="target tuple must be (host, port)", target=repr(target),
                category="invalid",
            )
        target, port = target
    raw = str(target or "").strip()
    if not raw:
        return EgressDecision(
            allowed=False, code="invalid_target", reason="empty target", category="invalid",
        )
    if "://" in raw:
        return policy.check_url(raw, resolve=resolve)
    try:
        host, parsed_port = _split_host_port(raw)
    except ValueError as exc:
        return EgressDecision(
            allowed=False, code="invalid_target", reason=str(exc), target=raw,
            category="invalid",
        )
    eff_port = port if port is not None else parsed_port
    sch = str(scheme).strip().lower() if scheme is not None else ""
    if sch:
        if sch not in policy.schemes:
            return EgressDecision(
                allowed=False, code="scheme_not_allowed",
                reason=f"scheme {sch!r} is not allowed", host=normalize_host(host),
                scheme=sch, target=raw, category="invalid",
            )
        if eff_port is None:
            eff_port = _SCHEME_PORTS.get(sch)
    decision = policy.check_host(host, eff_port, resolve=resolve)
    if sch:
        decision = replace(decision, scheme=sch)
    return replace(decision, target=raw)


# --------------------------------------------------------------------------- #
# Task-scoped execution gate (store task scope + settings)
# --------------------------------------------------------------------------- #
def merge_task_scope(task: Any, extra_rows: Any = ()) -> list[str]:
    """Return the task's effective scope: ``tasks.scope`` + manual ``task_scope`` rows.

    Rows may be raw strings or mappings carrying a ``value`` key (the shape
    returned by ``Store.list_task_scope``).  Order is preserved and duplicates
    are dropped.  The same merge is used by the operator egress-preview API.
    """
    raw_scope: Any = ()
    if isinstance(task, Mapping):
        raw_scope = task.get("scope") or ()
    elif task is not None:
        raw_scope = task
    out: list[str] = []
    for raw in list(_iter_entries(raw_scope)) + list(_iter_entries(extra_rows)):
        value = raw.get("value") if isinstance(raw, Mapping) else raw
        text = str(value or "").strip()
        if text and text not in out:
            out.append(text)
    return out


def _has_bare_host(scope: Any) -> bool:
    """True when any scope entry is a bare hostname/IP (no explicit port/scheme)."""
    for raw in _iter_entries(scope):
        entry = str(raw).strip()
        if not entry or entry.startswith("#"):
            continue
        if "://" in entry or "/" in entry:
            continue
        try:
            _host, port = _split_host_port(entry)
        except ValueError:
            continue
        if port is None:
            return True
    return False


def policy_for_scope(
    scope: Any,
    *,
    settings: Any = None,
    allow_private: bool | None = None,
    allow_loopback: bool | None = None,
    allow_metadata: bool | None = None,
) -> EgressPolicy:
    """Build the execution-time policy for task ``scope`` entries.

    Sensitive flags default to ``settings.allow_private_targets`` for private +
    loopback targets; metadata is always opt-in.  Ports follow the egress
    preview's derivation except that a bare-host scope entry (which historically
    meant "this host on any port" in :class:`qsight.security.policy.ScopePolicy`)
    keeps the task's any-port behaviour.  Explicit ``host:port`` / URL entries
    still restrict ports to the derived set.
    """
    sensitive_default = bool(getattr(settings, "allow_private_targets", False))
    private = sensitive_default if allow_private is None else bool(allow_private)
    loopback = sensitive_default if allow_loopback is None else bool(allow_loopback)
    metadata = False if allow_metadata is None else bool(allow_metadata)
    entries = list(_iter_entries(scope))
    policy = EgressPolicy.from_scope(
        entries,
        allow_loopback=loopback,
        allow_private=private,
        allow_metadata=metadata,
    )
    if _has_bare_host(entries):
        policy.ports = None
    return policy


def policy_for_task(
    task: Any,
    extra_rows: Any = (),
    *,
    settings: Any = None,
    allow_private: bool | None = None,
    allow_loopback: bool | None = None,
    allow_metadata: bool | None = None,
) -> EgressPolicy:
    """Build the execution-time policy from a task row + manual scope rows."""
    return policy_for_scope(
        merge_task_scope(task, extra_rows),
        settings=settings,
        allow_private=allow_private,
        allow_loopback=allow_loopback,
        allow_metadata=allow_metadata,
    )


async def task_egress_policy(store: Any, task_id: str, settings: Any = None) -> EgressPolicy:
    """Load the task's scope from ``store`` and build its execution egress policy.

    Raises when the task/scope cannot be loaded or parsed; callers that gate
    network I/O must treat any exception as a denial (see
    :func:`task_egress_decision`).
    """
    if not str(task_id or "").strip():
        raise ValueError("task_id is required for task egress policy")
    getter = getattr(store, "get_task", None)
    if not callable(getter):
        raise RuntimeError("store cannot load task scope (no get_task)")
    task = await getter(str(task_id))
    if not isinstance(task, Mapping):
        raise ValueError(f"task {task_id!r} scope is unavailable")
    extra: list[Any] = []
    lister = getattr(store, "list_task_scope", None)
    if callable(lister):
        # A scope read failure must not silently fall back to the task column.
        extra = list(await lister(str(task_id)) or [])
    return policy_for_task(task, extra, settings=settings)


async def task_egress_decision(
    store: Any,
    task_id: str,
    target: Any,
    *,
    settings: Any = None,
    port: Any = None,
    scheme: str | None = None,
    resolve: Any = None,
) -> EgressDecision:
    """Fail-closed, task-scoped check for one outbound target.

    ``target`` accepts every shape supported by :func:`target_gate` (URL,
    ``host``, ``host:port``, ``(host, port)``, mapping).  Any problem loading
    the task row, its manual scope rows, or parsing the allowlist yields a
    non-allowed decision rather than an exception, so request paths can never
    "fail open" by accident.
    """
    target_text = ""
    with contextlib.suppress(Exception):
        target_text = str(target if not isinstance(target, Mapping)
                          else (target.get("url") or target.get("host") or ""))[:300]
    try:
        policy = await task_egress_policy(store, task_id, settings)
    except Exception as exc:  # noqa: BLE001 - fail closed on any load/build error
        detail = f"{type(exc).__name__}: {exc}"[:240]
        return EgressDecision(
            allowed=False, code="policy_unavailable",
            reason=f"task egress policy unavailable: {detail}",
            target=target_text, category="invalid",
        )
    return policy.gate(target, port=port, scheme=scheme, resolve=resolve)


def denial_text(decision: EgressDecision) -> str:
    """One-line, model-facing description of a denied egress decision."""
    return f"{decision.code}: {decision.reason}"
