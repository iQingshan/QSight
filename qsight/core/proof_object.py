"""Proof Object 2.0 — auditable, tamper-evident proof certificates.

A ``ProofObject`` turns a finding (or any claim) into a replayable evidence
object: claim, asset/scope, the minimal request, positive/negative controls,
counterevidence, an oracle, proof strength/basis, exact evidence refs and
quotes, retests, capabilities, assumptions, expiry conditions, author and an
independent verifier.  The certificate is sealed with a SHA-256 digest that
also commits to the previous certificate in its chain.

Design goals
------------
* **Generic** — no vulnerability-specific logic, no new tools.  It only
  describes and checks evidence; callers decide what the evidence is.
* **Import-safe** — importing this module touches only the standard library.
  The optional online verifier imports ``observed_gate`` / ``archive`` lazily
  and only takes a duck-typed store object.
* **Offline-verifiable** — :func:`offline_verify` needs no database and no
  network: it re-computes the canonical digest, checks the schema and applies
  the "may this be called verified?" policy.  :func:`verify_chain` also checks
  the hash-chain links between certificates.
* **Store-backed** — :func:`store_proof` / :func:`get_proof` /
  :func:`list_proofs` persist the certificate JSON in the ``settings`` table
  (one document per task, chained) and append an audit entry to ``activity``.
  :func:`verify_against_store` additionally checks that every evidence ref
  exists in this task and that every quote appears verbatim in the referenced
  exchange/activity/observed-fact text.

Canonical evidence refs
-----------------------
``exchange:<id>`` (aka ``traffic#<id>`` / ``exchange#<id>``),
``activity:<id>``, ``fact:<node_id>`` (aka ``#<node_id>``),
``finding:<id>``, ``tool_run:<id>``, ``cap:<node_id>``, ``retest:<id>``,
``asset:<id>``, ``file:<path>`` and raw ``http(s)://`` URLs.  The builder
canonicalises aliases; refs with an unknown scheme are kept verbatim and only
produce a validation warning (offline) or a resolution failure (online).

Example
-------
::

    from qsight.core import proof_object as po

    proof = po.build_proof_object(
        claim="admin default password allows login",
        scope_asset="http://target/admin/login",
        minimal_request="POST /admin/login username=admin&password=admin",
        positive_control="admin/admin -> 302 /admin with session cookie",
        negative_control="admin/wrong -> 200 login page, no cookie",
        oracle="only the correct password sets Set-Cookie and opens /admin",
        proof_level=3,
        proof_basis="executed-live",
        evidence_refs=["traffic#123", "traffic#124"],
        quotes=["Set-Cookie: session=...", "Invalid password"],
        retests=["reproduced twice, 2/2"],
        expires_if=["admin password rotated"],
        verifier="independent verifier worker",
    )
    result = po.offline_verify(proof)         # -> ok=True, verified=True
    await po.store_proof(store, task_id, proof)

Nothing in this module writes findings, proves goals, or executes requests.
"""

from __future__ import annotations

import contextlib
import copy
import hashlib
import json
import re
import secrets
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field, fields
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# --------------------------------------------------------------------------- #
# Constants
# --------------------------------------------------------------------------- #

#: Schema identifier stamped on every certificate.
SCHEMA = "qsight.proof-object/2.0"
SCHEMA_VERSION = "2.0"

#: ``prev_digest`` of the first certificate in a chain.
GENESIS_DIGEST = "0" * 64

#: PoE 0-4, same ladder as ``tools.verify_finding`` (docs/313).
PROOF_LEVELS: dict[int, str] = {
    0: "unverified",
    1: "error-or-difference",
    2: "structural-manipulation",
    3: "real-data",
    4: "critical-impact",
}

#: ``proof_basis`` vocabulary (docs/313/314).
PROOF_BASES: tuple[str, ...] = (
    "executed-live",
    "executed-lab",
    "static-analysis-unexecuted",
)

#: Bases that can support a ``verified`` proof.  Unexecuted static analysis
#: is a lead, never a proof.
VERIFIABLE_BASES: frozenset[str] = frozenset({"executed-live", "executed-lab"})

#: Minimum ``proof_level`` for a verified proof.
MIN_VERIFIED_LEVEL = 3

#: Minimum length (after stripping) of an evidence quote.
MIN_QUOTE_LEN = 4

#: settings key prefix for the per-task proof document
_SETTINGS_PREFIX = "proof.v2."
#: activity.kind used for the append-only audit entry
ACTIVITY_KIND = "proof"
#: default activity worker/author label
DEFAULT_ACTOR = "proof_object"

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_REF_RE = re.compile(r"^\s*([^:：\s#]+?)\s*[:：]\s*(.+?)\s*$")
_REF_HASH_RE = re.compile(r"^\s*([^:：\s#]+?)\s*#\s*(.+?)\s*$")
_URL_RE = re.compile(r"^https?://", re.I)

_KIND_ALIASES: dict[str, str] = {
    "traffic": "exchange",
    "exchange": "exchange",
    "流量": "exchange",
    "activity": "activity",
    "trace": "activity",
    "fact": "fact",
    "node": "fact",
    "finding": "finding",
    "findings": "finding",
    "tool_run": "tool_run",
    "toolrun": "tool_run",
    "tool-run": "tool_run",
    "run": "tool_run",
    "cap": "cap",
    "capability": "cap",
    "retest": "retest",
    "asset": "asset",
    "file": "file",
    "path": "file",
    "url": "url",
}

_TEXT_FIELDS: tuple[str, ...] = (
    "claim", "scope_asset", "minimal_request", "positive_control",
    "negative_control", "counterevidence", "oracle", "proof_basis",
    "created_at", "verifier", "schema", "proof_id", "task_id",
    "created_by", "prev_digest", "certificate_digest",
)
_LIST_FIELDS: tuple[str, ...] = (
    "evidence_refs", "quotes", "retests", "capabilities_used",
    "capabilities_gained", "assumptions", "expires_if",
)
_INT_FIELDS: tuple[str, ...] = ("proof_level", "finding_id", "sequence")


# --------------------------------------------------------------------------- #
# Errors
# --------------------------------------------------------------------------- #

class ProofObjectError(ValueError):
    """Base class for proof-object failures."""


class ProofFormatError(ProofObjectError):
    """The supplied value is not a parseable proof certificate."""


class ProofValidationError(ProofObjectError):
    """The certificate failed structural / policy validation."""

    def __init__(self, errors: Iterable[str] | str) -> None:
        self.errors: list[str] = (
            [errors] if isinstance(errors, str) else [str(e) for e in errors]
        )
        super().__init__("; ".join(self.errors))


class ProofStoreError(ProofObjectError):
    """The certificate could not be persisted (id conflict, schema clash...)."""


# --------------------------------------------------------------------------- #
# Small helpers (all tolerant; validation reports problems separately)
# --------------------------------------------------------------------------- #

def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _as_str(value: Any) -> str:
    if value is None:
        return ""
    return value if isinstance(value, str) else str(value)


def _coerce_int(value: Any, default: int = 0) -> int:
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return default


def _to_list(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        return copy.deepcopy(list(value))
    return [copy.deepcopy(value)]


def _builder_text_list(values: Any, *, keep_mapping: bool = False) -> list[Any]:
    """Normalise an argument for a list-of-strings field (strip, drop empties)."""
    if values is None:
        return []
    if isinstance(values, (str, bytes, bytearray)):
        values = [values.decode("utf-8", "replace") if isinstance(values, (bytes, bytearray))
                  else values]
    try:
        seq = list(values)
    except TypeError:
        seq = [values]
    out: list[Any] = []
    for item in seq:
        if keep_mapping and isinstance(item, Mapping):
            out.append(copy.deepcopy(dict(item)))
            continue
        if item is None:
            continue
        text = item if isinstance(item, str) else str(item)
        text = text.strip()
        if text:
            out.append(text)
    return out


def _parse_timestamp(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        return datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return None


def _is_sequence(value: Any) -> bool:
    return isinstance(value, (list, tuple))


# --------------------------------------------------------------------------- #
# Evidence references
# --------------------------------------------------------------------------- #

@dataclass(frozen=True, slots=True)
class EvidenceRef:
    """A parsed evidence reference (``kind`` + ``id``)."""

    kind: str
    id: str
    raw: str = ""

    @property
    def canonical(self) -> str:
        return self.id if self.kind == "url" else f"{self.kind}:{self.id}"

    @property
    def ref(self) -> str:
        return self.canonical


def parse_evidence_ref(raw: Any) -> EvidenceRef | None:
    """Parse a proof evidence reference into an :class:`EvidenceRef`.

    Accepts ``exchange:12``, ``traffic#12``, ``activity:3``, ``#7`` (fact node),
    ``fact:7``, ``finding:4``, ``tool_run:9``, ``cap:abc``, raw http(s) URLs,
    etc.  Returns ``None`` for values that do not match a known scheme.
    """
    if not isinstance(raw, str):
        return None
    text = raw.strip()
    if not text:
        return None
    # '#12' is the observed-fact node shorthand used across QSight evidence.
    if text.startswith("#") and text[1:].strip().isdigit():
        return EvidenceRef("fact", text[1:].strip(), raw=text)
    if _URL_RE.match(text):
        return EvidenceRef("url", text, raw=text)
    match = _REF_RE.match(text) or _REF_HASH_RE.match(text)
    if not match:
        return None
    kind_raw, ident = match.group(1).strip(), match.group(2).strip()
    kind = _KIND_ALIASES.get(kind_raw.lower())
    if kind is None or not ident:
        return None
    if kind == "url":
        return EvidenceRef("url", text, raw=text) if _URL_RE.match(text) else None
    return EvidenceRef(kind, ident, raw=text)


def canonical_ref(raw: Any) -> str:
    """Return the canonical token for a ref, or the stripped original."""
    if not isinstance(raw, str):
        raw = _as_str(raw)
    text = raw.strip()
    parsed = parse_evidence_ref(text)
    return parsed.canonical if parsed is not None else text


# --------------------------------------------------------------------------- #
# Canonical JSON + digests
# --------------------------------------------------------------------------- #

def canonical_json(value: Any) -> str:
    """Deterministic JSON used for digests: sorted keys, no spaces, UTF-8."""
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":"), allow_nan=False)


def compute_digest(body: Mapping[str, Any]) -> str:
    """SHA-256 of the canonical JSON of ``body`` without ``certificate_digest``."""
    data = dict(body)
    data.pop("certificate_digest", None)
    return hashlib.sha256(canonical_json(data).encode("utf-8")).hexdigest()


def compute_certificate_digest(proof: "ProofObject | Mapping[str, Any]") -> str:
    """Re-compute the digest of a :class:`ProofObject` or a raw mapping."""
    if isinstance(proof, ProofObject):
        return compute_digest(proof.to_dict())
    if isinstance(proof, Mapping):
        return compute_digest(proof)
    raise ProofFormatError("compute_certificate_digest expects ProofObject or mapping")


# --------------------------------------------------------------------------- #
# The certificate
# --------------------------------------------------------------------------- #

@dataclass(slots=True)
class ProofObject:
    """A sealed proof certificate (Proof Object 2.0).

    All content fields participate in ``certificate_digest``.  Use
    :func:`build_proof_object` / :func:`seal_proof` rather than mutating a
    sealed object: any change to content after sealing invalidates the digest
    and :func:`offline_verify` reports a mismatch.
    """

    # -- the claim and its controls -----------------------------------------
    claim: str = ""
    scope_asset: str = ""
    minimal_request: str = ""
    positive_control: str = ""
    negative_control: str = ""
    counterevidence: str = ""
    oracle: str = ""
    # -- strength -----------------------------------------------------------
    proof_level: int = 0
    proof_basis: str = ""
    # -- anchored evidence --------------------------------------------------
    evidence_refs: list[str] = field(default_factory=list)
    quotes: list[str] = field(default_factory=list)
    retests: list[Any] = field(default_factory=list)
    capabilities_used: list[str] = field(default_factory=list)
    capabilities_gained: list[str] = field(default_factory=list)
    assumptions: list[str] = field(default_factory=list)
    expires_if: list[str] = field(default_factory=list)
    # -- provenance ---------------------------------------------------------
    created_at: str = ""
    verifier: str = ""
    # -- identity / links ---------------------------------------------------
    schema: str = SCHEMA
    proof_id: str = ""
    task_id: str = ""
    finding_id: int = 0
    created_by: str = ""
    sequence: int = 0
    prev_digest: str = GENESIS_DIGEST
    certificate_digest: str = ""
    # -- forward-compatible extras (participate in the digest) --------------
    extra: dict[str, Any] = field(default_factory=dict)

    # -- convenience properties ---------------------------------------------
    @property
    def digest(self) -> str:
        return self.certificate_digest

    @property
    def asset(self) -> str:
        return self.scope_asset

    @property
    def independent_verifier(self) -> str:
        return self.verifier

    @property
    def is_verified(self) -> bool:
        """True when digest + structural + verified-policy checks all pass."""
        return self.offline_verify(require_verified=True).ok

    # -- conversion ---------------------------------------------------------
    def to_dict(self) -> dict[str, Any]:
        """Plain JSON-ready dict (known fields + preserved unknown extras)."""
        out: dict[str, Any] = copy.deepcopy(self.extra)
        for name in _KNOWN_FIELD_NAMES:
            out[name] = copy.deepcopy(getattr(self, name))
        return out

    def to_json(self, *, pretty: bool = False) -> str:
        return serialize_proof(self, pretty=pretty)

    def computed_digest(self) -> str:
        return compute_digest(self.to_dict())

    def seal(self, *, prev_digest: str | None = None,
             sequence: int | None = None) -> "ProofObject":
        return seal_proof(self, prev_digest=prev_digest, sequence=sequence)

    def summary(self) -> dict[str, Any]:
        """Compact metadata for logs / UI (does not run verification)."""
        return {
            "schema": self.schema,
            "proof_id": self.proof_id,
            "claim": self.claim,
            "scope_asset": self.scope_asset,
            "proof_level": self.proof_level,
            "proof_basis": self.proof_basis,
            "verifier": self.verifier,
            "created_at": self.created_at,
            "certificate_digest": self.certificate_digest,
            "prev_digest": self.prev_digest,
            "sequence": self.sequence,
            "evidence_refs": list(self.evidence_refs or []),
            "quotes_n": len(self.quotes or []),
            "retests_n": len(self.retests or []),
            "finding_id": self.finding_id,
            "task_id": self.task_id,
        }

    # -- verification shortcuts ---------------------------------------------
    def validate(self, *, require_verified: bool = False,
                 verify_digest: bool = True) -> "VerificationResult":
        return validate_proof(self, require_verified=require_verified,
                              verify_digest=verify_digest)

    def offline_verify(self, *, require_verified: bool = True) -> "VerificationResult":
        return offline_verify(self, require_verified=require_verified)


_KNOWN_FIELD_NAMES: tuple[str, ...] = tuple(
    f.name for f in fields(ProofObject) if f.name != "extra"
)


# --------------------------------------------------------------------------- #
# Building / sealing
# --------------------------------------------------------------------------- #

def new_proof_id() -> str:
    """Return a fresh opaque proof id."""
    return "po_" + secrets.token_hex(8)


def _clone(proof: ProofObject) -> ProofObject:
    """Deep-copy a proof so sealing never mutates the caller's object."""
    values: dict[str, Any] = {}
    for name in _KNOWN_FIELD_NAMES:
        values[name] = copy.deepcopy(getattr(proof, name))
    values["extra"] = copy.deepcopy(proof.extra)
    return ProofObject(**values)


def seal_proof(proof: "ProofObject | Mapping[str, Any] | str", *,
               prev_digest: str | None = None,
               sequence: int | None = None) -> ProofObject:
    """Return a copy of ``proof`` with chain fields set and digest recomputed.

    ``prev_digest`` defaults to the object's current value, ``sequence`` to its
    current value.  The original object is not mutated.
    """
    source = proof if isinstance(proof, ProofObject) else proof_from_dict(proof)
    sealed = _clone(source)
    if sequence is not None:
        sealed.sequence = _coerce_int(sequence, sealed.sequence)
    if prev_digest is not None:
        sealed.prev_digest = _as_str(prev_digest).strip().lower()
    sealed.certificate_digest = ""
    sealed.certificate_digest = compute_certificate_digest(sealed)
    return sealed


def build_proof_object(
    *,
    claim: str = "",
    scope_asset: str = "",
    minimal_request: str = "",
    positive_control: str = "",
    negative_control: str = "",
    counterevidence: str = "",
    oracle: str = "",
    proof_level: int = 0,
    proof_basis: str = "",
    evidence_refs: Iterable[Any] | str | None = None,
    quotes: Iterable[Any] | str | None = None,
    retests: Iterable[Any] | str | None = None,
    capabilities_used: Iterable[Any] | str | None = None,
    capabilities_gained: Iterable[Any] | str | None = None,
    assumptions: Iterable[Any] | str | None = None,
    expires_if: Iterable[Any] | str | None = None,
    created_at: str = "",
    verifier: str = "",
    # aliases seen in docs / call sites
    asset: str = "",
    scope: str = "",
    scope_asset_alias: str = "",
    independent_verifier: str = "",
    created_by: str = "",
    # identity and hash-chain positioning
    proof_id: str = "",
    task_id: str = "",
    finding_id: int = 0,
    sequence: int = 0,
    prev_digest: str = GENESIS_DIGEST,
    previous: "ProofObject | Mapping[str, Any] | None" = None,
    extra: Mapping[str, Any] | None = None,
    # optional inline validation
    validate: bool = False,
    require_verified: bool = False,
) -> ProofObject:
    """Build and seal a Proof Object 2.0 certificate.

    All list fields are normalised (stripped, empties dropped, duplicates in
    ``evidence_refs`` removed and known ref aliases canonicalised).  The object
    is always sealed: ``certificate_digest`` is computed over every field
    including ``prev_digest`` and ``sequence``.

    Pass ``previous=<earlier proof>`` to append to a hash chain without a
    store (``prev_digest``/``sequence`` are then taken from it).  With
    ``validate=True`` a :class:`ProofValidationError` is raised when the
    certificate fails validation (``require_verified=True`` additionally
    enforces the verified-proof policy).

    ``asset``, ``scope`` and ``scope_asset_alias`` are accepted as aliases
    for ``scope_asset``; ``independent_verifier`` for ``verifier``.
    """
    scope_asset = (scope_asset or scope_asset_alias or asset or scope or "")
    verifier = verifier or independent_verifier

    refs: list[str] = []
    for raw_ref in _builder_text_list(evidence_refs):
        token = canonical_ref(raw_ref)
        if token and token not in refs:
            refs.append(token)

    p = ProofObject(
        claim=_as_str(claim),
        scope_asset=_as_str(scope_asset),
        minimal_request=_as_str(minimal_request),
        positive_control=_as_str(positive_control),
        negative_control=_as_str(negative_control),
        counterevidence=_as_str(counterevidence),
        oracle=_as_str(oracle),
        proof_level=_coerce_int(proof_level, 0),
        proof_basis=_as_str(proof_basis).strip().lower(),
        evidence_refs=refs,
        quotes=_builder_text_list(quotes),
        retests=_builder_text_list(retests, keep_mapping=True),
        capabilities_used=_builder_text_list(capabilities_used),
        capabilities_gained=_builder_text_list(capabilities_gained),
        assumptions=_builder_text_list(assumptions),
        expires_if=_builder_text_list(expires_if),
        created_at=(_as_str(created_at).strip() or _utc_now()),
        verifier=_as_str(verifier),
        schema=SCHEMA,
        proof_id=(_as_str(proof_id).strip() or new_proof_id()),
        task_id=_as_str(task_id).strip(),
        finding_id=_coerce_int(finding_id, 0),
        created_by=_as_str(created_by),
        sequence=_coerce_int(sequence, 0),
        prev_digest=_as_str(prev_digest).strip().lower() or GENESIS_DIGEST,
        extra=copy.deepcopy(dict(extra)) if extra else {},
    )
    if previous is not None:
        prior = previous if isinstance(previous, ProofObject) else proof_from_dict(previous)
        p.prev_digest = prior.certificate_digest
        p.sequence = prior.sequence + 1
    sealed = seal_proof(p)
    if validate:
        result = offline_verify(sealed, require_verified=require_verified)
        if not result.ok:
            raise ProofValidationError(result.errors)
    return sealed


def build_proof(**kwargs: Any) -> ProofObject:
    """Alias for :func:`build_proof_object`."""
    return build_proof_object(**kwargs)


# --------------------------------------------------------------------------- #
# Dict / JSON conversion
# --------------------------------------------------------------------------- #

def proof_from_dict(data: "ProofObject | Mapping[str, Any] | str | bytes") -> ProofObject:
    """Build a :class:`ProofObject` from a mapping or JSON without sealing.

    Values are preserved as supplied (so a re-serialised object keeps its
    digest); missing fields fall back to dataclass defaults.  Unknown keys are
    kept in ``extra`` and still participate in digest computation.
    """
    if isinstance(data, ProofObject):
        return data
    if isinstance(data, (bytes, bytearray)):
        data = data.decode("utf-8")
    if isinstance(data, str):
        try:
            data = json.loads(data)
        except Exception as exc:  # noqa: BLE001 - normalised to ProofFormatError
            raise ProofFormatError(f"invalid proof JSON: {exc}") from exc
    if not isinstance(data, Mapping):
        raise ProofFormatError("proof object must be a JSON object / mapping")

    base = ProofObject()
    kwargs: dict[str, Any] = {}
    for name in _KNOWN_FIELD_NAMES:
        if name not in data:
            default = getattr(base, name)
            kwargs[name] = copy.deepcopy(default) if isinstance(default, (list, dict)) else default
            continue
        raw = data[name]
        if name in _TEXT_FIELDS:
            kwargs[name] = _as_str(raw)
        elif name in _LIST_FIELDS:
            kwargs[name] = _to_list(raw)
        elif name in _INT_FIELDS:
            kwargs[name] = _coerce_int(raw, 0)
        else:  # pragma: no cover - every known field is categorised above
            kwargs[name] = copy.deepcopy(raw)
    kwargs["extra"] = {
        str(k): copy.deepcopy(v) for k, v in data.items()
        if str(k) not in _KNOWN_FIELD_NAMES and k != "extra"
    }
    return ProofObject(**kwargs)


def proof_to_dict(proof: "ProofObject | Mapping[str, Any] | str") -> dict[str, Any]:
    """Return a JSON-ready dict for a proof object or raw mapping."""
    return (proof if isinstance(proof, ProofObject) else proof_from_dict(proof)).to_dict()


# --------------------------------------------------------------------------- #
# Validation / offline verification
# --------------------------------------------------------------------------- #

@dataclass(slots=True)
class VerificationResult:
    """Outcome of :func:`validate_proof` / :func:`offline_verify`."""

    ok: bool = False
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    digest: str = ""
    computed_digest: str = ""
    digest_ok: bool = False
    schema_ok: bool = False
    structural_ok: bool = False
    policy_ok: bool = False
    verified: bool = False
    require_verified: bool = False
    checks: dict[str, bool] = field(default_factory=dict)
    proof_level: int = 0
    proof_id: str = ""

    def __bool__(self) -> bool:
        return bool(self.ok)

    def raise_for_errors(self) -> "VerificationResult":
        if not self.ok:
            raise ProofValidationError(self.errors)
        return self


def _parse_any(proof: Any) -> tuple[ProofObject, dict[str, Any] | None]:
    """Return (parsed proof, raw mapping if the input was raw/JSON)."""
    if isinstance(proof, ProofObject):
        return proof, None
    if isinstance(proof, (bytes, bytearray)):
        proof = proof.decode("utf-8")
    if isinstance(proof, str):
        try:
            raw = json.loads(proof)
        except Exception as exc:  # noqa: BLE001
            raise ProofFormatError(f"invalid proof JSON: {exc}") from exc
        if not isinstance(raw, Mapping):
            raise ProofFormatError("proof object must be a JSON object")
        raw_dict = dict(raw)
        return proof_from_dict(raw_dict), raw_dict
    if isinstance(proof, Mapping):
        raw_dict = dict(proof)
        return proof_from_dict(raw_dict), raw_dict
    raise ProofFormatError(f"unsupported proof object type: {type(proof).__name__}")


def offline_verify(proof: "ProofObject | Mapping[str, Any] | str | bytes", *,
                   require_verified: bool = True,
                   verify_digest: bool = True) -> VerificationResult:
    """Verify a proof certificate with no database, network or clock access.

    Steps:

    1. parse (ProofObject / dict / JSON string) and check the schema;
    2. recompute the canonical SHA-256 digest and compare it with
       ``certificate_digest`` (tamper detection);
    3. structural checks (required identity/claim/asset fields, proof_level,
       proof_basis, timestamp, refs, chain-link format);
    4. when ``require_verified`` is True, enforce the verified-proof policy:
       ``proof_level >= 3``, an executed basis, a minimal request, positive and
       negative controls, an oracle, at least one evidence ref and at least one
       verbatim quote (>= 4 chars).

    ``ok`` means there are no errors (policy errors included when
    ``require_verified``); ``verified`` reports whether the strength policy
    holds in any case.  With ``verify_digest=False`` the digest check is
    skipped (draft validation); offline_verify defaults to checking it.
    """
    try:
        parsed, raw = _parse_any(proof)
    except Exception as exc:  # noqa: BLE001 - every parse failure is a result
        return VerificationResult(ok=False, errors=[f"proof object is not parseable: {exc}"],
                                  checks={"parse": False})

    errors: list[str] = []
    warnings: list[str] = []
    structural: list[str] = []

    # ---- parse/digest -----------------------------------------------------
    digest_body = dict(raw) if raw is not None else parsed.to_dict()
    provided = _as_str(digest_body.pop("certificate_digest", "")).strip().lower()
    computed = ""
    try:
        computed = compute_digest(digest_body)
    except Exception as exc:  # noqa: BLE001
        structural.append(f"proof content is not canonical-JSON serialisable: {exc}")
    digest_ok = True
    if verify_digest:
        digest_ok = bool(computed) and provided == computed and bool(_HEX64_RE.match(provided))
        if not provided:
            structural.append("certificate_digest is missing: proof is not sealed")
        elif not _HEX64_RE.match(provided):
            structural.append("certificate_digest is not a lowercase sha256 hex digest")
        elif computed and provided != computed:
            structural.append("certificate_digest mismatch: proof content changed after sealing")

    # ---- schema -----------------------------------------------------------
    schema_ok = parsed.schema == SCHEMA
    if not schema_ok:
        structural.append(f"unsupported schema {parsed.schema!r}; expected {SCHEMA!r}")
    if set(parsed.extra) & set(_KNOWN_FIELD_NAMES):
        structural.append("extra keys collide with reserved certificate fields")

    # ---- required identity / claim fields ---------------------------------
    for name in ("claim", "scope_asset", "verifier", "proof_id"):
        value = getattr(parsed, name)
        if not isinstance(value, str) or not value.strip():
            structural.append(f"{name} is required")
    if not isinstance(parsed.created_at, str) or not parsed.created_at.strip():
        structural.append("created_at is required")
    else:
        when = _parse_timestamp(parsed.created_at)
        if when is None:
            structural.append("created_at must be an ISO-8601 timestamp")
        elif when.tzinfo is None:
            warnings.append("created_at has no timezone offset (assumed UTC by convention)")

    # ---- proof level / basis ---------------------------------------------
    level_ok = isinstance(parsed.proof_level, int) and not isinstance(parsed.proof_level, bool)
    level = parsed.proof_level if level_ok else 0
    if not level_ok or not (0 <= level <= 4):
        structural.append("proof_level must be an integer in 0..4")
    basis = parsed.proof_basis.strip().lower() if isinstance(parsed.proof_basis, str) else ""
    if basis not in PROOF_BASES:
        structural.append(
            "proof_basis must be one of: " + ", ".join(PROOF_BASES))

    # ---- evidence refs / quotes / lists -----------------------------------
    if not _is_sequence(parsed.evidence_refs):
        structural.append("evidence_refs must be a list")
    else:
        if not parsed.evidence_refs:
            structural.append("evidence_refs must contain at least one reference")
        for ref in parsed.evidence_refs:
            if not isinstance(ref, str) or not ref.strip():
                structural.append("evidence_refs entries must be non-empty strings")
                continue
            if parse_evidence_ref(ref) is None:
                warnings.append(f"unrecognised evidence ref format: {ref[:80]!r}")
    if not _is_sequence(parsed.quotes):
        structural.append("quotes must be a list")
    else:
        for quote in parsed.quotes:
            if not isinstance(quote, str) or not quote.strip():
                structural.append("quotes entries must be non-empty strings")
    for name in ("capabilities_used", "capabilities_gained", "assumptions", "expires_if"):
        value = getattr(parsed, name)
        if not _is_sequence(value):
            structural.append(f"{name} must be a list")
        elif any(not isinstance(item, str) or not item.strip() for item in value):
            structural.append(f"{name} entries must be non-empty strings")
    if not _is_sequence(parsed.retests):
        structural.append("retests must be a list")

    # ---- hash-chain link format -------------------------------------------
    prev = parsed.prev_digest if isinstance(parsed.prev_digest, str) else ""
    prev_ok = bool(_HEX64_RE.match(prev))
    seq_ok = (isinstance(parsed.sequence, int) and not isinstance(parsed.sequence, bool)
              and parsed.sequence >= 0)
    if not prev_ok:
        structural.append("prev_digest must be a 64-char lowercase sha256 hex digest")
    if not seq_ok:
        structural.append("sequence must be a non-negative integer")
    if prev_ok and seq_ok:
        if parsed.sequence == 0 and prev != GENESIS_DIGEST:
            structural.append("sequence 0 certificate must use the genesis prev_digest")
        elif parsed.sequence > 0 and prev == GENESIS_DIGEST:
            warnings.append("sequence > 0 but prev_digest is the genesis digest (unchained)")

    if not isinstance(parsed.finding_id, int) or isinstance(parsed.finding_id, bool) \
            or parsed.finding_id < 0:
        structural.append("finding_id must be a non-negative integer")

    # ---- verified-proof policy --------------------------------------------
    policy_errors: list[str] = []
    if level < MIN_VERIFIED_LEVEL:
        policy_errors.append(
            f"proof_level {level} is below the minimum {MIN_VERIFIED_LEVEL} for a verified proof")
    if basis not in VERIFIABLE_BASES:
        policy_errors.append(
            f"proof_basis {basis or '<empty>'!r} cannot support 'verified' "
            f"(need one of: {', '.join(sorted(VERIFIABLE_BASES))})")
    for name, label in (("minimal_request", "minimal_request"),
                        ("positive_control", "positive_control"),
                        ("negative_control", "negative_control"),
                        ("oracle", "oracle")):
        value = getattr(parsed, name)
        if not isinstance(value, str) or not value.strip():
            policy_errors.append(f"verified proof requires non-empty {label}")
    if not _is_sequence(parsed.evidence_refs) or not parsed.evidence_refs:
        policy_errors.append("verified proof requires at least one evidence_ref")
    if not _is_sequence(parsed.quotes) or not parsed.quotes:
        policy_errors.append("verified proof requires at least one quote")
    else:
        for quote in parsed.quotes:
            if not isinstance(quote, str) or len(quote.strip()) < MIN_QUOTE_LEN:
                policy_errors.append(
                    f"every quote must be a string of at least {MIN_QUOTE_LEN} characters")
                break
    if not policy_errors and _is_sequence(parsed.expires_if) and not parsed.expires_if:
        warnings.append("expires_if is empty: certificate states no invalidation conditions")

    policy_ok = not policy_errors
    structural_ok = not structural
    errors = list(structural)
    if require_verified:
        errors.extend(policy_errors)
    ok = not errors
    verified = bool(policy_ok and structural_ok and (digest_ok if verify_digest else True))

    checks = {
        "schema": schema_ok,
        "fields": structural_ok,
        "digest": bool(digest_ok),
        "chain_link": bool(prev_ok and seq_ok),
        "policy": policy_ok,
    }
    return VerificationResult(
        ok=ok,
        errors=errors,
        warnings=warnings,
        digest=provided,
        computed_digest=computed,
        digest_ok=bool(digest_ok),
        schema_ok=schema_ok,
        structural_ok=structural_ok,
        policy_ok=policy_ok,
        verified=verified,
        require_verified=require_verified,
        checks=checks,
        proof_level=level,
        proof_id=parsed.proof_id if isinstance(parsed.proof_id, str) else "",
    )


def verify_offline(proof: "ProofObject | Mapping[str, Any] | str | bytes", *,
                   require_verified: bool = True,
                   verify_digest: bool = True) -> VerificationResult:
    """Alias for :func:`offline_verify`."""
    return offline_verify(proof, require_verified=require_verified,
                          verify_digest=verify_digest)


def verify_proof(proof: "ProofObject | Mapping[str, Any] | str | bytes", *,
                 require_verified: bool = True,
                 verify_digest: bool = True) -> VerificationResult:
    """Alias for :func:`offline_verify` (purely offline; no store access)."""
    return offline_verify(proof, require_verified=require_verified,
                          verify_digest=verify_digest)


def validate_proof(proof: "ProofObject | Mapping[str, Any] | str | bytes", *,
                   require_verified: bool = False,
                   verify_digest: bool = True) -> VerificationResult:
    """Validate structure, digest and (optionally) the verified-proof policy.

    Differs from :func:`offline_verify` only in the default for
    ``require_verified`` (False here, so a well-formed lower-level certificate
    is ``ok`` with ``verified=False``).
    """
    return offline_verify(proof, require_verified=require_verified,
                          verify_digest=verify_digest)


def validate_proof_object(proof: "ProofObject | Mapping[str, Any] | str | bytes", *,
                          require_verified: bool = False,
                          verify_digest: bool = True) -> VerificationResult:
    """Alias for :func:`validate_proof`."""
    return validate_proof(proof, require_verified=require_verified,
                          verify_digest=verify_digest)


# --------------------------------------------------------------------------- #
# Hash chain verification
# --------------------------------------------------------------------------- #

@dataclass(slots=True)
class ChainVerification:
    """Outcome of :func:`verify_chain`."""

    ok: bool = False
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    results: list[VerificationResult] = field(default_factory=list)
    length: int = 0
    head_digest: str = ""
    chain_digest: str = ""
    verified: bool = False


def chain_digest(proofs: Iterable["ProofObject | Mapping[str, Any] | str"]) -> str:
    """Digest over the ordered certificate digests (an anchor for a chain)."""
    hasher = hashlib.sha256()
    for index, item in enumerate(proofs):
        parsed = item if isinstance(item, ProofObject) else proof_from_dict(item)
        digest = parsed.certificate_digest
        if not _HEX64_RE.match(digest or ""):
            digest = compute_certificate_digest(parsed)
        hasher.update(f"{index}:{digest}\n".encode("ascii"))
    return hasher.hexdigest()


def verify_chain(proofs: Iterable["ProofObject | Mapping[str, Any] | str"], *,
                 require_verified: bool = True,
                 verify_digest: bool = True) -> ChainVerification:
    """Verify a list of certificates in chain order.

    Each certificate is checked with :func:`offline_verify`; consecutive items
    must link via ``prev_digest == previous.certificate_digest`` and advance
    ``sequence`` by one.  Starting a slice mid-chain (non-genesis
    ``prev_digest`` on the first item) is only a warning; the link to an
    unavailable predecessor cannot be checked offline.
    """
    items = list(proofs)
    if not items:
        return ChainVerification(ok=False, errors=["empty proof chain"],
                                 length=0, chain_digest=chain_digest([]))
    errors: list[str] = []
    warnings: list[str] = []
    results: list[VerificationResult] = []
    parsed_items: list[ProofObject | None] = []
    for index, raw in enumerate(items):
        result = offline_verify(raw, require_verified=require_verified,
                                verify_digest=verify_digest)
        results.append(result)
        prefix = f"chain[{index}]"
        errors.extend(f"{prefix}: {err}" for err in result.errors)
        warnings.extend(f"{prefix}: {warn}" for warn in result.warnings)
        try:
            parsed_items.append(raw if isinstance(raw, ProofObject) else proof_from_dict(raw))
        except Exception:  # noqa: BLE001 - parse failure already reported above
            parsed_items.append(None)

    prev: ProofObject | None = None
    seen_ids: set[str] = set()
    for index, item in enumerate(parsed_items):
        if item is None:
            prev = None
            continue
        prefix = f"chain[{index}]"
        if prev is not None:
            if item.prev_digest != prev.certificate_digest:
                errors.append(
                    f"{prefix}: prev_digest {item.prev_digest[:16]}... does not match "
                    f"previous certificate digest {prev.certificate_digest[:16]}...")
            if item.sequence != prev.sequence + 1:
                errors.append(
                    f"{prefix}: sequence {item.sequence} is not previous sequence + 1 "
                    f"({prev.sequence + 1})")
        elif item.prev_digest != GENESIS_DIGEST:
            warnings.append(f"{prefix}: chain starts mid-history (non-genesis prev_digest)")
        if item.proof_id and item.proof_id in seen_ids:
            errors.append(f"{prefix}: duplicate proof_id {item.proof_id!r} in chain")
        seen_ids.add(item.proof_id)
        prev = item

    ok = not errors
    verified = bool(ok and results and all(r.verified for r in results))
    return ChainVerification(
        ok=ok,
        errors=errors,
        warnings=warnings,
        results=results,
        length=len(items),
        head_digest=prev.certificate_digest if prev is not None else "",
        chain_digest=chain_digest([p for p in parsed_items if p is not None]),
        verified=verified,
    )


def verify_chain_offline(proofs: Iterable["ProofObject | Mapping[str, Any] | str"], *,
                         require_verified: bool = True,
                         verify_digest: bool = True) -> ChainVerification:
    """Alias for :func:`verify_chain`."""
    return verify_chain(proofs, require_verified=require_verified,
                        verify_digest=verify_digest)


# --------------------------------------------------------------------------- #
# Serialization
# --------------------------------------------------------------------------- #

def serialize_proof(proof: "ProofObject | Mapping[str, Any] | str", *,
                    pretty: bool = False) -> str:
    """Serialise a proof to canonical JSON (or indented JSON when ``pretty``)."""
    parsed = proof if isinstance(proof, ProofObject) else proof_from_dict(proof)
    data = parsed.to_dict()
    if pretty:
        return json.dumps(data, ensure_ascii=False, sort_keys=True, indent=2)
    return canonical_json(data)


def deserialize_proof(raw: "ProofObject | Mapping[str, Any] | str | bytes") -> ProofObject:
    """Parse a proof from a JSON string/bytes or a mapping (no verification)."""
    if isinstance(raw, ProofObject):
        return raw
    if isinstance(raw, (bytes, bytearray)):
        raw = raw.decode("utf-8")
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except Exception as exc:  # noqa: BLE001
            raise ProofFormatError(f"invalid proof JSON: {exc}") from exc
    if not isinstance(raw, Mapping):
        raise ProofFormatError("proof object must be a JSON object")
    return proof_from_dict(raw)


def dumps_proof(proof: "ProofObject | Mapping[str, Any] | str", *,
                pretty: bool = False) -> str:
    """Alias for :func:`serialize_proof`."""
    return serialize_proof(proof, pretty=pretty)


def loads_proof(raw: "ProofObject | Mapping[str, Any] | str | bytes") -> ProofObject:
    """Alias for :func:`deserialize_proof`."""
    return deserialize_proof(raw)


def save_proof_json(proof: "ProofObject | Mapping[str, Any] | str",
                    path: "str | Path", *, pretty: bool = True) -> Path:
    """Write a certificate JSON file (UTF-8) and return its path."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(serialize_proof(proof, pretty=pretty), encoding="utf-8")
    return target


def load_proof_json(path: "str | Path") -> ProofObject:
    """Read a certificate JSON file.  Call :func:`offline_verify` afterwards."""
    return deserialize_proof(Path(path).read_text(encoding="utf-8"))


# --------------------------------------------------------------------------- #
# Persistence: settings document (canonical) + activity (audit)
# --------------------------------------------------------------------------- #

def proof_setting_key(task_id: str) -> str:
    """settings key holding the proof chain document of a task."""
    return f"{_SETTINGS_PREFIX}{str(task_id or '').strip() or '_global'}"


def _new_doc(task_id: str) -> dict[str, Any]:
    return {
        "schema": SCHEMA,
        "task_id": str(task_id),
        "head_digest": GENESIS_DIGEST,
        "length": 0,
        "items": [],
    }


def _normalize_doc(raw_doc: Any, task_id: str) -> dict[str, Any]:
    if raw_doc is None:
        return _new_doc(task_id)
    if not isinstance(raw_doc, Mapping):
        raise ProofStoreError("proof settings document is not a JSON object")
    if raw_doc.get("schema") not in (None, SCHEMA):
        raise ProofStoreError(
            f"unsupported proof store schema {raw_doc.get('schema')!r}; expected {SCHEMA!r}")
    items = raw_doc.get("items")
    clean = [copy.deepcopy(dict(it)) for it in items if isinstance(it, Mapping)] \
        if isinstance(items, (list, tuple)) else []
    head = _as_str(raw_doc.get("head_digest")).strip().lower()
    if not _HEX64_RE.match(head):
        head = (_as_str(clean[-1].get("certificate_digest")) if clean else GENESIS_DIGEST)
    return {
        "schema": SCHEMA,
        "task_id": str(task_id),
        "head_digest": head,
        "length": len(clean),
        "items": clean,
    }


def _doc_items(raw_doc: Any) -> list[dict[str, Any]]:
    if isinstance(raw_doc, Mapping) and isinstance(raw_doc.get("items"), list):
        return [it for it in raw_doc["items"] if isinstance(it, Mapping)]
    return []


@contextlib.asynccontextmanager
async def _exclusive(store: Any):
    """Take the store's write lock when it is a real Store (atomic update)."""
    lock = getattr(store, "_write_lock", None)
    db = getattr(store, "db", None)
    if lock is not None and db is not None:
        async with lock:
            yield True
    else:
        yield False


async def _write_doc(store: Any, key: str, doc: dict[str, Any], inside: bool) -> None:
    payload = json.dumps(doc, ensure_ascii=False, separators=(",", ":"))
    if inside:
        # Inside the store's write lock a nested `_exec` would deadlock, so
        # write the settings row on the same connection directly.
        await store.db.execute(
            "INSERT INTO settings(key,value,updated_at) VALUES(?,?,?)"
            " ON CONFLICT(key) DO UPDATE SET value=excluded.value,"
            " updated_at=excluded.updated_at",
            (key, payload, _utc_now()))
        await store.db.commit()
    else:
        await store.set_setting(key, doc)


def _same_content(a: ProofObject, b: ProofObject) -> bool:
    """Compare two certificates ignoring chain-position fields."""
    ignore = {"sequence", "prev_digest", "certificate_digest"}
    da = a.to_dict()
    db = b.to_dict()
    for key in ignore:
        da.pop(key, None)
        db.pop(key, None)
    return canonical_json(da) == canonical_json(db)


async def store_proof(store: Any, task_id: str, proof: Any, *,
                      validate: bool = True,
                      require_verified: bool = False,
                      record_activity: bool = True,
                      actor: str = DEFAULT_ACTOR,
                      intent_id: int = 0) -> ProofObject:
    """Persist a proof certificate into the task's hash chain.

    The certificate is re-sealed with ``prev_digest`` = the current chain head
    and ``sequence`` = previous + 1, so the stored chain is contiguous even if
    the caller built a standalone root certificate.  Storing the same
    certificate again is idempotent (no duplicate chain item / activity).
    A different certificate reusing a stored ``proof_id`` raises
    :class:`ProofStoreError`.

    Persistence is two-part:

    * ``settings[proof.v2.<task_id>]`` — canonical JSON document with
      ``head_digest``, ``length`` and ``items`` (certificate dicts in chain
      order);
    * one ``activity`` row (kind ``proof``) holding the serialised
      certificate as an append-only audit copy.

    With ``validate=True`` (default) the certificate must pass
    :func:`offline_verify` before and after sealing; with
    ``require_verified=True`` the verified-proof policy is enforced as well.
    """
    original = proof if isinstance(proof, ProofObject) else proof_from_dict(proof)
    tid = _as_str(task_id).strip() or original.task_id.strip()
    if not tid:
        raise ProofValidationError(["task_id is required to store a proof object"])
    if original.task_id.strip() and original.task_id.strip() != tid:
        raise ProofStoreError(
            f"proof belongs to task {original.task_id!r}, not {tid!r}")
    candidate = _clone(original)
    candidate.task_id = tid

    if validate:
        pre = offline_verify(candidate, require_verified=require_verified)
        if not pre.ok:
            raise ProofValidationError(pre.errors)

    key = proof_setting_key(tid)
    created = False
    stored: ProofObject | None = None
    async with _exclusive(store) as inside:
        doc = _normalize_doc(await store.get_setting(key, None), tid)
        items: list[dict[str, Any]] = doc["items"]
        existing = next(
            (it for it in items if _as_str(it.get("proof_id")) == candidate.proof_id), None)
        if existing is not None:
            ep = proof_from_dict(existing)
            if ep.certificate_digest == candidate.certificate_digest or _same_content(ep, candidate):
                stored = ep
            else:
                raise ProofStoreError(
                    f"proof_id {candidate.proof_id!r} is already stored with different content")
        else:
            if items:
                last = proof_from_dict(items[-1])
                prev_digest = last.certificate_digest
                sequence = last.sequence + 1
            else:
                prev_digest = GENESIS_DIGEST
                sequence = 0
            stored = seal_proof(candidate, prev_digest=prev_digest, sequence=sequence)
            if validate:
                post = offline_verify(stored, require_verified=require_verified)
                if not post.ok:
                    raise ProofValidationError(post.errors)
            items.append(stored.to_dict())
            doc["items"] = items
            doc["length"] = len(items)
            doc["head_digest"] = stored.certificate_digest
            await _write_doc(store, key, doc, inside)
            created = True

    if stored is None:  # pragma: no cover - defensive
        raise ProofStoreError("proof was not stored")

    if created and record_activity:
        with contextlib.suppress(Exception):
            await store.add_activity(
                tid, int(intent_id or 0), 0, _as_str(actor) or DEFAULT_ACTOR,
                f"Proof Object {stored.proof_id}: {stored.claim[:80]}",
                serialize_proof(stored), kind=ACTIVITY_KIND)
    return stored


async def store_proof_object(store: Any, task_id: str, proof: Any, **kwargs: Any) -> ProofObject:
    """Alias for :func:`store_proof`."""
    return await store_proof(store, task_id, proof, **kwargs)


async def get_proof_chain(store: Any, task_id: str) -> list[ProofObject]:
    """Return stored certificates for a task in chain order (may be empty)."""
    raw = await store.get_setting(proof_setting_key(task_id), None)
    out: list[ProofObject] = []
    for item in _doc_items(raw):
        try:
            out.append(proof_from_dict(item))
        except Exception:  # noqa: BLE001 - skip corrupt items; chain verify reports gaps
            continue
    return out


async def get_proof(store: Any, task_id: str, proof_id: str) -> ProofObject | None:
    """Retrieve one stored certificate by id, or ``None`` when absent."""
    for item in _doc_items(await store.get_setting(proof_setting_key(task_id), None)):
        if _as_str(item.get("proof_id")) == str(proof_id):
            try:
                return proof_from_dict(item)
            except Exception:  # noqa: BLE001
                return None
    return None


async def get_proof_object(store: Any, task_id: str, proof_id: str) -> ProofObject | None:
    """Alias for :func:`get_proof`."""
    return await get_proof(store, task_id, proof_id)


async def list_proofs(store: Any, task_id: str, *, claim: str = "",
                      finding_id: int | None = None,
                      verified_only: bool = False,
                      newest_first: bool = False,
                      limit: int | None = None) -> list[ProofObject]:
    """List stored certificates; optionally filter by claim / finding / policy.

    ``claim`` is matched exactly after stripping outer whitespace.  By default
    items are returned in chain order (oldest first); ``newest_first`` reverses.
    """
    proofs = await get_proof_chain(store, task_id)
    if claim:
        wanted = claim.strip()
        proofs = [p for p in proofs if p.claim.strip() == wanted]
    if finding_id is not None:
        proofs = [p for p in proofs if int(p.finding_id or 0) == int(finding_id)]
    if verified_only:
        proofs = [p for p in proofs if offline_verify(p, require_verified=True).ok]
    if newest_first:
        proofs = list(reversed(proofs))
    if limit is not None:
        proofs = proofs[: max(0, int(limit))]
    return proofs


async def list_proof_objects(store: Any, task_id: str, **kwargs: Any) -> list[ProofObject]:
    """Alias for :func:`list_proofs`."""
    return await list_proofs(store, task_id, **kwargs)


async def latest_proof(store: Any, task_id: str, *, claim: str = "",
                       finding_id: int | None = None,
                       verified_only: bool = False,
                       require_verified: bool = False) -> ProofObject | None:
    """Return the newest matching certificate, or ``None``."""
    proofs = await list_proofs(store, task_id, claim=claim,
                               finding_id=finding_id,
                               verified_only=verified_only or require_verified)
    return proofs[-1] if proofs else None


async def latest_proof_object(store: Any, task_id: str, **kwargs: Any) -> ProofObject | None:
    """Alias for :func:`latest_proof`."""
    return await latest_proof(store, task_id, **kwargs)


async def proofs_from_activity(store: Any, task_id: str, *, limit: int = 200) -> list[ProofObject]:
    """Re-read audit copies of certificates from ``activity`` (newest first).

    This is a recovery/audit view: the canonical chain lives in settings.
    Returns ``[]`` when the store exposes no raw query helper.
    """
    fetch = getattr(store, "_fetchall", None)
    if fetch is None:
        return []
    try:
        rows = await fetch(
            "SELECT body FROM activity WHERE task_id=? AND kind=? ORDER BY id DESC LIMIT ?",
            (str(task_id), ACTIVITY_KIND, max(1, int(limit))))
    except Exception:  # noqa: BLE001
        return []
    out: list[ProofObject] = []
    for row in rows or []:
        try:
            body = row["body"] if not isinstance(row, Mapping) else row.get("body")
            out.append(deserialize_proof(body))
        except Exception:  # noqa: BLE001
            continue
    return out


async def verify_stored_chain(store: Any, task_id: str, *,
                              require_verified: bool = True) -> ChainVerification:
    """Load and verify the task's stored proof hash chain."""
    return verify_chain(await get_proof_chain(store, task_id),
                        require_verified=require_verified)


# --------------------------------------------------------------------------- #
# Online verification against the store
# --------------------------------------------------------------------------- #

@dataclass(slots=True)
class StoreVerification:
    """Outcome of :func:`verify_against_store`."""

    ok: bool = False
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    offline: VerificationResult | None = None
    refs: list[dict[str, Any]] = field(default_factory=list)
    resolved_refs: int = 0
    total_refs: int = 0
    quotes_checked: int = 0
    quotes_matched: int = 0
    missing_refs: list[str] = field(default_factory=list)
    missing_quotes: list[str] = field(default_factory=list)
    corpus_chars: int = 0

    def __bool__(self) -> bool:
        return bool(self.ok)


def _default_archive_root(store: Any) -> Path | None:
    path = getattr(store, "path", None)
    if path is None:
        return None
    try:
        return Path(path).parent / "archive"
    except Exception:  # noqa: BLE001
        return None


async def _resolve_archived(value: Any, root: Path | None) -> Any:
    if root is not None and isinstance(value, str) and value.startswith("sha1:"):
        with contextlib.suppress(Exception):
            from qsight.db import archive as _archive

            return _archive.resolve(value, root)
    return value


def _payload_dict(raw: Any) -> dict[str, Any]:
    if isinstance(raw, Mapping):
        return dict(raw)
    if isinstance(raw, str):
        with contextlib.suppress(Exception):
            parsed = json.loads(raw)
            if isinstance(parsed, dict):
                return parsed
    return {}


async def verify_against_store(store: Any, task_id: str, proof: Any, *,
                               require_verified: bool = True,
                               archive_root: "str | Path | None" = None,
                               check_scope: bool = True) -> StoreVerification:
    """Offline-verify a certificate, then check its refs/quotes against a store.

    In addition to :func:`offline_verify` this checks, for the same task:

    * every ``evidence_refs`` entry resolves to an existing record —
      exchange (``traffic#``), activity, observed fact (``#N``; must pass
      ``observed_gate.observed_fact_ok``), finding, tool_run, capability node,
      retest, asset or an exchange URL;
    * every quote appears verbatim in the referenced exchange request/response
      body, activity body, observed-fact quote/summary/detail, finding
      evidence/report or retest evidence.  No fuzzy matching.

    Archived bodies (``sha1:`` markers from ``db.archive``) are resolved using
    ``archive_root`` or ``<store db dir>/archive``.  ``scope_asset`` is compared
    with the task scope as an informational warning only.
    """
    try:
        parsed, raw = _parse_any(proof)
    except Exception as exc:  # noqa: BLE001
        off = VerificationResult(ok=False, errors=[f"proof object is not parseable: {exc}"])
        return StoreVerification(ok=False, errors=list(off.errors), offline=off)

    off = offline_verify(raw if raw is not None else parsed,
                         require_verified=require_verified)
    errors: list[str] = list(off.errors)
    warnings: list[str] = list(off.warnings)
    tid = _as_str(task_id).strip() or parsed.task_id.strip()
    if not tid:
        errors.append("task_id is required to verify evidence against the store")
        return StoreVerification(ok=False, errors=errors, warnings=warnings, offline=off)
    if parsed.task_id.strip() and parsed.task_id.strip() != tid:
        errors.append(f"proof belongs to task {parsed.task_id!r}, not {tid!r}")
    root: Path | None = Path(archive_root) if archive_root is not None else _default_archive_root(store)
    fetch = getattr(store, "_fetchone", None)

    async def one(sql: str, args: tuple[Any, ...]) -> dict[str, Any] | None:
        if fetch is None:
            return None
        row = await fetch(sql, args)
        if row is None:
            return None
        return dict(row)

    corpus_parts: list[str] = []
    ref_results: list[dict[str, Any]] = []
    resolved = 0
    missing_refs: list[str] = []

    async def lookup(kind: str, ident: str) -> tuple[bool, str, list[str]]:
        """Return (ok, reason, corpus_parts) for one parsed reference."""
        if kind == "exchange":
            try:
                eid = int(ident)
            except (TypeError, ValueError):
                return False, "exchange ref id is not an integer", []
            row = await one(
                "SELECT id, task_id, url, req_body, resp_body FROM exchanges WHERE id=?", (eid,))
            if not row:
                return False, "exchange not found", []
            if _as_str(row.get("task_id")) != tid:
                return False, "exchange belongs to another task", []
            body = await _resolve_archived(row.get("resp_body"), root)
            req = await _resolve_archived(row.get("req_body"), root)
            return True, "ok", [p for p in (_as_str(body), _as_str(req)) if p]

        if kind == "activity":
            try:
                aid = int(ident)
            except (TypeError, ValueError):
                return False, "activity ref id is not an integer", []
            row = await one(
                "SELECT id, task_id, title, body FROM activity WHERE id=?", (aid,))
            if not row:
                return False, "activity record not found", []
            if _as_str(row.get("task_id")) != tid:
                return False, "activity belongs to another task", []
            parts = [_as_str(row.get("title")), _as_str(row.get("body"))]
            return True, "ok", [p for p in parts if p]

        if kind == "fact":
            try:
                nid = int(ident)
            except (TypeError, ValueError):
                return False, "fact ref id is not an integer", []
            row = await one(
                "SELECT id, task_id, kind, state, summary, detail, payload"
                " FROM exploration_nodes WHERE id=?", (nid,))
            if not row:
                return False, "exploration node not found", []
            if _as_str(row.get("task_id")) != tid:
                return False, "fact node belongs to another task", []
            if _as_str(row.get("kind")) != "fact":
                return False, "referenced node is not a fact node", []
            payload = _payload_dict(row.get("payload"))
            try:
                from qsight.core.observed_gate import observed_fact_ok

                observed = await observed_fact_ok(store, tid, {
                    "kind": "fact", "state": row.get("state"), "payload": payload})
            except Exception:  # noqa: BLE001
                observed = False
            if not observed:
                return False, ("not an observed fact (payload.observed/provenance "
                               "cannot be re-verified)"), []
            parts = [_as_str(row.get("summary")), _as_str(row.get("detail")),
                     _as_str(payload.get("observed_quote"))]
            return True, "ok", [p for p in parts if p]

        if kind == "finding":
            try:
                fid = int(ident)
            except (TypeError, ValueError):
                return False, "finding ref id is not an integer", []
            row = await one(
                "SELECT id, task_id, verify_state, evidence, report FROM findings WHERE id=?",
                (fid,))
            if not row:
                return False, "finding not found", []
            if _as_str(row.get("task_id")) != tid:
                return False, "finding belongs to another task", []
            _vs = _as_str(row.get("verify_state"))
            if _vs != "verified":
                _msg = (
                    f"finding #{fid} is not independently verified "
                    f"(verify_state={_vs or 'unverified'!r})")
                # A certificate that cites a refuted/not-reproduced finding must
                # not keep proving goals.  Previously this was only a warning,
                # so finding #2 could be flipped to not_reproduced while its
                # ProofObject still validated fingerprint/surface/vuln_chain.
                if require_verified:
                    errors.append(_msg)
                else:
                    warnings.append(_msg)
            parts = [_as_str(row.get("evidence")), _as_str(row.get("report"))]
            return True, "ok", [p for p in parts if p]

        if kind == "tool_run":
            try:
                rid = int(ident)
            except (TypeError, ValueError):
                return False, "tool_run ref id is not an integer", []
            row = await one(
                "SELECT id, task_id, tool, ok, error FROM tool_runs WHERE id=?", (rid,))
            if not row:
                return False, "tool_run not found", []
            if _as_str(row.get("task_id")) != tid:
                return False, "tool_run belongs to another task", []
            if not int(row.get("ok") or 0):
                warnings.append(f"tool_run #{rid} is recorded as failed (ok=0)")
            return True, "ok", []

        if kind == "cap":
            row = None
            with contextlib.suppress(Exception):
                row = await one(
                    "SELECT id, task_id, summary, detail, payload"
                    " FROM exploration_nodes WHERE id=?", (int(ident),))
            if not row:
                return False, "capability node not found", []
            if _as_str(row.get("task_id")) != tid:
                return False, "capability node belongs to another task", []
            payload = _payload_dict(row.get("payload"))
            if _as_str(payload.get("subtype")) != "capability":
                return False, "referenced node is not a capability fact", []
            status = _as_str(payload.get("status") or "held")
            if status != "held":
                warnings.append(f"capability #{ident} status is {status!r}, not 'held'")
            parts = [_as_str(row.get("summary")), _as_str(row.get("detail"))]
            return True, "ok", [p for p in parts if p]

        if kind == "retest":
            try:
                rid = int(ident)
            except (TypeError, ValueError):
                return False, "retest ref id is not an integer", []
            row = await one(
                "SELECT id, task_id, verdict, status, evidence, note FROM retests WHERE id=?",
                (rid,))
            if not row:
                return False, "retest not found", []
            owner = _as_str(row.get("task_id"))
            if owner and owner != tid:
                return False, "retest belongs to another task", []
            if not owner:
                warnings.append(f"retest #{rid} carries no task_id (accepted, unattributed)")
            parts = [_as_str(row.get("evidence")), _as_str(row.get("note"))]
            return True, "ok", [p for p in parts if p]

        if kind == "asset":
            with contextlib.suppress(Exception):
                row = await one("SELECT id, type, value, url FROM assets WHERE id=?",
                                (int(ident),))
                if row:
                    parts = [_as_str(row.get("value")), _as_str(row.get("url"))]
                    return True, "ok", [p for p in parts if p]
            return False, "asset not found", []

        if kind == "url":
            row = await one(
                "SELECT id, task_id, req_body, resp_body FROM exchanges"
                " WHERE task_id=? AND url=? ORDER BY id DESC LIMIT 1", (tid, ident))
            if not row:
                return False, "no exchange with this URL in this task", []
            body = await _resolve_archived(row.get("resp_body"), root)
            req = await _resolve_archived(row.get("req_body"), root)
            return True, "ok", [p for p in (_as_str(body), _as_str(req)) if p]

        if kind == "file":
            return False, "file refs cannot be verified from the store (no file evidence index)", []

        return False, f"unsupported evidence ref kind {kind!r}", []

    for ref in parsed.evidence_refs if _is_sequence(parsed.evidence_refs) else []:
        info: dict[str, Any] = {"ref": ref, "kind": "", "id": "", "ok": False,
                                "reason": "", "corpus_chars": 0}
        er = parse_evidence_ref(ref)
        if er is None:
            info["reason"] = "unrecognised reference format"
            errors.append(f"evidence_ref {ref!r}: {info['reason']}")
            missing_refs.append(_as_str(ref))
            ref_results.append(info)
            continue
        info["kind"], info["id"] = er.kind, er.id
        try:
            ok, reason, parts = await lookup(er.kind, er.id)
        except Exception as exc:  # noqa: BLE001
            ok, reason, parts = False, f"lookup failed: {exc}", []
        info["ok"] = bool(ok)
        info["reason"] = reason
        info["corpus_chars"] = sum(len(p) for p in parts)
        ref_results.append(info)
        if ok:
            resolved += 1
            corpus_parts.extend(parts)
        else:
            errors.append(f"evidence_ref {ref!r}: {reason}")
            missing_refs.append(_as_str(ref))

    corpus = "\n".join(corpus_parts)
    missing_quotes: list[str] = []
    quotes = parsed.quotes if _is_sequence(parsed.quotes) else []
    matched = 0
    for quote in quotes:
        if not isinstance(quote, str):
            missing_quotes.append(_as_str(quote))
            errors.append(f"quote is not a string: {_as_str(quote)[:80]!r}")
            continue
        candidates = [q for q in (quote, quote.strip()) if q]
        if candidates and any(q in corpus for q in candidates):
            matched += 1
        else:
            missing_quotes.append(quote)
            errors.append(f"quote not found verbatim in referenced evidence: {quote[:100]!r}")

    if check_scope and parsed.scope_asset:
        try:
            task = await store.get_task(tid)
        except Exception:  # noqa: BLE001
            task = None
        if isinstance(task, Mapping):
            scope = task.get("scope")
            if isinstance(scope, str):
                with contextlib.suppress(Exception):
                    scope = json.loads(scope)
            if isinstance(scope, (list, tuple)):
                entries = [str(s).strip().lower() for s in scope if str(s).strip()]
                asset_l = parsed.scope_asset.lower()
                if entries and not any(entry in asset_l for entry in entries):
                    warnings.append("scope_asset does not match any entry of the task scope")

    return StoreVerification(
        ok=not errors,
        errors=errors,
        warnings=warnings,
        offline=off,
        refs=ref_results,
        resolved_refs=resolved,
        total_refs=len(ref_results),
        quotes_checked=len(quotes),
        quotes_matched=matched,
        missing_refs=missing_refs,
        missing_quotes=missing_quotes,
        corpus_chars=len(corpus),
    )


async def verify_proof_against_store(store: Any, task_id: str, proof: Any, *,
                                     require_verified: bool = True,
                                     archive_root: "str | Path | None" = None,
                                     check_scope: bool = True) -> StoreVerification:
    """Alias for :func:`verify_against_store`."""
    return await verify_against_store(store, task_id, proof,
                                      require_verified=require_verified,
                                      archive_root=archive_root,
                                      check_scope=check_scope)


# --------------------------------------------------------------------------- #
# Usage surfaces: findings API / report / goal evidence
# --------------------------------------------------------------------------- #

#: A default/opaque proof id (``po_...``) appearing verbatim in goal evidence.
_PROOF_ID_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9_-])(po_[A-Za-z0-9_-]{3,})")
#: Explicit citation syntax: ``proof:<id>`` / ``certificate #<digest>`` / 证书：...
_EXPLICIT_PROOF_REF_RE = re.compile(
    r"(?:proof(?:\s+object)?|certificate|证明证书|证明对象|证书)"
    r"\s*[:：#]\s*([A-Za-z0-9_./-]{3,})", re.I)
_HEX64_TOKEN_RE = re.compile(r"(?<![0-9a-fA-F])([0-9a-fA-F]{64})(?![0-9a-fA-F])")


def cited_proof_refs(text: Any) -> dict[str, list[str]]:
    """Return the proof ids / certificate digests explicitly cited in ``text``.

    Goal evidence can cite a stored certificate either by its opaque id
    (``po_...``), with explicit ``proof:<id>`` / ``证书：<id>`` syntax, or by
    its full 64-char SHA-256 digest.
    """
    raw = _as_str(text)
    ids: list[str] = []
    digests: list[str] = []
    candidates: list[str] = _PROOF_ID_TOKEN_RE.findall(raw)
    candidates.extend(_EXPLICIT_PROOF_REF_RE.findall(raw))
    for token in candidates:
        token = token.strip().strip(".,;，。；）)】]")
        if not token:
            continue
        if _HEX64_RE.match(token.lower()):
            if token.lower() not in digests:
                digests.append(token.lower())
        elif token not in ids:
            ids.append(token)
    for token in _HEX64_TOKEN_RE.findall(raw):
        low = token.lower()
        if low not in digests:
            digests.append(low)
    return {"ids": ids, "digests": digests}


def proof_summary(proof: "ProofObject | Mapping[str, Any]", *,
                  verified: bool | None = None) -> dict[str, Any]:
    """API/UI-friendly summary of one certificate.

    ``verified`` defaults to the offline verified-proof policy check.  Callers
    that also verified the store chain can pass the combined boolean.
    """
    parsed = proof if isinstance(proof, ProofObject) else proof_from_dict(proof)
    if verified is None:
        verified = offline_verify(parsed, require_verified=True).ok
    data = parsed.summary()
    data["digest"] = parsed.certificate_digest
    data["digest_short"] = parsed.certificate_digest[:16]
    data["verified"] = bool(verified)
    return data


async def attach_finding_proofs(store: Any, findings: list[dict], *,
                                task_id: str = "") -> list[dict]:
    """Attach certificate summaries to finding dicts (in place; returned).

    Every finding gets ``proof`` (latest certificate summary or ``None``),
    ``proofs`` (all summaries in chain order), ``proof_digest`` and
    ``proof_verified``.  A missing/corrupt proof document never breaks the
    findings listing: it simply yields no certificate fields.
    """
    if not findings:
        return findings
    tasks = [str(task_id)] if task_id else sorted(
        {str(f.get("task_id") or "") for f in findings})
    by_task: dict[str, dict[str, list[dict[str, Any]]]] = {}
    chains: dict[str, list[ProofObject]] = {}
    chain_ok: dict[str, bool] = {}
    for tid in tasks:
        grouped: dict[str, list[dict[str, Any]]] = {}
        try:
            chain = await get_proof_chain(store, tid) if tid else []
        except Exception:  # noqa: BLE001 - listing must stay available
            chain = []
        chains[tid] = chain
        ok = bool(chain) and verify_chain(chain, require_verified=False).ok
        chain_ok[tid] = ok
        for p in chain:
            key = str(int(p.finding_id or 0))
            summary = proof_summary(p)
            summary["offline_verified"] = bool(summary["verified"])
            summary["chain_ok"] = ok
            # A certificate is only "verified" for display when its hash chain
            # is also intact (offline digest alone is not enough).
            summary["verified"] = bool(summary["verified"] and ok)
            grouped.setdefault(key, []).append(summary)
        by_task[tid] = grouped
    for finding in findings:
        tid = str(task_id or finding.get("task_id") or "")
        fid = str(int(finding.get("id") or 0))
        items = list(by_task.get(tid, {}).get(fid, []))
        finding["proofs"] = items
        finding["proof"] = items[-1] if items else None
        finding["proof_digest"] = items[-1]["certificate_digest"] if items else ""
        finding["proof_verified"] = bool(items[-1]["verified"]) if items else False
    return findings


def render_proof_markdown(proof: "ProofObject | Mapping[str, Any]", *,
                          heading: str = "###", verified: bool | None = None) -> str:
    """Render a certificate as deterministic Markdown (report appendix)."""
    parsed = proof if isinstance(proof, ProofObject) else proof_from_dict(proof)
    if verified is None:
        result = offline_verify(parsed, require_verified=True)
        verified = bool(result.ok and result.verified)
        errors = list(result.errors)
    else:
        errors = []
    lines = [
        f"{heading} Proof Object 证书 {parsed.proof_id}",
        "",
        f"- certificate_digest: `{parsed.certificate_digest}`",
        f"- claim: {parsed.claim}",
        f"- scope_asset: {parsed.scope_asset}",
        f"- proof_level: {parsed.proof_level} · proof_basis: {parsed.proof_basis}",
        f"- verifier: {parsed.verifier} · sequence: {parsed.sequence}",
        f"- 离线校验: {'通过（verified）' if verified else '未通过'}",
    ]
    if errors:
        lines.append("- 校验错误: " + "; ".join(errors[:3]))
    if parsed.positive_control:
        lines.append(f"- positive_control: {parsed.positive_control}")
    if parsed.negative_control:
        lines.append(f"- negative_control: {parsed.negative_control}")
    if parsed.oracle:
        lines.append(f"- oracle: {parsed.oracle}")
    if parsed.evidence_refs:
        lines.append("- evidence_refs: " + ", ".join(parsed.evidence_refs))
    if parsed.quotes:
        lines.append("- quotes: " + " | ".join(str(q)[:160] for q in parsed.quotes[:5]))
    if parsed.retests:
        lines.append(f"- retests: {len(parsed.retests)}")
    if parsed.expires_if:
        lines.append("- expires_if: " + "; ".join(parsed.expires_if[:5]))
    if parsed.counterevidence:
        lines.append(f"- counterevidence: {parsed.counterevidence}")
    return "\n".join(lines)


async def verify_goal_evidence(store: Any, task_id: str,
                               evidence: Any) -> tuple[bool, str]:
    """Check whether goal evidence cites a stored certificate that verifies.

    Returns ``(False, "")`` when the text cites no proof at all (so callers can
    continue with their normal observed-fact rules).  A cited proof must:

    1. exist in this task's stored hash chain and the chain must verify;
    2. pass the offline verified-proof policy (digest + structure + level>=3,
       executed basis, controls, oracle, refs, quotes);
    3. pass :func:`verify_against_store` (every ref still resolves in this
       task and every quote still appears verbatim in the referenced text).
    """
    refs = cited_proof_refs(evidence)
    ids, digests = refs["ids"], refs["digests"]
    if not ids and not digests:
        return False, ""
    try:
        chain = await get_proof_chain(store, task_id)
    except Exception as exc:  # noqa: BLE001
        return False, f"读取任务证明链失败：{exc}"
    if not chain:
        return False, "引用了证明证书，但本任务尚无已存储的证明证书"
    chain_result = await verify_stored_chain(store, task_id, require_verified=False)
    if not chain_result.ok:
        return False, ("本任务证明链校验失败："
                       + "; ".join(chain_result.errors[:2]))
    targets = [p for p in chain
               if (p.proof_id and p.proof_id in ids)
               or (p.certificate_digest.lower() in digests)]
    if not targets:
        return False, "引用的证明证书不在本任务已存储的证明链中"
    reasons: list[str] = []
    for p in reversed(targets):
        offline = offline_verify(p, require_verified=True)
        if not (offline.ok and offline.verified):
            reasons.append(f"{p.proof_id}: 离线校验失败（{'; '.join(offline.errors[:2])}）")
            continue
        against = await verify_against_store(store, task_id, p,
                                             require_verified=True)
        if not against.ok:
            reasons.append(f"{p.proof_id}: 证据复核失败（{'; '.join(against.errors[:2])}）")
            continue
        return True, (
            f"引用了通过哈希链与库内证据校验的证明证书 {p.proof_id}"
            f"（proof_level={p.proof_level}, proof_basis={p.proof_basis}, "
            f"digest={p.certificate_digest[:16]}…）")
    return False, "引用的证明证书未通过校验：" + "; ".join(reasons[:2])


__all__ = [
    "SCHEMA",
    "SCHEMA_VERSION",
    "GENESIS_DIGEST",
    "PROOF_LEVELS",
    "PROOF_BASES",
    "VERIFIABLE_BASES",
    "MIN_VERIFIED_LEVEL",
    "MIN_QUOTE_LEN",
    "ACTIVITY_KIND",
    "ProofObject",
    "EvidenceRef",
    "VerificationResult",
    "ChainVerification",
    "StoreVerification",
    "ProofObjectError",
    "ProofFormatError",
    "ProofValidationError",
    "ProofStoreError",
    "canonical_json",
    "compute_digest",
    "compute_certificate_digest",
    "parse_evidence_ref",
    "canonical_ref",
    "new_proof_id",
    "build_proof_object",
    "build_proof",
    "seal_proof",
    "proof_from_dict",
    "proof_to_dict",
    "serialize_proof",
    "deserialize_proof",
    "dumps_proof",
    "loads_proof",
    "save_proof_json",
    "load_proof_json",
    "validate_proof",
    "validate_proof_object",
    "offline_verify",
    "verify_offline",
    "verify_proof",
    "chain_digest",
    "verify_chain",
    "verify_chain_offline",
    "proof_setting_key",
    "store_proof",
    "store_proof_object",
    "get_proof",
    "get_proof_object",
    "get_proof_chain",
    "list_proofs",
    "list_proof_objects",
    "latest_proof",
    "latest_proof_object",
    "proofs_from_activity",
    "verify_stored_chain",
    "verify_against_store",
    "verify_proof_against_store",
    "cited_proof_refs",
    "proof_summary",
    "attach_finding_proofs",
    "render_proof_markdown",
    "verify_goal_evidence",
]
