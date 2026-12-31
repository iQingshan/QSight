"""Domain-neutral hypothesis portfolio planning by expected information value.

This module is deliberately pure and dependency-free: it does not read the
store, call a model, or import a task/tool implementation.  Callers pass plain
hypothesis mappings and capability state; the planner returns plain mappings.

A hypothesis uses the following optional fields (unknown fields are preserved):

``prior``, ``confidence``, ``posterior``
    Probabilities in ``[0, 1]``.  The current probability is ``confidence`` if
    present, otherwise ``posterior``, otherwise ``prior``, otherwise ``0.5``.
``impact`` / ``info_gain``
    Expected value of resolving the hypothesis, in ``[0, 1]`` (default 0.5).
    ``info_gain`` is the value when the experiment is informative, not a
    probability of success.
``cost``
    Positive budget consumption (default 1.0).  A zero cost is allowed and is
    treated as a very small positive cost for the ratio.
``required_capabilities``
    Names/ids of capabilities the experiment needs.  Aliases accepted are
    ``requires``, ``capabilities_required``, ``required_caps`` and ``required``.
``evidence``
    Audit trail.  Its item count reduces novelty; it is not reused as another
    probability factor (the confidence/posterior already conditions on it).
``attempts``
    Optional number of experiments already run; also reduces novelty.
``family`` (or ``technique``/``strategy``/``category``/``group``/``cluster``)
    Optional diversity group.  If absent, a non-empty required-capability set
    is used as the group; ungrouped hypotheses get no diversity penalty.

Capability state is any of:

* a :class:`CapabilityState`;
* ``{"held": [...], "required": [...], "closed": [...]}``;
* a capability-id -> ``"held" | "required" | "closed"`` mapping (the shape
  returned by the capability ledger's ``states()``);
* a plain iterable of held capability names.

Only ``held`` capabilities that are neither still ``required`` nor ``closed``
satisfy a prerequisite.  Unknown capability statuses are a caller error.

The exploitation score follows the documented formula::

    score = P(true | evidence) * expected_impact * information_gain / cost

``rank_hypotheses`` turns that score into a portfolio: part of the shortlist is
reserved for an exploration objective (outcome uncertainty * novelty *
information_gain * impact / cost), and each pick makes repeat picks from the
same family less attractive.  The first pick is still the best exploitation
candidate; small single-slot suggestions therefore stay exploit-oriented unless
the caller asks for ``exploration_floor`` >= 0.5 (or sets it to 0.25 and uses a
larger shortlist).  Ineligible hypotheses (missing/closed prerequisite or over
budget) are never returned or suggested.

``update_posterior`` returns a new hypothesis with a Bayesian odds update from
one experiment result and records that result in ``evidence``; the input is
never mutated.  A result may be a bool, a string token, or a mapping such as
``{"outcome": "confirmed"}``.  Confirmed/refuted outcomes default to a Bayes
factor of 3 in the stated direction; pass ``likelihood_ratio`` in a result (or
``positive_likelihood_ratio`` here) for a different strength.  An inconclusive
result leaves the probability unchanged.  Every valid result records one
attempt.
"""

from __future__ import annotations

import math
import operator
import re
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from typing import Any

__all__ = [
    "CapabilityState",
    "DEFAULT_DIVERSITY_PENALTY",
    "DEFAULT_EXPLORATION_FLOOR",
    "rank_hypotheses",
    "score_hypothesis",
    "suggest_next",
    "update_posterior",
]

DEFAULT_EXPLORATION_FLOOR = 0.25
DEFAULT_DIVERSITY_PENALTY = 0.35

#: Zero-cost experiments are free but remain finite and well ordered.
_MIN_EFFECTIVE_COST = 1e-6
#: Keeps a probability in (0, 1) before converting to odds.
_PROB_EPS = 1e-9

_HELD_STATUSES = frozenset({"held", "available", "have", "acquired", "known", "ready", "owned", "satisfied"})
_REQUIRED_STATUSES = frozenset({"required", "needed", "missing", "need", "pending", "unmet"})
_CLOSED_STATUSES = frozenset({"closed", "unavailable", "blocked", "disabled", "forbidden", "gone"})
_GROUP_KEYS = ("held", "required", "closed")
_GROUP_FIELDS = ("family", "technique", "strategy", "category", "group", "cluster")
_REQUIRED_FIELDS = ("required_capabilities", "requires", "capabilities_required", "required_caps", "required")

_CONFIRMED_TOKENS = frozenset({
    "confirmed", "confirm", "supported", "support", "success", "successful", "succeeded",
    "positive", "true", "yes", "pass", "passed", "accepted", "accept", "proven", "verified",
    "consistent", "reproduced", "observed",
})
_REFUTED_TOKENS = frozenset({
    "refuted", "refute", "refutation", "rejected", "reject", "failed", "fail", "failure",
    "negative", "false", "no", "disproven", "disproved", "inconsistent", "contradicted",
    "not_supported", "unsupported", "not_confirmed", "not_reproduced", "not_observed",
})
_INCONCLUSIVE_TOKENS = frozenset({
    "inconclusive", "unknown", "uncertain", "neutral", "none", "pending", "timeout", "error",
    "invalid", "no_result", "indeterminate", "skipped", "not_applicable",
})
_SUPPORT_FLAGS = ("confirmed", "supported", "success", "passed", "verified", "reproduced")
_TOKEN_RE = re.compile(r"[\s\-]+")


def _normalise_name(value: Any) -> str:
    return str(value).strip().casefold()


def _as_names(value: Any) -> tuple[str, ...]:
    """Coerce one name or a collection of names to unique non-empty strings."""
    if value is None:
        return ()
    if isinstance(value, Mapping):
        items: Iterable[Any] = value.keys()
    elif isinstance(value, (str, bytes)) or not isinstance(value, Iterable):
        items = (value,)
    else:
        items = value
    out: list[str] = []
    seen: set[str] = set()
    for item in items:
        if isinstance(item, Mapping) or (
            not isinstance(item, (str, bytes)) and isinstance(item, Iterable)
        ):
            nested = _as_names(item)
        else:
            nested = (_normalise_name(item),)
        for name in nested:
            if name and name not in seen:
                seen.add(name)
                out.append(name)
    return tuple(out)


@dataclass(frozen=True)
class CapabilityState:
    """Normalised capability sets; ``available`` is the usable subset."""

    held: frozenset[str] = frozenset()
    required: frozenset[str] = frozenset()
    closed: frozenset[str] = frozenset()

    def __post_init__(self) -> None:
        object.__setattr__(self, "held", frozenset(_as_names(self.held)))
        object.__setattr__(self, "required", frozenset(_as_names(self.required)))
        object.__setattr__(self, "closed", frozenset(_as_names(self.closed)))

    @property
    def available(self) -> frozenset[str]:
        """Held capabilities that are not still required and not closed."""
        return self.held - self.required - self.closed

    def missing(self, needed: Any) -> frozenset[str]:
        """Return the subset of ``needed`` that is not currently available."""
        return frozenset(_as_names(needed)) - self.available

    @classmethod
    def coerce(cls, capabilities: Any = None) -> CapabilityState:
        """Accept a CapabilityState, grouped sets, ledger statuses, or held names."""
        if capabilities is None:
            return cls()
        if isinstance(capabilities, cls):
            return capabilities
        if isinstance(capabilities, Mapping):
            by_key = {_normalise_name(k): v for k, v in capabilities.items()}
            groups = [key for key in _GROUP_KEYS if key in by_key]
            if groups:
                # A canonical grouped mapping describes all three buckets.
                return cls(
                    held=_as_names(by_key.get("held")),
                    required=_as_names(by_key.get("required")),
                    closed=_as_names(by_key.get("closed")),
                )
            held: set[str] = set()
            required: set[str] = set()
            closed: set[str] = set()
            for cap, status in capabilities.items():
                name = _normalise_name(cap)
                if not name:
                    continue
                if isinstance(status, bool):
                    (held if status else closed).add(name)
                    continue
                token = _normalise_name(status)
                if token in _HELD_STATUSES:
                    held.add(name)
                elif token in _REQUIRED_STATUSES:
                    required.add(name)
                elif token in _CLOSED_STATUSES:
                    closed.add(name)
                else:
                    raise ValueError(f"unknown capability status {status!r} for {cap!r}")
            return cls(held=held, required=required, closed=closed)
        if all(hasattr(capabilities, key) for key in _GROUP_KEYS):
            return cls(
                held=getattr(capabilities, "held"),
                required=getattr(capabilities, "required"),
                closed=getattr(capabilities, "closed"),
            )
        return cls(held=_as_names(capabilities))


def _finite_number(value: Any) -> float | None:
    if value is None or isinstance(value, (complex, bytes)):
        return None
    try:
        number = float(value)
    except (TypeError, ValueError, OverflowError):
        return None
    return number if math.isfinite(number) else None


def _unit_field(hypothesis: Mapping[str, Any], key: str, default: float) -> float:
    number = _finite_number(hypothesis.get(key)) if key in hypothesis else None
    if number is None:
        return default
    return min(1.0, max(0.0, number))


def _probability(hypothesis: Mapping[str, Any]) -> float:
    for key in ("confidence", "posterior", "prior"):
        if key not in hypothesis:
            continue
        number = _finite_number(hypothesis[key])
        if number is not None:
            return min(1.0, max(0.0, number))
    return 0.5


def _cost(hypothesis: Mapping[str, Any]) -> float:
    number = _finite_number(hypothesis.get("cost", 1.0))
    if number is None or number < 0:
        return 1.0
    return number


def _required_capabilities(hypothesis: Mapping[str, Any]) -> tuple[str, ...]:
    for field in _REQUIRED_FIELDS:
        if field in hypothesis:
            return _as_names(hypothesis[field])
    return ()


def _attempts(hypothesis: Mapping[str, Any]) -> float:
    number = _finite_number(hypothesis.get("attempts"))
    if number is None or number < 0:
        return 0.0
    return number


def _evidence_count(evidence: Any) -> int:
    if evidence is None:
        return 0
    if isinstance(evidence, (str, bytes)):
        return 1 if evidence.strip() else 0
    if isinstance(evidence, Mapping):
        return 1 if evidence else 0
    if isinstance(evidence, Iterable):
        try:
            return sum(1 for item in evidence if item)
        except (TypeError, ValueError):
            return 1
    return 1 if evidence else 0


def _evidence_list(hypothesis: Mapping[str, Any]) -> list[Any]:
    existing = hypothesis.get("evidence")
    if existing is None:
        return []
    if isinstance(existing, list):
        return list(existing)
    if isinstance(existing, (tuple, set, frozenset)):
        return list(existing)
    if isinstance(existing, (str, bytes, Mapping)) or not isinstance(existing, Iterable):
        return [existing] if existing else []
    return list(existing)


def _budget_limit(budget: Any) -> float | None:
    if budget is None:
        return None
    number = _finite_number(budget)
    if number is None and isinstance(budget, (int, float)) and math.isinf(float(budget)) and budget > 0:
        return math.inf
    if number is None:
        raise ValueError("budget must be a non-negative number or None")
    if number < 0:
        raise ValueError("budget must be non-negative")
    return number


def _unit_interval(name: str, value: Any) -> float:
    number = _finite_number(value)
    if number is None or not 0.0 <= number <= 1.0:
        raise ValueError(f"{name} must be between 0 and 1")
    return number


def _assess(
    hypothesis: Mapping[str, Any],
    capabilities: CapabilityState,
    budget: float | None,
) -> dict[str, Any]:
    if not isinstance(hypothesis, Mapping):
        raise TypeError("each hypothesis must be a mapping")
    probability = _probability(hypothesis)
    impact = _unit_field(hypothesis, "impact", 0.5)
    info_gain = _unit_field(hypothesis, "info_gain", 0.5)
    cost = _cost(hypothesis)
    effective_cost = max(cost, _MIN_EFFECTIVE_COST)
    required = _required_capabilities(hypothesis)
    missing = capabilities.missing(required)
    over_budget = budget is not None and cost > budget
    eligible = not missing and not over_budget
    score = probability * impact * info_gain / effective_cost if eligible else 0.0
    uncertainty = 4.0 * probability * (1.0 - probability)
    novelty = 1.0 / (
        1.0 + _attempts(hypothesis) + 0.25 * _evidence_count(hypothesis.get("evidence"))
    )
    exploration_score = (
        info_gain * impact / effective_cost * uncertainty * novelty if eligible else 0.0
    )
    return {
        "hypothesis": hypothesis,
        "eligible": eligible,
        "score": score,
        "exploration_score": exploration_score,
        "probability": probability,
        "uncertainty": uncertainty,
        "novelty": novelty,
        "missing": missing,
        "over_budget": over_budget,
        "components": {
            "probability": probability,
            "impact": impact,
            "info_gain": info_gain,
            "cost": cost,
            "effective_cost": effective_cost,
            "required_capabilities": list(required),
            "missing_capabilities": sorted(missing),
            "over_budget": over_budget,
        },
    }


def score_hypothesis(
    hypothesis: Mapping[str, Any],
    capabilities: Any = None,
    budget: float | None = None,
) -> float:
    """Return the non-negative exploitation score, or ``0.0`` if ineligible.

    The formula is ``p * impact * info_gain / max(cost, 1e-6)``.  Missing or
    closed prerequisites and a cost above ``budget`` make a hypothesis
    ineligible (score zero).  The hypothesis is not modified.
    """
    return float(_assess(hypothesis, CapabilityState.coerce(capabilities), _budget_limit(budget))["score"])


def _freeze(value: Any) -> Any:
    if isinstance(value, str):
        token = value.strip().casefold()
        return token or None
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace").strip().casefold() or None
    if isinstance(value, Mapping):
        return tuple(sorted((_freeze(k), _freeze(v)) for k, v in value.items()))
    if isinstance(value, (list, tuple)):
        return tuple(item for item in (_freeze(v) for v in value) if item is not None)
    if isinstance(value, (set, frozenset)):
        return tuple(sorted((_freeze(v) for v in value), key=repr))
    try:
        hash(value)
    except TypeError:
        return repr(value)
    return value


def _group_key(
    hypothesis: Mapping[str, Any],
    diversity_key: str | Callable[[Mapping[str, Any]], Any] | None,
) -> Any:
    raw: Any = None
    if diversity_key is not None:
        raw = (
            diversity_key(hypothesis)
            if callable(diversity_key)
            else hypothesis.get(diversity_key)
        )
    else:
        for field in _GROUP_FIELDS:
            if hypothesis.get(field) not in (None, "", (), []):
                raw = hypothesis[field]
                break
        else:
            required = _required_capabilities(hypothesis)
            if required:
                raw = ("capabilities",) + tuple(sorted(required))
    return _freeze(raw) if raw is not None else None


def rank_hypotheses(
    hypotheses: Iterable[Mapping[str, Any]],
    capabilities: Any = None,
    budget: float | None = None,
    *,
    limit: int | None = None,
    exploration_floor: float = DEFAULT_EXPLORATION_FLOOR,
    diversity_penalty: float = DEFAULT_DIVERSITY_PENALTY,
    diversity_key: str | Callable[[Mapping[str, Any]], Any] | None = None,
) -> list[dict[str, Any]]:
    """Rank eligible hypotheses into an exploitation/exploration portfolio.

    ``limit`` caps the shortlist (default: all eligible hypotheses).  The
    number of exploration slots is ``floor(n * exploration_floor + 0.5)``,
    where ``n`` is the shortlist length.  Those slots are spread through the
    list, with the final slot reserved first; the first pick is an exploitation
    slot unless every slot is exploratory.

    Exploitation slots choose the highest ``score``.  Exploration slots choose
    the highest ``exploration_score`` (uncertainty times novelty times value).
    Both objectives divide by ``1 + diversity_penalty * prior_picks_in_group``,
    so a family already represented in the portfolio must be clearly better to
    be picked again.  Pass ``diversity_penalty=0`` to disable that effect.

    Returns fresh dicts with ``rank``, ``slot``, ``score``, ``priority``
    (the objective after the diversity multiplier), ``exploration_score``,
    ``hypothesis`` (a shallow copy of the input), ``probability``,
    ``uncertainty``, ``novelty``, ``group``, ``diversity_multiplier`` and
    ``components``.  Ineligible hypotheses are omitted.  Inputs are unchanged.
    """
    cap_state = CapabilityState.coerce(capabilities)
    budget_limit = _budget_limit(budget)
    floor = _unit_interval("exploration_floor", exploration_floor)
    diversity = _finite_number(diversity_penalty)
    if diversity is None or diversity < 0:
        raise ValueError("diversity_penalty must be a non-negative number")
    if limit is not None:
        try:
            limit = operator.index(limit)
        except TypeError as exc:
            raise ValueError("limit must be a non-negative integer or None") from exc
        if limit < 0:
            raise ValueError("limit must be non-negative")
    if diversity_key is not None and not isinstance(diversity_key, str) and not callable(diversity_key):
        raise TypeError("diversity_key must be a field name, callable, or None")

    remaining: list[dict[str, Any]] = []
    for index, hypothesis in enumerate(hypotheses):
        assessed = _assess(hypothesis, cap_state, budget_limit)
        if assessed["eligible"]:
            assessed["index"] = index
            assessed["group"] = _group_key(hypothesis, diversity_key)
            remaining.append(assessed)
    count = len(remaining) if limit is None else min(limit, len(remaining))
    if count <= 0:
        return []

    explore_count = min(count, int((count * floor) + 0.5))
    explore_positions: set[int] = set()
    if explore_count:
        for number in range(1, explore_count + 1):
            # Spread reserved slots through the shortlist, keeping early slots
            # exploitative whenever there is room.
            explore_positions.add(math.ceil(number * count / explore_count) - 1)

    used_groups: dict[Any, int] = {}
    chosen: list[dict[str, Any]] = []
    for position in range(count):
        slot = "explore" if position in explore_positions else "exploit"
        objective_key = "exploration_score" if slot == "explore" else "score"
        best_at = 0
        best_priority = -1.0
        best_multiplier = 1.0
        for at, candidate in enumerate(remaining):
            group = candidate["group"]
            repeats = used_groups.get(group, 0) if group is not None else 0
            multiplier = 1.0 / (1.0 + diversity * repeats) if repeats else 1.0
            priority = candidate[objective_key] * multiplier
            if priority > best_priority:
                best_at, best_priority, best_multiplier = at, priority, multiplier
        candidate = remaining.pop(best_at)
        group = candidate["group"]
        if group is not None:
            used_groups[group] = used_groups.get(group, 0) + 1
        chosen.append({
            "rank": position + 1,
            "slot": slot,
            "score": float(candidate["score"]),
            "priority": float(best_priority),
            "exploration_score": float(candidate["exploration_score"]),
            "diversity_multiplier": float(best_multiplier),
            "group": group,
            "hypothesis": dict(candidate["hypothesis"]),
            "probability": float(candidate["probability"]),
            "uncertainty": float(candidate["uncertainty"]),
            "novelty": float(candidate["novelty"]),
            "components": candidate["components"],
        })
    return chosen


def suggest_next(
    hypotheses: Iterable[Mapping[str, Any]],
    capabilities: Any = None,
    budget: float | None = None,
    *,
    exploration_floor: float = DEFAULT_EXPLORATION_FLOOR,
    diversity_penalty: float = DEFAULT_DIVERSITY_PENALTY,
    diversity_key: str | Callable[[Mapping[str, Any]], Any] | None = None,
) -> dict[str, Any] | None:
    """Return the top portfolio pick, or ``None`` when nothing is worth running.

    This is ``rank_hypotheses(..., limit=1)``.  With the default floor a sole
    slot is exploitation; use ``exploration_floor >= 0.5`` to make a sole slot
    exploratory, or rank a larger shortlist to see both kinds of pick.  A
    candidate whose selected objective is zero is not suggested.
    """
    picks = rank_hypotheses(
        hypotheses,
        capabilities,
        budget,
        limit=1,
        exploration_floor=exploration_floor,
        diversity_penalty=diversity_penalty,
        diversity_key=diversity_key,
    )
    if not picks or picks[0]["priority"] <= 0.0:
        return None
    return picks[0]


def _outcome_token(value: Any) -> str:
    token = _TOKEN_RE.sub("_", str(value).strip().casefold())
    if token in _CONFIRMED_TOKENS:
        return "confirmed"
    if token in _REFUTED_TOKENS:
        return "refuted"
    if token in _INCONCLUSIVE_TOKENS:
        return "inconclusive"
    raise ValueError(f"unknown experiment outcome {value!r}")


def _positive_ratio(value: Any, name: str) -> float:
    number = _finite_number(value)
    if number is None or number <= 0:
        raise ValueError(f"{name} must be a finite number greater than zero")
    return number


def _read_result(
    result: Any,
    positive_likelihood_ratio: float,
    negative_likelihood_ratio: float,
) -> tuple[str, float]:
    outcome: str | None = None
    likelihood_ratio: float | None = None
    strength: float | None = None

    if isinstance(result, bool):
        outcome = "confirmed" if result else "refuted"
    elif isinstance(result, str):
        outcome = _outcome_token(result)
    elif isinstance(result, Mapping):
        for key in ("likelihood_ratio", "bayes_factor", "lr"):
            if result.get(key) is not None:
                likelihood_ratio = _positive_ratio(result[key], key)
                break
        if result.get("strength") is not None:
            strength = _positive_ratio(result["strength"], "strength")
        for key in ("outcome", "result", "verdict", "status"):
            value = result.get(key)
            if value is not None and str(value).strip():
                outcome = _outcome_token(value)
                break
        if outcome is None:
            for key in _SUPPORT_FLAGS:
                if key in result and isinstance(result[key], bool):
                    outcome = "confirmed" if result[key] else "refuted"
                    break
        if outcome is None and likelihood_ratio is not None:
            outcome = (
                "confirmed" if likelihood_ratio > 1.0
                else "refuted" if likelihood_ratio < 1.0
                else "inconclusive"
            )
        if outcome is None:
            raise ValueError("experiment result mapping needs an outcome or likelihood_ratio")
    else:
        raise ValueError("experiment result must be a bool, outcome string, or mapping")

    if likelihood_ratio is not None:
        effective_ratio = likelihood_ratio
    elif outcome == "confirmed":
        effective_ratio = strength if strength is not None else positive_likelihood_ratio
    elif outcome == "refuted":
        effective_ratio = (1.0 / strength) if strength is not None else negative_likelihood_ratio
    else:
        effective_ratio = 1.0
    return outcome, effective_ratio


def _bayes_update(probability: float, likelihood_ratio: float) -> float:
    if likelihood_ratio == 1.0:
        return probability
    p = min(max(probability, _PROB_EPS), 1.0 - _PROB_EPS)
    log_odds = math.log(p / (1.0 - p)) + math.log(likelihood_ratio)
    if log_odds >= 0.0:
        return 1.0 / (1.0 + math.exp(-log_odds))
    exp_log_odds = math.exp(log_odds)
    return exp_log_odds / (1.0 + exp_log_odds)


def update_posterior(
    hypothesis: Mapping[str, Any],
    result: Any,
    *,
    positive_likelihood_ratio: float = 3.0,
    negative_likelihood_ratio: float | None = None,
) -> dict[str, Any]:
    """Return a new hypothesis updated by one experiment result.

    ``result`` may be ``True``/``False``, a token string (for example
    ``"confirmed"``, ``"refuted"``, ``"inconclusive"``), or a mapping with
    ``outcome`` (aliases: ``result``, ``verdict``, ``status``) or a boolean
    support flag such as ``{"confirmed": True}``.

    In a mapping, ``likelihood_ratio`` (aliases ``bayes_factor``, ``lr``) is
    the direct Bayes factor ``P(result | H) / P(result | not H)`` and takes
    precedence over the outcome's default factor.  ``strength`` instead states
    the factor in the outcome's direction: multiply odds by ``strength`` for a
    confirmed outcome and divide by it for a refuted outcome.  Confirmed uses
    ``positive_likelihood_ratio`` (default 3); refuted uses its reciprocal
    unless ``negative_likelihood_ratio`` is given.  Inconclusive uses a factor
    of one.  Any supplied ratio/strength must be finite and greater than zero.

    The returned mapping keeps the original prior, sets ``posterior`` and
    ``confidence`` to the new probability, appends a record
    ``{source: "experiment", outcome, likelihood_ratio, probability_before,
    posterior}`` to ``evidence``, and increments ``attempts`` by one.  The
    input mapping, including its evidence list, is not modified.  Invalid
    outcomes or ratios raise ``ValueError`` without returning a partial update.
    """
    if not isinstance(hypothesis, Mapping):
        raise TypeError("hypothesis must be a mapping")
    positive = _positive_ratio(positive_likelihood_ratio, "positive_likelihood_ratio")
    negative = (
        1.0 / positive if negative_likelihood_ratio is None
        else _positive_ratio(negative_likelihood_ratio, "negative_likelihood_ratio")
    )
    outcome, likelihood_ratio = _read_result(result, positive, negative)

    before = _probability(hypothesis)
    after = _bayes_update(before, likelihood_ratio)
    updated = dict(hypothesis)
    if _finite_number(hypothesis.get("prior")) is None:
        updated["prior"] = before
    updated["posterior"] = after
    updated["confidence"] = after
    updated["attempts"] = _attempts(hypothesis) + 1.0
    evidence = _evidence_list(hypothesis)
    evidence.append({
        "source": "experiment",
        "outcome": outcome,
        "likelihood_ratio": likelihood_ratio,
        "probability_before": before,
        "posterior": after,
    })
    updated["evidence"] = evidence
    return updated
