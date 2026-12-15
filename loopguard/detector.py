from __future__ import annotations

import hashlib
import re
import threading
import uuid
from collections import deque
from dataclasses import dataclass
from typing import Literal

PRICING_VERSION = "2026-12-14"

_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")
_ISO_TS_RE = re.compile(
    r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b"
)
_TIME_RE = re.compile(r"\b\d{2}:\d{2}:\d{2}(?:\.\d+)?\b")
_UUID_RE = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)
_CALL_ID_RE = re.compile(r"\b(?:call|toolu|req|msg|run)_[A-Za-z0-9_-]{6,}\b")
_EPOCH_RE = re.compile(r"\b1[6-9]\d{8}(?:\d{3})?\b")
_HEX_RE = re.compile(r"\b0x[0-9a-fA-F]+\b")
_LINE_WORD_RE = re.compile(r"\bline\s+\d+\b", re.IGNORECASE)
_COLON_LINE_RE = re.compile(r":\d+(?::\d+)?\b")
_COUNTER_RE = re.compile(r"\b(?:attempt|retry|step|iter|count|seq)\s*[:=#]?\s*\d+\b", re.IGNORECASE)
_WS_RE = re.compile(r"\s+")

_ERROR_PATTERN = re.compile(
    r"(?:\bTraceback\b|\bError\b|\b429\b|\btime(?:d\s+)?out\b|\bexit\s+code\b)",
    re.IGNORECASE,
)

_MODEL_PRICING: tuple[tuple[str, tuple[float, float]], ...] = (
    ("gpt-4o-mini", (0.15, 0.60)),
    ("gpt-4o", (2.50, 10.00)),
    ("gpt-4.1-nano", (0.10, 0.40)),
    ("gpt-4.1-mini", (0.40, 1.60)),
    ("gpt-4.1", (2.00, 8.00)),
    ("o3-mini", (1.10, 4.40)),
    ("o1", (15.00, 60.00)),
    ("claude-3-5-haiku", (0.80, 4.00)),
    ("claude-3-5-sonnet", (3.00, 15.00)),
    ("claude-3-7-sonnet", (3.00, 15.00)),
    ("claude-sonnet-4", (3.00, 15.00)),
    ("claude-opus-4", (15.00, 75.00)),
    ("gemini-2.5-flash", (0.15, 0.60)),
    ("gemini-2.5-pro", (1.25, 10.00)),
    ("gemini-2.0-flash", (0.10, 0.40)),
    ("deepseek-chat", (0.27, 1.10)),
    ("deepseek-reasoner", (0.55, 2.19)),
)
_DEFAULT_PRICING = (2.50, 10.00)


def normalize_fingerprint(text: str) -> str:
    cleaned = _ANSI_RE.sub("", text)
    cleaned = _ISO_TS_RE.sub("<TS>", cleaned)
    cleaned = _TIME_RE.sub("<TS>", cleaned)
    cleaned = _UUID_RE.sub("<UUID>", cleaned)
    cleaned = _CALL_ID_RE.sub("<CALL_ID>", cleaned)
    cleaned = _EPOCH_RE.sub("<EPOCH>", cleaned)
    cleaned = _HEX_RE.sub("<HEX>", cleaned)
    cleaned = _LINE_WORD_RE.sub("line <N>", cleaned)
    cleaned = _COLON_LINE_RE.sub(":<N>", cleaned)
    cleaned = _COUNTER_RE.sub("<COUNTER>", cleaned)
    cleaned = _WS_RE.sub(" ", cleaned).strip()
    return hashlib.sha256(cleaned.encode("utf-8", errors="replace")).hexdigest()[:16]


def lookup_model_pricing(model: str = "") -> tuple[float, float, bool]:
    model_norm = model.strip().lower()
    if model_norm:
        for prefix, rates in _MODEL_PRICING:
            if prefix in model_norm:
                return rates[0], rates[1], True
    return _DEFAULT_PRICING[0], _DEFAULT_PRICING[1], False


def estimate_cost_usd(tokens_in: int, tokens_out: int, model: str = "") -> float:
    in_rate, out_rate, _ = lookup_model_pricing(model)
    safe_in = max(0, tokens_in)
    safe_out = max(0, tokens_out)
    cost = (safe_in * in_rate + safe_out * out_rate) / 1_000_000.0
    return round(cost, 6)


@dataclass
class GuardConfig:
    max_steps: int = 60
    max_tokens: int = 250000
    max_cost_usd: float = 2.0
    repeat_threshold: int = 3
    window_steps: int = 10
    max_context_chars: int = 180000
    warn_ratio: float = 0.8


@dataclass
class Decision:
    action: Literal["allow", "warn", "trip"]
    reason: str | None
    message: str
    fingerprint: str


@dataclass
class BudgetReservation:
    reservation_id: str
    tokens_reserved: int
    cost_reserved_usd: float


class BudgetLedger:
    def __init__(self, max_tokens: int, max_cost_usd: float) -> None:
        self.max_tokens = max_tokens
        self.max_cost_usd = max_cost_usd
        self._lock = threading.Lock()
        self.spent_tokens: int = 0
        self.spent_cost_usd: float = 0.0
        self._reservations: dict[str, BudgetReservation] = {}

    def reserve(self, est_tokens: int, est_cost_usd: float) -> BudgetReservation | None:
        with self._lock:
            reserved_tokens = sum(r.tokens_reserved for r in self._reservations.values())
            reserved_cost = sum(r.cost_reserved_usd for r in self._reservations.values())
            if self.max_tokens > 0 and (self.spent_tokens + reserved_tokens + est_tokens) > self.max_tokens:
                return None
            if self.max_cost_usd > 0 and (self.spent_cost_usd + reserved_cost + est_cost_usd) > self.max_cost_usd:
                return None
            rid = uuid.uuid4().hex[:10]
            res = BudgetReservation(rid, max(0, est_tokens), max(0.0, est_cost_usd))
            self._reservations[rid] = res
            return res

    def reconcile(self, reservation_id: str, actual_tokens: int, actual_cost_usd: float) -> None:
        with self._lock:
            self._reservations.pop(reservation_id, None)
            self.spent_tokens += max(0, actual_tokens)
            self.spent_cost_usd += max(0.0, actual_cost_usd)


class CircuitBreaker:
    def __init__(self, config: GuardConfig | None = None) -> None:
        self.config = config or GuardConfig()
        self.steps: int = 0
        self.tokens_in: int = 0
        self.tokens_out: int = 0
        self.cost_usd: float = 0.0
        self._window: deque[tuple[str, bool]] = deque(
            maxlen=max(1, self.config.window_steps)
        )
        self._recent_6: deque[str] = deque(maxlen=6)
        self._consecutive_error_fp: str | None = None
        self._consecutive_error_count: int = 0
        self._warned: set[str] = set()

    def inspect_event(
        self,
        kind: str,
        text: str,
        tokens_in: int = 0,
        tokens_out: int = 0,
        cost_usd: float = 0.0,
        count_step: bool = True,
    ) -> Decision:
        fp = normalize_fingerprint(text)
        if count_step:
            self.steps += 1
        self.tokens_in += max(0, tokens_in)
        self.tokens_out += max(0, tokens_out)
        self.cost_usd += max(0.0, cost_usd)

        is_error = kind.strip().lower() == "error" or bool(_ERROR_PATTERN.search(text))

        self._window.append((fp, is_error))
        self._recent_6.append(fp)

        if is_error:
            if fp == self._consecutive_error_fp:
                self._consecutive_error_count += 1
            else:
                self._consecutive_error_fp = fp
                self._consecutive_error_count = 1
        else:
            self._consecutive_error_fp = None
            self._consecutive_error_count = 0

        total_tokens = self.tokens_in + self.tokens_out

        if len(text) > self.config.max_context_chars:
            return Decision(
                action="trip",
                reason="CONTEXT_BLOAT",
                message=(
                    f"Context length {len(text)} exceeds max_context_chars "
                    f"({self.config.max_context_chars})."
                ),
                fingerprint=fp,
            )

        if self.config.max_steps > 0 and self.steps >= self.config.max_steps:
            return Decision(
                action="trip",
                reason="STEP_BUDGET",
                message=f"Step budget reached ({self.steps}/{self.config.max_steps}).",
                fingerprint=fp,
            )

        if self.config.max_tokens > 0 and total_tokens >= self.config.max_tokens:
            return Decision(
                action="trip",
                reason="TOKEN_BUDGET",
                message=f"Token budget reached ({total_tokens}/{self.config.max_tokens}).",
                fingerprint=fp,
            )

        if self.config.max_cost_usd > 0 and self.cost_usd >= self.config.max_cost_usd:
            return Decision(
                action="trip",
                reason="COST_BUDGET",
                message=(
                    f"Cost budget reached (${self.cost_usd:.4f}/${self.config.max_cost_usd:.4f})."
                ),
                fingerprint=fp,
            )

        if is_error and self._consecutive_error_count >= self.config.repeat_threshold:
            return Decision(
                action="trip",
                reason="ERROR_LOOP",
                message=(
                    f"Identical error repeated {self._consecutive_error_count} "
                    f"consecutive times."
                ),
                fingerprint=fp,
            )

        if not is_error:
            repeat_count = sum(
                1 for item_fp, item_err in self._window if not item_err and item_fp == fp
            )
            if repeat_count >= self.config.repeat_threshold:
                return Decision(
                    action="trip",
                    reason="RETRY_LOOP",
                    message=(
                        f"Identical non-error event repeated {repeat_count} times "
                        f"within {self.config.window_steps} steps."
                    ),
                    fingerprint=fp,
                )

        if len(self._recent_6) >= 4:
            tail4 = list(self._recent_6)[-4:]
            if tail4[0] == tail4[2] and tail4[1] == tail4[3] and tail4[0] != tail4[1]:
                return Decision(
                    action="trip",
                    reason="THRASH_LOOP",
                    message="Alternating 2-state oscillation detected across last 4 events.",
                    fingerprint=fp,
                )

        if len(self._recent_6) == 6:
            r = list(self._recent_6)
            if r[0:3] == r[3:6] and len(set(r[0:3])) > 1:
                return Decision(
                    action="trip",
                    reason="SEQUENCE_LOOP",
                    message="Repeating 3-step cycle detected across last 6 events.",
                    fingerprint=fp,
                )

        if (
            self.config.max_steps > 0
            and "STEP_BUDGET" not in self._warned
            and self.steps >= self.config.max_steps * self.config.warn_ratio
        ):
            self._warned.add("STEP_BUDGET")
            return Decision(
                action="warn",
                reason="STEP_BUDGET",
                message=f"Approaching step budget ({self.steps}/{self.config.max_steps}).",
                fingerprint=fp,
            )

        if (
            self.config.max_tokens > 0
            and "TOKEN_BUDGET" not in self._warned
            and total_tokens >= self.config.max_tokens * self.config.warn_ratio
        ):
            self._warned.add("TOKEN_BUDGET")
            return Decision(
                action="warn",
                reason="TOKEN_BUDGET",
                message=f"Approaching token budget ({total_tokens}/{self.config.max_tokens}).",
                fingerprint=fp,
            )

        if (
            self.config.max_cost_usd > 0
            and "COST_BUDGET" not in self._warned
            and self.cost_usd >= self.config.max_cost_usd * self.config.warn_ratio
        ):
            self._warned.add("COST_BUDGET")
            return Decision(
                action="warn",
                reason="COST_BUDGET",
                message=f"Approaching cost budget (${self.cost_usd:.4f}/${self.config.max_cost_usd:.4f}).",
                fingerprint=fp,
            )

        return Decision(action="allow", reason=None, message="ok", fingerprint=fp)
