"""Bounded, deterministic JSON redaction with deliberately narrow detection rules."""
import json
import math
import re
import unicodedata
from dataclasses import dataclass, field

MAX_BYTES = 1024 * 1024
MAX_DEPTH = 32
MAX_NODES = 20_000
MAX_RULES = 256
REDACTED = "[REDACTED]"
DEFAULT_KEYS = frozenset({
    "password", "passwd", "passphrase", "authorization", "apikey", "accesstoken",
    "refreshtoken", "clientsecret", "secret", "token", "cookie", "setcookie",
    "sessionid", "cardnumber", "pan", "cvv", "cvc", "pin", "otp",
    "bankaccount", "accountnumber", "routingnumber", "iban", "privatekey",
    "aadhaar", "aadhaarnumber", "aadharnumber", "taxid", "nationalid",
})
# Deliberately bounded, linear scans; no caller-supplied regular expressions.
TOKEN = re.compile(r"(?i)(?:\bbearer\s+[a-z0-9._~+/-]{8,}|\b(?:api[_ -]?key|password|secret|access[_ -]?token)\s*[:=]\s*[^\s,;]{4,}|-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----)")
CARD = re.compile(r"(?<![0-9])(?:[0-9][ -]?){12,18}[0-9](?![0-9])")


class Rejected(ValueError):
    """A reason code only, never input content."""


def _reject(code):
    raise Rejected(code)


def _norm(value):
    if not isinstance(value, str) or not value or len(value) > 256:
        _reject("invalid_key")
    normalized = unicodedata.normalize("NFKC", value).casefold()
    # Reject control, format and surrogate characters; retain other Unicode.
    if any(unicodedata.category(c).startswith("C") for c in normalized):
        _reject("invalid_key")
    result = "".join(c for c in normalized if c not in " _-.")
    if not result or len(result) > 256:
        _reject("invalid_key")
    return result


def _luhn(digits):
    if len(digits) not in range(13, 20) or len(set(digits)) == 1:
        return False
    total = 0
    for i, ch in enumerate(reversed(digits)):
        n = int(ch) * (2 if i % 2 else 1)
        total += n - 9 if n > 9 else n
    return total % 10 == 0


def _looks_secret(value):
    if isinstance(value, str):
        text = unicodedata.normalize("NFKC", value)
    elif type(value) is int:
        text = str(value)
    else:
        return False
    return TOKEN.search(text) is not None or any(
        _luhn("".join(c for c in m.group() if c.isascii() and c.isdigit()))
        for m in CARD.finditer(text)
    )


def _unique(pairs):
    result = {}
    for k, v in pairs:
        if k in result:
            _reject("duplicate_key")
        result[k] = v
    return result


def parse(raw):
    """Read strict bounded UTF-8 JSON. Exceptions expose only fixed reason codes."""
    if not isinstance(raw, bytes) or len(raw) > MAX_BYTES:
        _reject("size_limit")
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=_unique,
                          parse_constant=lambda _: _reject("nonfinite_number"))
    except Rejected:
        raise
    except (ValueError, TypeError, RecursionError, UnicodeError, OverflowError):
        _reject("invalid_json")


@dataclass(frozen=True, slots=True)
class Policy:
    mode: str = "redact"
    keys: frozenset = field(default_factory=frozenset)
    paths: tuple = ()
    detect_patterns: bool = True

    def __post_init__(self):
        if self.mode not in ("redact", "quarantine") or type(self.detect_patterns) is not bool:
            _reject("invalid_policy")
        if not isinstance(self.keys, (list, tuple, set, frozenset)) or len(self.keys) > MAX_RULES:
            _reject("invalid_policy")
        if not isinstance(self.paths, (list, tuple)) or len(self.paths) > MAX_RULES:
            _reject("invalid_policy")
        try:
            keys = frozenset(_norm(k) for k in self.keys) | DEFAULT_KEYS
            paths = []
            for path in self.paths:
                if not isinstance(path, (list, tuple)) or not 1 <= len(path) <= MAX_DEPTH:
                    _reject("invalid_policy")
                # None means an array index; "*" is a literal key.
                paths.append(tuple(None if k is None else _norm(k) for k in path))
        except Rejected:
            _reject("invalid_policy")
        object.__setattr__(self, "keys", keys)
        object.__setattr__(self, "paths", tuple(paths))

    @classmethod
    def from_json(cls, raw):
        doc = parse(raw)
        if not isinstance(doc, dict) or set(doc) - {"mode", "keys", "paths", "detect_patterns"}:
            _reject("invalid_policy")
        return cls(**doc)


@dataclass(frozen=True, slots=True)
class Result:
    record: dict | None
    redactions: int
    reason: str | None = None


def shield(record, policy=None):
    """Return a separate tree, or quarantine the entire event without content."""
    policy = policy if policy is not None else Policy()
    if not isinstance(policy, Policy):
        return Result(None, 0, "invalid_policy")
    nodes = 0
    redactions = 0
    def walk(value, path, depth, mask=False):
        nonlocal nodes, redactions
        nodes += 1
        if depth > MAX_DEPTH or nodes > MAX_NODES:
            _reject("structure_limit")
        # Validate even masked subtrees, so duplicate/colliding keys, excessive
        # depth and malformed scalars never bypass contract checks.
        if isinstance(value, dict):
            out = {}
            normalized = set()
            for key, item in value.items():
                nk = _norm(key)
                if nk in normalized:
                    _reject("ambiguous_key")
                normalized.add(nk)
                if policy.detect_patterns and _looks_secret(key):
                    _reject("suspect_key")
                sub = path + (nk,)
                out[key] = walk(item, sub, depth + 1, nk in policy.keys or sub in policy.paths)
        elif isinstance(value, list):
            sub = path + (None,)
            out = [walk(item, sub, depth+1, sub in policy.paths) for item in value]
        elif value is None or type(value) in (bool, int, str, float):
            if isinstance(value, str):
                # UTF-8 output cannot represent lone surrogates.
                try:
                    if len(value.encode("utf-8")) > MAX_BYTES:
                        _reject("size_limit")
                except UnicodeError:
                    _reject("invalid_unicode")
            if type(value) is float and not math.isfinite(value):
                _reject("nonfinite_number")
            if type(value) is int and value.bit_length() > 4096:
                _reject("number_limit")
            out = value
            if policy.detect_patterns and _looks_secret(value):
                mask = True
        else:
            _reject("invalid_type")
        if mask:
            if policy.mode == "quarantine":
                _reject("policy_match")
            redactions += 1
            return REDACTED
        return out
    try:
        if not isinstance(record, dict):
            _reject("object_required")
        sanitized = walk(record, (), 0)
        # Bound library inputs/output too; reject if expansion exceeds the cap.
        if len(json.dumps(sanitized, ensure_ascii=True, allow_nan=False, separators=(",", ":")).encode("utf-8")) > MAX_BYTES:
            _reject("size_limit")
        return Result(sanitized, redactions)
    except Rejected as exc:
        return Result(None, 0, str(exc))
    except (ValueError, OverflowError, TypeError, RecursionError, UnicodeError):
        return Result(None, 0, "invalid_structure")


def shield_json(raw, policy=None):
    try:
        return shield(parse(raw), policy)
    except Rejected as exc:
        return Result(None, 0, str(exc))
