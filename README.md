# Finlogshield

A small local guard for structured application logs. When a payment service logs an entire request instead of a status and request ID, it can accidentally put authentication fields, account references or card-like strings in a log sink. Finlogshield removes known sensitive fields and can quarantine an entire event instead. It does not send events anywhere.

Python 3.11+, standard library only. This is a technical preview, not a production DLP system or compliance certification.

## Try the CLI

```sh
python -m finlogshield --policy examples/policy.json examples/events.jsonl
python -m unittest discover -s tests -v
```

The included fictional events retain the checkout status and amount while replacing authorization, account number, the configured nested identity and a password-like message with "[REDACTED]". Install the source checkout with `python -m pip install .` (requires setuptools and wheel), then use `finlogshield`. No package-index release is implied.

Read stdin with `finlogshield -` or pass a file. The default format is JSON Lines, one object per line. Use `--format json` for a single object. JSONL output preserves the ordering of accepted records. Quarantine means **omit the event**; no copy of its contents is retained. Standard error reports only the one-based input record ordinal and a fixed reason code. Exit 0 if every record was accepted, 1 if at least one was quarantined or malformed, and 2 for argument, I/O or policy failure. JSONL can emit valid records before a later rejection; buffer separately if your workflow requires all-or-nothing acceptance. Never combine diagnostic and input streams into an untrusted shared log.

## Policies

```json
{
  "mode": "redact",
  "keys": ["internal_reference"],
  "paths": [["details", null, "identity"]],
  "detect_patterns": true
}
```

- **keys:** additional keys at any nesting level; the built-in sensitive key list cannot be disabled. Matching uses NFKC, case folding and removal of ASCII space, underscore, hyphen and dot. Colliding normalized object keys cause quarantine instead of guessing.
- **paths:** exact paths from root. Each string is a normalized object-key match; null matches any array index, including a whole array item. No regex or arbitrary code. A literal "*" is not an array wildcard. A matched object or array is replaced entirely. Structure validation still traverses masked subtrees. 
- **mode:** redact masks matched values with a constant marker; quarantine omits any record with a match. Structural errors always quarantine.
- **detect_patterns:** default true. Whole scalar value masking for Bearer-like tokens, common credential assignment strings, private-key headers and 13–19 digit Luhn-valid card-like strings (including integers). This heuristic may mask unrelated IDs. Pattern-matching object keys quarantine the entire event, since retaining them could expose the detected content. Disable patterns only with explicit risk review.

```python
from finlogshield import Policy, shield

result = shield({"event": "checkout", "headers": {"Authorization": "FAKE_VALUE"}},
                Policy(mode="redact"))
assert result.record["headers"]["Authorization"] == "[REDACTED]"
assert result.redactions == 1
```

The redaction count counts matched nodes (including children of masked subtrees), not unique secrets; quarantined events always report zero. Original structure remains unchanged. Accepted string/numeric values are not certified safe.

## Bounds and failure contract

Strict UTF-8 JSON, object at root, duplicate keys and normalized key collisions rejected; non-finite numbers, lone surrogates, and keys containing Unicode control or format characters rejected. 1 MiB per input record (including JSONL newline), sanitized tree encoded size checked, nesting depth 32, 20,000 nodes, 256 custom key/path rules each. Keys are limited to 256 characters. Oversized lines drain in bounded chunks without treating fragments as another event. Python JSON floats are native floats; their decimal representations can change. This tool is not suitable for lossless financial amount transport. Use integer minor units or decimal strings upstream.

## What this does not promise

Patterns are examples, not an exhaustive detector of credentials or personal data. No decoding Base64, no arbitrary-language names, no generic email/address detection, no contextual classification, no heuristic for values split across fields or lines, no guarantees on disguised characters or arbitrary secret-like keys. Default-deny field allowlists, schema minimization, permissions, encryption, access and retention controls remain upstream responsibilities. Redaction inside a string replaces the whole value rather than preserving pieces. Do not upload real secrets for testing. Review custom key and path rules against a synthetic corpus reflecting your schema; monitor quarantine counts without retaining rejected payloads. Use a protected output destination and do not mistake a successful exit for privacy clearance.

No OpenTelemetry adapter, streaming collector integration, external service, network calls, package-index release or compliance audit in v0.1. The next step would be a collector integration with bounded queues, backpressure, structured counters and measured false positives on approved synthetic samples.

Apache-2.0; see SECURITY.md and CONTRIBUTING.md.
