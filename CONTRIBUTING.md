# Contributing

Start with a synthetic fixture that shows a leak or a false positive. Run `python -m unittest discover -s tests -v`. Add tests for accepted events, rejection codes and absence of the placeholder from stdout and stderr. Do not paste production logs, credentials, customer data or proprietary schema. Keep policy matching deterministic and avoid user-defined regex or executable rules. Document every new detector's limitations.

Contributions are submitted under Apache-2.0. For security-sensitive issues, follow SECURITY.md.
