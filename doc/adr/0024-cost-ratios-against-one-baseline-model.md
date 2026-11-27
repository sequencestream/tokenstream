# 0024. Cost ratios against one baseline model

- Status: Accepted
- Date: 2026-11-27

## Context

Allowed models differ widely in price, and a later accounting stage will need to compare usage across
providers and models. Recording absolute prices would tie the configuration to currencies, units,
and vendor price lists the gateway does not own. What the operator can state reliably is how
expensive one model is relative to another.

The alternatives were absolute prices per model, a ratio stored with each credential's model, or one
ratio per allowed provider model measured against a single global baseline model.

Absolute prices force a currency and unit decision before any algorithm exists. Ratios stored per
credential repeat the same fact in many places and drift. One ratio per allowed model, measured
against one baseline, is stated once and kept in one table, so a price change is one edit.

## Decision

Every allowed provider model carries a cost ratio: a positive exact decimal with at most six
fractional digits and a fixed upper bound. The ratios live with the provider model allowlist, in one
table, so every provider, model, and ratio is managed in one place.

At most one allowed model, across all providers, is the baseline. The baseline's ratio is exactly
one and cannot be edited, and the baseline cannot be withdrawn, nor its provider deleted, while it is
the baseline. Before any baseline is chosen, ratios are entered on whatever scale the operator
intends.

Choosing another baseline rescales every ratio, so each model's cost relative to the others is kept:
every ratio is divided by the new baseline's previous ratio and rounded half up to six fractional
digits. The change is atomic. If any rescaled ratio would leave the representable range, nothing
changes and the request is refused.

The gateway does not use the ratios yet. No request, event, log, or metric carries them, and no usage
is computed from them.

## Consequences

- An operator states relative cost once per allowed model, and a price change is one edit.
- Moving the baseline needs no manual recalculation. Repeated moves can accumulate rounding at the
  sixth fractional digit.
- A baseline move can fail when the spread between the cheapest and the most expensive model is too
  wide for the representable range; the operator narrows the spread or picks a nearer baseline.
- A later accounting stage can read the ratios without a schema change, but must decide its own
  algorithm in its own ADR.
