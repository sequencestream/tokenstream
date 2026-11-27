# 0025. Application-enforced references, identity keys, and ordering columns

- Status: Accepted
- Date: 2026-11-27

## Context

The schema expressed relations between accounts, credentials, providers, bindings, and request logs
as database foreign keys. Both supported engines enforce them, but differently: their error codes,
their deferral rules, and the cost of rebuilding a constrained table differ, and SQLite cannot alter
a constraint in place. Each new relation added another place where the two engines had to agree.
Tables also mixed composite primary keys with identity keys, and ordering columns had several names.

The alternatives were to keep database foreign keys, or to enforce references in the application
inside the same transaction that writes them.

## Decision

The schema declares no foreign keys. Every relation is enforced by the application inside the write
transaction that creates, changes, or removes the reference:

- A write that names another record confirms that record exists, and locks it where a concurrent
  delete could otherwise race the write.
- A delete confirms that nothing references the record, and refuses with the same in-use answer the
  database constraint gave before.
- A request-log row is written only when its account, credential, and provider exist; otherwise the
  row is not written.

Every table has a database-generated, increasing integer identity named `id` as its primary key.
Natural keys stay as unique constraints. Every column that orders rows within a parent is named
`order_seq`.

## Consequences

- Reference rules are stated once in code and behave the same on both engines.
- A write path that forgets a check can create an orphan; repository tests cover every reference and
  every delete restriction on both engines.
- Removing a record that others reference is an explicit, ordered sequence of edits, as before.
- Tables can be rebuilt without dropping and recreating constraints.
