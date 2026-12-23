# ADR 0090. Telemetry inventory for hunt planning

- Accepted on 23 December 2026
- R30, [issue #173](https://github.com/andrewjscott88/insight/issues/173)
- Builds on [hunt packages](0034-hunt-packages.md) and the [guide contract](0077-typed-hunt-guide-contract.md)

## Context

A guide can describe a required log without knowing whether an analyst has it. Checking availability
later will require a list of the query languages, schemas, products and data components available in
each environment. The list itself can reveal gaps in coverage.

## Decision

Store an analyst's declarations in an environment with two independent lists. Backends name a query
language and schema profile. Sources describe telemetry family, product, ATT&CK data components,
platforms, coverage, retention and owner. The service validates component IDs against the same bundled
ATT&CK snapshot as the hunt templates. Zero coverage and zero retention are valid declarations.
Individual records have stable IDs. No connection details, rules, sample events, file uploads or
general notes are retained. Inventory writes trigger no collection, network calls or guide changes.

Use the hunt package read and hunting permissions and the stricter caller or instance TLP ceiling.
The environment defaults to AMBER. Children can add a stricter handling requirement. The parent
keeps its raised label when children change or leave. An explicit relabel stops at current child
labels and markings in names. A hidden inventory looks missing, including on writes by ID. Lock
the parent before edits. Read its label and both lists in one statement so concurrent edits cannot
mix classifications. Audit the actor, action, IDs, counts and labels without copying private names.

JSON and a single UTF-8 YAML document share a closed input schema and one creation transaction.
Import always creates a fresh environment. Reusing a name cannot overwrite an inventory or disclose
a hidden one. To change an existing record, use its ID. The parser reads bounded PyYAML events
without constructing objects or resolving aliases. Declare PyYAML directly to support ordinary block
YAML. It was already pinned in the runtime lock. Reject duplicate keys, directives, tags and references.

## Consequences

Migration 0039 adds three empty tables. A downgrade removes the inventories. Keep a backup.
R31 can compare declarations with hunt requirements and R32 can use them for ranking. The inventory
alone makes no claim about readiness, detected activity, or whether a backend understands a query.
See the [API](../API.md#telemetry-inventory) and [worked example](../API_GUIDE.md#telemetry-inventory).
