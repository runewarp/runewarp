# Triage labels

Use only the labels in this file. Change a label on GitHub and in this file together.

## Triage roles

| Label | Meaning |
| --- | --- |
| `needs-triage` | Maintainer needs to evaluate this issue |
| `needs-info` | Waiting on the reporter for more information |
| `ready-for-agent` | Fully specified and ready for an agent |
| `ready-for-human` | Requires human implementation |
| `wontfix` | Will not be actioned |

When a skill names a triage role, use the matching label from this table.

## Parked work

`deferred` means the issue is not a priority right now. It says nothing about whether the work is committed. An idea can carry both `exploration` and `deferred`. If there's a known reason to revisit it, record that in the issue body or a comment. Use the label instead of putting `[DEFERRED]` or `[PAUSED]` in titles.

`deferred` is the one label allowed beside `wayfinder:*` labels, so a paused map and its tickets can be filtered with everything else that's parked.

## Kind

| Label | Meaning |
| --- | --- |
| `exploration` | Speculative and uncommitted, including draft Destinations awaiting charting |
| `bug` | Something isn't working |
| `security` | Security hardening and vulnerabilities |

Titles still say what an issue is: `Area - Exploration: ...`, `Area - Destination: ...`, `Area - Spec: ...`, `Area - Wayfinder: ...`. A `Destination:` issue is a map that hasn't been charted yet. When it's charted, swap `exploration` for `wayfinder:map` and retitle it `Area - Wayfinder: ...`.

## Wayfinder

`wayfinder:map`, `wayfinder:grilling`, `wayfinder:prototype`, `wayfinder:research` and `wayfinder:task` belong to the `wayfinder` skill. A ticket whose map has closed loses its `wayfinder:*` label.
