# Agents

- Read `README.md`, `docs/architecture.md`, `docs/protocol.md`, and `docs/security.md` before changing runtime behavior. Read the other documents relevant to the area being changed.
- Keep documentation up to date with implementation. If behavior or design changes, update the relevant docs in the same change.
- When adding or changing a Managed `input` field, follow [Mirroring Static config](docs/managed.md#mirroring-static-config).
- All documents (except for roadmap) should be evergreen and represent the current state of implementation, not planned state (unless otherwise mentioned).
- Keep everything in this repository, including code, docs, commits, issues, PRs and comments, about Core: the protocol, Control, Managed mode and Static mode. A hosted service appears only as "managed Runewarp" or "a Control server". Product plans, pricing, business model and any named hosted offering stay out entirely, including from this file.
- Prioritize privacy, speed, security, ease of use, and simple designs.
- Design with KISS and YAGNI: build the smallest thing that meets today's need. When a request, the operator's included, adds speculative flexibility, extra layers or work beyond the ask, push back before building and propose the smaller version.
- Name scope creep when you see it. Finish the agreed scope and park the extra as its own issue.
- Benchmark before adding complexity for performance. Prefer fewer allocations and proven wins.
- Never use `unsafe` Rust here. Avoid `unwrap` unless failure is impossible by construction.
- Prefer popular, well-maintained crates. Check current versions before adding dependencies, and do not add a dependency for something trivial.
- If a prompt is ambiguous and the default is not obvious, ask the user with clear options.
- Keep commit messages concise when asked to commit. Commit messages should mark related issues as "Closes #123" where relevant.
- All code must be formatted and linted with Clippy.
- Workflow changes must pass `./scripts/lint-workflows`.
- Run relevant tests after changes. Run the full suite before any commit.
- Keep comments and doc-comments useful, detailed where needed, and not excessive.
- Always use TDD during implementation.
- When release automation mechanics or contracts change, update `docs/release-automation.md`. When maintainer procedure, recovery, or changelog discipline changes, update `docs/release-guide.md`.
- Keep Ruby automation simple with consistent plain-text section headers and polished manual-run output.
- Any user facing changes should be added to the "Unreleased" section of `CHANGELOG.md` during implementation strictly following "Keep a Changelog" format. Each changelog item must reference the PR or PRs that introduced it; group closely related changes into one item rather than writing one item per PR. Refactor-only or other internal-only changes should be omitted.

## Agent skills

### Issue tracker

Issues are tracked in this repo's GitHub Issues via the `gh` CLI; external PRs are not a triage surface. See `docs/agents/issue-tracker.md`.

### Triage labels

Use the shared label set: triage roles (`needs-triage`, `needs-info`, `ready-for-agent`, `ready-for-human`, `wontfix`), `deferred`, `exploration`, `bug`, `security` and `wayfinder:*`. See `docs/agents/triage-labels.md`.

### Domain docs

This repo uses a single-context layout rooted at `GLOSSARY.md` and `docs/adr/`. See `docs/agents/domain.md`.
