# Broski Skills

Skills are declarative methodology packs. They shape **how** an agent approaches a task;
they never grant new tools or bypass policy, scope, approval, gateway, or evidence rules.

## Layout

```
skills/<skill-id>/
  manifest.yaml   # validated metadata
  SKILL.md        # methodology appended to the agent's system prompt
```

`manifest.yaml` fields (validated by `agents/skills.py`, unknown keys rejected):

- `id` — must match directory name, lowercase `[a-z0-9-]`.
- `version` — semantic version `X.Y.Z`.
- `title`, `description` — required human-readable metadata.
- `applies_to` — non-empty list of agent names (`recon`, recon/research/validation
  specialist agents, `exploitation_suite`, `vuln_analyst`, `evidence_validator`,
  `risk_analyst`, `recon_loop`, `orchestrator`).
- `triggers` — optional strings describing when the skill applies.
- `allowed_methods` — optional subset of registered tool methods; skills can only
  **restrict** (never add) capabilities. Prohibited/unknown methods fail validation.
- `required_evidence` — optional list of evidence expectations (documented to the model).
- `parameters` — JSON-schema object (must have `type: object`), reserved for future
  parameterized skills.
- `methodology` — filename inside the skill directory (default `SKILL.md`, no path
  traversal).
- `approval_notes` — optional note about human approval expectations.
- `enabled` — per-skill boolean switch (default true).

## Allowlist

`config/default.yaml`:

```yaml
skills:
  dir: "skills"
  enabled: null   # null = all valid enabled skills; list = only listed ids
```

`config/local.yaml` can override `skills.enabled` with an explicit allowlist. Disabled
skills are listed by `GET /api/skills` / the dashboard Skills page as invalid/disabled and
cannot be resolved by agents (`skill_disabled`).

## Adding a skill

1. Create `skills/<new-id>/manifest.yaml` and `SKILL.md`.
2. Validate with `GET /api/skills` (invalid packs are shown with errors and ignored by
   agents).
3. Skills cannot introduce methods not in `TOOL_SPECS`, cannot modify scope, and cannot
   approve actions or bypass the tool gateway. Skill ID/version is recorded on `AgentRun`
   rows and audit events.
