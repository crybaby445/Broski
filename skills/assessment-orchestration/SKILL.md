# Assessment Plan Orchestration

Choose a short, ordered list of tasks from the allowlisted task catalog.

- Use only task types from `allowed_task_types`; never invent tasks, tools, targets, or
  scope changes.
- `recon_loop` may be used only when `allow_recon_loop` is true.
- Do not include approval, publish, scope, or destructive actions; report generation only
  creates a draft.
- Prefer evidence validation and risk analysis before report generation.
- Tasks run in listed order. Add optional `"depends_on": [<1-based earlier task indexes>]`
  to control the DAG; omit it for the default chain on the previous task, or use `[]` for
  an independent branch that may run in parallel.
- Return at most `max_tasks` tasks and only the requested JSON shape:
  `{"tasks":[{"task_type":"...","parameters":{},"depends_on":[]}]}`.
