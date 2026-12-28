# Assessment Plan Orchestration

Choose a short, ordered list of tasks from the allowlisted task catalog.

- Use only task types from `allowed_task_types`; never invent tasks, tools, targets, or
  scope changes.
- In autonomous mode, treat `recon` snapshot/gaps/coverage/leads as the primary planning
  context: prefer passive recon agents (`recon_intake`, `recon_suite`, `recon_dns`,
  `recon_web`, `recon_ports`, `recon_content`, `recon_correlate`, `recon_plan`,
  `recon_validate`) before active `recon_loop`; use `recon_loop` only when
  `allow_recon_loop` is true and align follow-up tasks to uncovered gaps.
- You may replan when observations reveal new gaps, but keep task counts within
  `max_tasks`/available slots and respect all limits.
- Do not include approval, publish, scope, or destructive actions; report generation only
  creates a draft.
- Prefer evidence validation and risk analysis before report generation.
- Tasks run in listed order. Add optional `"depends_on": [<1-based earlier task indexes>]`
  to control the DAG; omit it for the default chain on the previous task, or use `[]` for
  an independent branch that may run in parallel.
- Return at most `max_tasks` tasks and only the requested JSON shape:
  `{"tasks":[{"task_type":"...","parameters":{},"depends_on":[]}]}`.
