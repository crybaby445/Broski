# Starter Nuclei Template Pack

This `safe/` directory is a conservative starter set, not a runtime allowlist. The
Nuclei adapter runs all templates under `tools.nuclei_templates_dir` (default
`nuclei-templates`, recursively). Add your own templates or point the config at a full
Nuclei templates checkout.

Per-job filters (`parameters.templates`, `parameters.tags`, `parameters.severity`) can
narrow execution, but callers cannot pass arbitrary paths or CLI flags. Keep Tier 3
approval, scope checks, `-no-interactsh`, rate/concurrency caps, and evidence capture
enabled for every scan.

