# Nuclei Templates

Broski's `nuclei` adapter uses every template found recursively under
`tools.nuclei_templates_dir` (default: `nuclei-templates`). Jobs still require Tier 3
approval, pass fixed argv, enforce scope limits, and store raw JSONL as hashed evidence.

The `safe/` directory is only a small starter pack. Add more reviewed templates directly
under this directory or point `tools.nuclei_templates_dir` at an installed Nuclei
templates checkout, for example:

```yaml
tools:
  nuclei_templates_dir: "/opt/nuclei-templates"
```

Per-job parameters narrow the scan without accepting arbitrary CLI flags or external
template paths:

```json
{
  "templates": ["safe-server-disclosure", "safe-missing-csp"],
  "tags": ["headers"],
  "severity": ["low", "medium", "high"]
}
```

- `templates`: template IDs (not paths); resolved against discovered YAML files.
- `tags`: Nuclei tag filter (`-tags`).
- `severity`: subset of `info`, `low`, `medium`, `high`, `critical` (`-severity`).
