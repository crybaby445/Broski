# Safe Nuclei Template Allowlist

Broski's `nuclei` adapter runs Nuclei only against this directory via a fixed `-t`
argument. Agents/API callers cannot pass arbitrary template paths, template IDs, or tags.

Rules for adding templates:

- Must be read-only detection (no exploit payloads, auth bypass, fuzzing, default creds,
  destructive requests, or OAST/interactsh callbacks).
- Keep template IDs prefixed with `safe-`.
- Review matchers and request paths carefully before adding.
- Run Nuclei with `-no-interactsh -duc`, rate/concurrency caps, and a pinned version
  (`tools.nuclei_expected_version`) in production.
- Record the reviewed template set/version with evidence; raw JSONL is stored as hashed
  evidence and detections become findings for analysis.
