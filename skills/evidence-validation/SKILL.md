# Evidence Validation

Treat evidence rows and their SHA-256 references as authoritative.

- Findings without existing evidence references are `unverified`.
- Rejected evidence or conflicting duplicate records require `needs_review`.
- Existing human validation reviews (recorded with an actor and timestamp) must not be
  overwritten by automated validation.
- Never mark a finding supported unless its referenced evidence exists.
