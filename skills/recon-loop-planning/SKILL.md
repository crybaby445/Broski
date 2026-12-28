# Bounded Recon Loop Planning

Choose one action from the supplied candidate list.

- Prefer actions that add new evidence or close inventory gaps without repeating completed
  actions.
- Never propose targets, methods, or ports outside the candidate list.
- Prefer read-only/light actions before approval-gated ones; approval-gated actions will
  pause the loop for a human decision.
- Return only the requested JSON object with a valid candidate index and a short reason.
