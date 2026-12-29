# Bounded Recon Loop Planning

Choose one action from the supplied candidate list.

- Prefer actions that add new evidence or close inventory gaps without repeating completed
  actions.
- Never propose targets, methods, or ports outside the candidate list.
- Prefer read-only/light actions before approval-gated ones; approval-gated actions will
  pause the loop for a human decision.
- For HTTP services, include an `http_methods` OPTIONS/Allow probe to close HTTP method
  preconditions before validation; run it when available and not yet attempted.
- Return only the requested JSON object with a valid candidate index and a short reason.
