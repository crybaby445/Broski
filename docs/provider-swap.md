# Provider Swap and Cost Controls

Broski uses a provider-agnostic interface (`agents/providers/`). Nothing in the domain,
agents, or API needs to change when swapping providers; change configuration (YAML or
environment variables) and restart.

## Default: DeepSeek (OpenAI-compatible)

```bash
export DEEPSEEK_API_KEY="sk-..."
# defaults in config/default.yaml:
# llm.provider: deepseek
# llm.model: deepseek-chat
# llm.base_url: https://api.deepseek.com/v1
```

## Supported providers

| `llm.provider` | Implementation | Other config | Notes |
|---|---|---|---|
| `deepseek` | OpenAI-compatible HTTP | `model`, `base_url`, `api_key_env` (`DEEPSEEK_API_KEY`) | Default; requires API key |
| `litellm` | OpenAI-compatible HTTP | `model`, `base_url` (default `http://localhost:4000/v1`), `api_key_env` (`LITELLM_API_KEY`) | Key optional for local gateways |
| `claude` / `anthropic` | Anthropic SDK (optional extra) | `model`, `api_key_env` (`ANTHROPIC_API_KEY`) | Install with `uv sync --extra anthropic` |
| `codex` | CLI bridge | `command` (default `["codex", "exec"]`), `model` label | Prompt sent via stdin |
| `opencode` | CLI bridge | `command` (default `["opencode", "run"]`), `model` label | Prompt sent via stdin |

Example `config/local.yaml` for LiteLLM:

```yaml
llm:
  provider: litellm
  model: my-model
  base_url: http://localhost:4000/v1
  api_key_env: LITELLM_API_KEY
```

Example environment overrides:

```bash
export BROSKI_LLM__PROVIDER=claude
export BROSKI_LLM__MODEL=claude-sonnet-4-20250514
export ANTHROPIC_API_KEY="..."
```

For CLI bridges, custom command lines can be supplied in `config/local.yaml`:

```yaml
llm:
  provider: codex
  model: codex-model
  command: ["codex", "exec"]
```

CLI bridge commands run with fixed argv and send the prompt on stdin; no shell is used.
Displayed/recorded model labels are informational for CLI providers.

## Cost controls

All agents receive a per-analysis budget wrapper (`BudgetedProvider`):

- `llm.max_calls_per_analysis` (default `8`)
- `llm.max_total_tokens_per_analysis` (default `20000`)
- `llm.max_tokens` per request (default `4096`)
- `llm.timeout_seconds` (default `30`)

Environment overrides: `BROSKI_LLM__MAX_CALLS_PER_ANALYSIS`,
`BROSKI_LLM__MAX_TOTAL_TOKENS_PER_ANALYSIS`, `BROSKI_LLM__MAX_TOKENS`,
`BROSKI_LLM__TIMEOUT_SECONDS`.

When a budget is exceeded, the agent call fails closed, deterministic analysis/risk
scoring continues, the analysis summary reports `partial` with `llm_errors`, and
`llm_calls` / `llm_total_tokens` are recorded in the summary and per-agent
`AgentRun.usage`. Token usage is visible at `GET /api/projects/{id}/agent-runs`.

Inspect the effective (non-secret) configuration at `GET /api/config/llm`. API keys are
read only from environment variables and never returned; only `api_key_present` is shown.

## Failure behavior

- Missing key or provider error: agents fall back deterministically and mark their run
  `partial` with the error; findings, validation statuses, risk scores, and reports still
  work.
- Invalid provider name: `LLMConfigurationError` at provider construction.
- No API keys or prompt bodies are written to logs; only summaries, token counts, and
  error messages are stored/audited.
