# Safe Wordlists

Broski's `ffuf` adapter only uses the wordlist configured at `tools.ffuf_wordlist`
(default `wordlists/common.txt`). API/agent parameters cannot supply arbitrary wordlists
or paths.

Keep wordlists small and read-only; review entries before adding them. Wordlist content
is passed via fixed `-w <resolved path>` and discovery results are filtered to the target
host/port and captured as hashed evidence.
