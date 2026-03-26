# subdomain-live-scan

Small “fun tool” for URLCV: list subdomains with [subfinder](https://github.com/projectdiscovery/subfinder), then see which answer on the web with [httpx](https://github.com/projectdiscovery/httpx).

## Live tool

- **URL:** [https://urlcv.com/tools/subdomain-live-scan](https://urlcv.com/tools/subdomain-live-scan)
- **Platform:** [https://urlcv.com](https://urlcv.com)

## Server requirements

Install `subfinder` and `httpx` on the application host (on `PATH`). Optional overrides:

- `SUBFINDER_BINARY` — full path if not on `PATH`
- `HTTPX_BINARY` — full path if not on `PATH`
- `SUBDOMAIN_SCAN_MAX_HOSTS` — max unique hostnames per run (default `400`, hard cap `5000`)
- `SUBDOMAIN_SUBFINDER_TIMEOUT` — seconds before subfinder is killed (default `120`, max `600`)
- `SUBDOMAIN_SCAN_RATE_LIMIT_PER_MIN` — per-IP per-minute submissions (default `3`, max `30`)
- `SUBDOMAIN_SCAN_BLOCK_PRIVATE_IP` — if `true` (default), reject domains whose DNS **only** resolves to private/reserved IPs

The **host application** can set a rolling 24h cap per IP in `config/tools.php` (`TOOLS_SUBDOMAIN_SCAN_PER_DAY`, default `12`).

The queue worker must allow long-running jobs (this package expects the app’s `RunToolJob` timeout to cover multi-minute scans).

## Security

- **No shell** — Commands use `Symfony\Component\Process\Process` with an **argument array** (`argv`), not `sh -c` or string interpolation, so classic shell injection does not apply to the domain or flags.
- **Domain input** — Normalised and validated to a strict ASCII hostname pattern before use; invalid input is rejected.
- **Binary paths** — Env-provided paths are checked for characters that are never needed in a real executable path but are risky if a path were ever misused (e.g. newlines, semicolons, pipes, dollar signs, backticks).
- **Output** — httpx JSON is parsed with `json_decode`; values are treated as data for display, not executed.
- **Zones** — Obvious internal-style suffixes (e.g. `.local`, `.internal`, `.onion`) are rejected.
- **DNS** — Optional check (default on): if DNS returns addresses and **all** are private/reserved, the run is rejected. If DNS returns nothing, the run proceeds (subfinder may still resolve differently).

Hostnames written to the temp list file are only those that pass the package hostname filter (subfinder output lines are validated the same way).

## Licence

MIT
