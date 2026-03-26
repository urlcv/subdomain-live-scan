<?php

declare(strict_types=1);

namespace URLCV\SubdomainLiveScan\Laravel;

use App\Tools\Contracts\ToolInterface;
use URLCV\SubdomainLiveScan\ExecutablePath;
use URLCV\SubdomainLiveScan\SubdomainScanner;

class SubdomainLiveScanTool implements ToolInterface
{
    public function slug(): string
    {
        return 'subdomain-live-scan';
    }

    public function name(): string
    {
        return 'Subdomain peek';
    }

    public function summary(): string
    {
        return 'Curious what hangs off a domain? We list subdomains and see which ones answer on the web.';
    }

    public function descriptionMd(): ?string
    {
        return <<<'MD'
## Subdomain peek

Type a **root domain** (like `example.com`). Behind the scenes we use [subfinder](https://github.com/projectdiscovery/subfinder) to fish up subdomains, then [httpx](https://github.com/projectdiscovery/httpx) to poke them and grab status codes, page titles, and the odd server hint.

**Heads up:** runs are **async** — grab a coffee on big domains; the result page updates when it is done.

We cap how many names we collect per go so nobody’s afternoon disappears into a mega-corp DNS rabbit hole. Anything that does not answer the poke shows up as “quiet” (could be offline, shy, or just not HTTP-friendly).

**Fair use:** the host app applies per-IP rate limits and a daily cap on runs. Internal-style zones (e.g. `.local`, `.internal`) are blocked; by default, domains that resolve only to private IPs are rejected.

Please only point this at things you are happy to prod.

*(Server needs `subfinder` and `httpx` installed — see the package README for env knobs.)*
MD;
    }

    public function categories(): array
    {
        return ['productivity'];
    }

    public function tags(): array
    {
        return ['subdomain', 'dns', 'web', 'curiosity', 'httpx'];
    }

    public function inputSchema(): array
    {
        return [
            'domain' => [
                'type' => 'string',
                'label' => 'Domain',
                'placeholder' => 'example.com',
                'required' => true,
                'max_length' => 253,
                'help' => 'Root domain only — e.g. your site or a demo, not a full URL.',
            ],
        ];
    }

    public function run(array $input): array
    {
        $domain = trim((string) ($input['domain'] ?? ''));

        $subfinder = ExecutablePath::resolve(env('SUBFINDER_BINARY'), 'subfinder');
        $httpx = ExecutablePath::resolve(env('HTTPX_BINARY'), 'httpx');
        $maxHosts = (int) env('SUBDOMAIN_SCAN_MAX_HOSTS', 400);
        if ($maxHosts < 1) {
            $maxHosts = 400;
        }
        $maxHosts = min($maxHosts, 5000);

        $subfinderTimeout = (int) env('SUBDOMAIN_SUBFINDER_TIMEOUT', 120);
        if ($subfinderTimeout < 15) {
            $subfinderTimeout = 15;
        }
        $subfinderTimeout = min($subfinderTimeout, 600);

        return (new SubdomainScanner($subfinder, $httpx, $maxHosts, $subfinderTimeout))->scan($domain);
    }

    public function mode(): string
    {
        return 'async';
    }

    public function isAsync(): bool
    {
        return true;
    }

    public function isPublic(): bool
    {
        return true;
    }

    public function frontendView(): ?string
    {
        return null;
    }

    public function rateLimitPerMinute(): int
    {
        $n = (int) env('SUBDOMAIN_SCAN_RATE_LIMIT_PER_MIN', 3);

        return max(1, min($n, 30));
    }

    public function cacheTtlSeconds(): int
    {
        return 0;
    }

    public function sortWeight(): int
    {
        return 88;
    }
}
