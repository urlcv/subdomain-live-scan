<?php

declare(strict_types=1);

namespace URLCV\SubdomainLiveScan;

use Symfony\Component\Process\Exception\ProcessTimedOutException;
use Symfony\Component\Process\Process;

/**
 * Runs ProjectDiscovery subfinder then httpx (must be installed on the server).
 */
final class SubdomainScanner
{
    public function __construct(
        private readonly string $subfinderBinary,
        private readonly string $httpxBinary,
        private readonly int $maxHosts = 400,
        private readonly int $subfinderTimeoutSeconds = 120,
    ) {}

    /**
     * @return array<string, mixed>
     */
    public function scan(string $rawDomain): array
    {
        $domain = $this->normalizeAndValidateDomain($rawDomain);
        DomainPolicy::assertNotBlockedZone($domain);
        DomainPolicy::assertResolvableIsNotOnlyPrivate($domain, self::envBoolTrueByDefault('SUBDOMAIN_SCAN_BLOCK_PRIVATE_IP'));

        if (! is_executable($this->subfinderBinary)) {
            throw new \RuntimeException(
                'Subfinder is not available. Install it on your PATH or set SUBFINDER_BINARY to the full path.'
            );
        }

        if (! is_executable($this->httpxBinary)) {
            throw new \RuntimeException(
                'httpx is not available. Install it on your PATH or set HTTPX_BINARY to the full path.'
            );
        }

        [$hosts, $enumerationCapped] = $this->collectSubfinderHosts($domain);

        $hostList = array_keys($hosts);
        sort($hostList);

        $discoveredTotal = count($hostList);

        $tmp = tempnam(sys_get_temp_dir(), 'urlcv-sdl-');
        if ($tmp === false) {
            throw new \RuntimeException('Could not create a temporary file for httpx.');
        }

        try {
            file_put_contents($tmp, implode("\n", $hostList)."\n");

            $httpx = new Process([
                $this->httpxBinary,
                '-l',
                $tmp,
                '-silent',
                '-json',
                '-timeout',
                '10',
                '-retries',
                '0',
                '-threads',
                '35',
            ]);
            $httpx->setTimeout(300);
            $httpx->run();

            $httpxErr = trim($httpx->getErrorOutput());
            if (! $httpx->isSuccessful()) {
                throw new \RuntimeException(
                    'httpx failed'.($httpxErr !== '' ? ': '.$httpxErr : ' (exit '.$httpx->getExitCode().')')
                );
            }

            $liveRows = [];
            $liveHosts = [];
            $outLines = preg_split('/\r\n|\r|\n/', trim($httpx->getOutput())) ?: [];
            foreach ($outLines as $line) {
                $line = trim($line);
                if ($line === '') {
                    continue;
                }
                $row = json_decode($line, true);
                if (! is_array($row)) {
                    continue;
                }
                $url = (string) ($row['url'] ?? '');
                $host = $url !== '' ? parse_url($url, PHP_URL_HOST) : null;
                if (! is_string($host) || $host === '') {
                    continue;
                }
                $host = strtolower($host);
                $liveHosts[$host] = true;
                $liveRows[] = [
                    'host' => $host,
                    'url' => $url,
                    'status_code' => isset($row['status_code']) ? (int) $row['status_code'] : null,
                    'title' => isset($row['title']) ? (string) $row['title'] : null,
                    'server' => isset($row['webserver']) ? (string) $row['webserver'] : (isset($row['server']) ? (string) $row['server'] : null),
                    'content_type' => isset($row['content_type']) ? (string) $row['content_type'] : null,
                ];
            }

            usort($liveRows, function (array $a, array $b): int {
                $sa = $a['status_code'] ?? 999;
                $sb = $b['status_code'] ?? 999;
                if ($sa !== $sb) {
                    return $sa <=> $sb;
                }

                return strcmp($a['host'] ?? '', $b['host'] ?? '');
            });

            $notLive = [];
            foreach ($hostList as $h) {
                if (! isset($liveHosts[$h])) {
                    $notLive[] = $h;
                }
            }
            sort($notLive);

            return [
                'domain' => $domain,
                'error' => null,
                'discovered_total' => $discoveredTotal,
                'probed_count' => count($hostList),
                'discovered_capped' => $enumerationCapped,
                'capped_to' => $enumerationCapped ? $this->maxHosts : null,
                'enumeration_complete' => ! $enumerationCapped,
                'live' => $liveRows,
                'live_count' => count($liveRows),
                'not_live_hosts' => $notLive,
                'not_live_count' => count($notLive),
            ];
        } finally {
            if (is_file($tmp)) {
                @unlink($tmp);
            }
        }
    }

    /**
     * Streams subfinder stdout and stops as soon as we have {@see maxHosts} unique hostnames,
     * so huge zones (e.g. google.com) do not enumerate indefinitely.
     *
     * @return array{0: array<string, true>, 1: bool} Host map (hostname => true), whether the cap was hit
     */
    private function collectSubfinderHosts(string $domain): array
    {
        $process = new Process([$this->subfinderBinary, '-d', $domain, '-silent', '-nc']);
        $process->setTimeout($this->subfinderTimeoutSeconds);

        $hosts = [$domain => true];
        $cappedEarly = false;
        $buffer = '';

        $process->start();

        while (true) {
            try {
                $process->checkTimeout();
            } catch (ProcessTimedOutException) {
                if ($process->isRunning()) {
                    $process->stop(10);
                }
                $process->wait();

                throw new \RuntimeException(
                    'subfinder timed out after '.$this->subfinderTimeoutSeconds.'s. Try a smaller domain or raise SUBDOMAIN_SUBFINDER_TIMEOUT.'
                );
            }

            $buffer .= $process->getIncrementalOutput();
            $process->getIncrementalErrorOutput();

            while (($pos = strpos($buffer, "\n")) !== false) {
                $line = substr($buffer, 0, $pos);
                $buffer = substr($buffer, $pos + 1);
                $this->addSubfinderLine($line, $hosts);
                if (count($hosts) >= $this->maxHosts) {
                    $cappedEarly = true;
                    break 2;
                }
            }

            if (! $process->isRunning()) {
                break;
            }

            usleep(5000);
        }

        if ($cappedEarly && $process->isRunning()) {
            $process->stop(10);
        }

        $process->wait();

        if ($buffer !== '') {
            $this->addSubfinderLine($buffer, $hosts);
        }

        if (! $cappedEarly) {
            $stderrSf = trim($process->getErrorOutput());
            if (! $process->isSuccessful()) {
                throw new \RuntimeException(
                    'subfinder failed'.($stderrSf !== '' ? ': '.$stderrSf : ' (exit '.$process->getExitCode().')')
                );
            }
        }

        return [$hosts, $cappedEarly];
    }

    /**
     * @param  array<string, true>  $hosts
     */
    private function addSubfinderLine(string $line, array &$hosts): void
    {
        $line = strtolower(trim($line));
        if ($line === '' || str_contains($line, ' ') || str_contains($line, '*')) {
            return;
        }
        if (! $this->looksLikeHostname($line)) {
            return;
        }
        if (isset($hosts[$line])) {
            return;
        }
        if (count($hosts) >= $this->maxHosts) {
            return;
        }
        $hosts[$line] = true;
    }

    private function normalizeAndValidateDomain(string $raw): string
    {
        $raw = trim($raw);
        $raw = preg_replace('#^https?://#i', '', $raw) ?? '';
        $raw = preg_replace('#/.*$#', '', $raw) ?? '';
        $raw = rtrim($raw, '.');
        $raw = strtolower($raw);

        if ($raw === '' || strlen($raw) > 253) {
            throw new \InvalidArgumentException('Please enter a valid domain name.');
        }

        if (filter_var($raw, FILTER_VALIDATE_DOMAIN, FILTER_FLAG_HOSTNAME) === false) {
            throw new \InvalidArgumentException('Please enter a valid domain name.');
        }

        // Strict ASCII hostname (labels + dots only) — argv-safe and blocks odd filter_var edge cases
        if (! preg_match('/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/', $raw)) {
            throw new \InvalidArgumentException('Please enter a valid domain name.');
        }

        if (in_array($raw, ['localhost', '127.0.0.1', '0.0.0.0', '169.254.169.254'], true)) {
            throw new \InvalidArgumentException('This host is not allowed.');
        }

        return $raw;
    }

    private function looksLikeHostname(string $line): bool
    {
        if (strlen($line) > 253) {
            return false;
        }

        return (bool) preg_match('/^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i', $line);
    }

    private static function envBoolTrueByDefault(string $key): bool
    {
        $v = env($key);
        if ($v === null) {
            return true;
        }
        if (is_bool($v)) {
            return $v;
        }

        return filter_var($v, FILTER_VALIDATE_BOOLEAN);
    }
}
