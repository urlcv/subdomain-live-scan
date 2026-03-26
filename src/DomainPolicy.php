<?php

declare(strict_types=1);

namespace URLCV\SubdomainLiveScan;

/**
 * Extra validation to reduce abuse: internal-looking zones and optional DNS checks.
 */
final class DomainPolicy
{
    /** Suffixes commonly used for LAN / lab / onion — not appropriate for this public tool. */
    private const BLOCKED_SUFFIXES = [
        '.local',
        '.localhost',
        '.lan',
        '.internal',
        '.corp',
        '.home',
        '.localdomain',
        '.intra',
        '.intranet',
        '.onion',
        '.test',
        '.invalid',
    ];

    /**
     * @throws \InvalidArgumentException
     */
    public static function assertNotBlockedZone(string $domain): void
    {
        foreach (self::BLOCKED_SUFFIXES as $suffix) {
            if (str_ends_with($domain, $suffix)) {
                throw new \InvalidArgumentException('This type of domain is not allowed here.');
            }
        }

        $afterLastDot = strrchr($domain, '.');
        if ($afterLastDot !== false) {
            $tld = substr($afterLastDot, 1);
            if (in_array($tld, ['local', 'test', 'invalid', 'localhost'], true)) {
                throw new \InvalidArgumentException('This type of domain is not allowed here.');
            }
        }
    }

    /**
     * If DNS returns only private/reserved addresses, reject. If lookup fails or returns nothing, allow (fail open).
     *
     * @throws \InvalidArgumentException
     */
    public static function assertResolvableIsNotOnlyPrivate(string $domain, bool $enabled): void
    {
        if (! $enabled) {
            return;
        }

        $ips = [];
        $a = @dns_get_record($domain, DNS_A);
        if (is_array($a)) {
            foreach ($a as $row) {
                if (! empty($row['ip'])) {
                    $ips[] = $row['ip'];
                }
            }
        }

        $aaaa = @dns_get_record($domain, DNS_AAAA);
        if (is_array($aaaa)) {
            foreach ($aaaa as $row) {
                if (! empty($row['ipv6'])) {
                    $ips[] = $row['ipv6'];
                }
            }
        }

        if ($ips === []) {
            return;
        }

        foreach ($ips as $ip) {
            if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) !== false) {
                return;
            }
        }

        throw new \InvalidArgumentException('This domain only resolves to private or reserved addresses; not allowed.');
    }
}
