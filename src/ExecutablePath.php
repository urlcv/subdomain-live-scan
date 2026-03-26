<?php

declare(strict_types=1);

namespace URLCV\SubdomainLiveScan;

use Symfony\Component\Process\ExecutableFinder;

/**
 * Resolves CLI tool paths: honours explicit paths from env, otherwise finds defaults on PATH.
 *
 * Paths are never passed through a shell — Symfony Process uses argv arrays — but we still
 * reject shell metacharacters in env-provided paths so a mis-set .env cannot point at odd values.
 */
final class ExecutablePath
{
    public static function resolve(?string $envValue, string $defaultName): string
    {
        $hint = trim((string) ($envValue ?? ''));
        if ($hint === '') {
            $hint = $defaultName;
        }

        if (self::looksLikeFilesystemPath($hint)) {
            self::assertSafeBinaryPath($hint);

            return $hint;
        }

        self::assertSafeBinaryName($hint);

        $found = (new ExecutableFinder)->find($hint);
        if ($found !== null) {
            self::assertSafeBinaryPath($found);

            return $found;
        }

        return $hint;
    }

    private static function looksLikeFilesystemPath(string $hint): bool
    {
        if (str_contains($hint, '/') || str_contains($hint, '\\')) {
            return true;
        }

        return str_starts_with($hint, '.');
    }

    /** Reject characters that are never needed in a real binary path but are risky if ever concatenated into a shell. */
    private static function assertSafeBinaryPath(string $path): void
    {
        if ($path === '') {
            throw new \InvalidArgumentException('Binary path cannot be empty.');
        }

        foreach (["\0", "\n", "\r", ';', '|', '&', '`', '<', '>', "\t", '$'] as $bad) {
            if (str_contains($path, $bad)) {
                throw new \InvalidArgumentException('Binary path contains invalid characters.');
            }
        }
    }

    /** Bare executable name from PATH (e.g. subfinder) — alphanumeric, dot, underscore, hyphen only. */
    private static function assertSafeBinaryName(string $name): void
    {
        if ($name === '' || strlen($name) > 255) {
            throw new \InvalidArgumentException('Invalid binary name.');
        }

        if (! preg_match('/^[a-zA-Z0-9._-]+$/', $name)) {
            throw new \InvalidArgumentException('Invalid binary name.');
        }
    }
}
