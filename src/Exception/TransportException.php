<?php

declare(strict_types=1);

namespace G\Jwt\Exception;

use function sprintf;

/**
 * Thrown on transport-level failures while fetching a remote resource (JWKS).
 *
 * Covers DNS, connection, TLS and timeout errors, as well as unexpected HTTP
 * status codes from a JWKS endpoint.
 */
final class TransportException extends JwtException
{
    public static function requestFailed(string $url, string $reason): self
    {
        return new self(sprintf(
            'HTTP request to "%s" failed: %s',
            $url,
            $reason,
        ));
    }

    public static function unexpectedStatus(string $url, int $statusCode): self
    {
        return new self(sprintf(
            'HTTP request to "%s" returned an unexpected status code %d.',
            $url,
            $statusCode,
        ));
    }
}
