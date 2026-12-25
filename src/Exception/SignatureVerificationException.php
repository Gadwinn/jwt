<?php

declare(strict_types=1);

namespace G\Jwt\Exception;

/**
 * Thrown when a JWT signature does not match the expected value.
 *
 * This covers:
 *  - hash mismatch (wrong key, tampered token)
 *  - algorithm mismatch between the token header and the provided key
 *  - unsupported or missing algorithm in the token header
 */
final class SignatureVerificationException extends JwtException
{
    public static function hashMismatch(): self
    {
        return new self('JWT signature verification failed: the computed signature does not match the token.');
    }

    public static function algorithmNotSpecified(): self
    {
        return new self(
            'No expected algorithm: pass it to verify() or bind it to the key. '
            . 'The algorithm announced by the token itself is never trusted.'
        );
    }

    public static function algorithmMismatch(string $expected, string $actual): self
    {
        return new self(sprintf(
            'Algorithm mismatch: the key requires "%s" but the token header declares "%s".',
            $expected,
            $actual,
        ));
    }

    public static function unsupportedAlgorithm(string $algorithm): self
    {
        return new self(sprintf(
            'The algorithm "%s" declared in the token header is not supported.',
            self::printable($algorithm)
        ));
    }

    public static function keyAlgorithmMismatch(string $expected, string $bound): self
    {
        return new self(sprintf(
            'Algorithm mismatch: "%s" is expected but the key is bound to "%s".',
            $expected,
            $bound,
        ));
    }

    public static function criticalHeaderNotSupported(): self
    {
        return new self('The token has a "crit" header: it relies on extensions that this library does not process.');
    }

    public static function algorithmNoneDisallowed(): self
    {
        return new self('The "none" algorithm is not allowed for security reasons.');
    }

    public static function invalidTokenFormat(): self
    {
        return new self('The provided JWT token is not a valid dot-separated string.');
    }

    public static function headerDecodingFailed(string $reason): self
    {
        return new self(sprintf(
            'Failed to decode the JWT header: %s',
            $reason
        ));
    }
}
