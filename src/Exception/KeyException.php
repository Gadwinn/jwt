<?php

declare(strict_types=1);

namespace G\Jwt\Exception;

/**
 * Thrown when a cryptographic key is invalid, malformed, or missing.
 *
 * Covers:
 *  - invalid PEM formatting
 *  - unsupported key types
 *  - missing key components (modulus, exponent, x-coordinate, etc.)
 *  - wrong key type for the required algorithm
 */
final class KeyException extends JwtException
{
    public static function invalidPem(string $reason): self
    {
        return new self(sprintf(
            'Invalid PEM key: %s',
            $reason
        ));
    }

    public static function invalidSecret(string $reason): self
    {
        return new self(sprintf(
            'Invalid HMAC secret: %s',
            $reason
        ));
    }

    public static function unsupportedKeyType(string $keyType): self
    {
        return new self(sprintf(
            'Unsupported JWK key type "%s".',
            self::printable($keyType)
        ));
    }

    public static function unsupportedAlgorithm(string $algorithm): self
    {
        return new self(sprintf(
            'Unsupported JWK algorithm "%s".',
            self::printable($algorithm)
        ));
    }

    public static function invalidLength(string $component, int $expected, int $actual): self
    {
        return new self(sprintf(
            'The %s must be %d raw bytes long (not PEM), %d given.',
            $component,
            $expected,
            $actual,
        ));
    }

    public static function missingComponent(string $component, string $keyType): self
    {
        return new self(sprintf(
            'Missing required JWK component "%s" for key type "%s".',
            $component,
            $keyType,
        ));
    }

    public static function invalidBase64(string $component): self
    {
        return new self(sprintf(
            'The JWK component "%s" is not valid Base64url.',
            $component
        ));
    }

    public static function keyTypeMismatch(string $expected, string $actual): self
    {
        return new self(sprintf(
            'Key type mismatch: algorithm requires "%s" but a "%s" key was provided.',
            $expected,
            $actual,
        ));
    }

    public static function privateKeyMissing(): self
    {
        return new self('A private key is required for this operation but none was provided.');
    }

    public static function invalidKeySet(string $reason): self
    {
        return new self(sprintf(
            'Invalid JWK Set: %s',
            $reason
        ));
    }

    public static function keyNotFound(?string $kid): self
    {
        return new self($kid === null
            ? 'No usable signing key was found in the JWK Set.'
            : sprintf('No key matching "kid" = "%s" was found in the JWK Set.', self::printable($kid)));
    }
}
