<?php

declare(strict_types=1);

namespace G\Jwt\Exception;

/**
 * Thrown when a standard JWT claim validation fails.
 *
 * Covers the registered claims defined in RFC 7519 § 4.1:
 * exp, nbf, iat, iss, aud, sub, jti.
 */
final class ClaimValidationException extends JwtException
{
    public static function tokenExpired(int|float $expiresAt, int $now): self
    {
        return new self(sprintf(
            'The token has expired. Expiration time (%s) is not later than the current time (%d).',
            $expiresAt,
            $now,
        ));
    }

    public static function tokenNotYetValid(int|float $notBefore, int $now): self
    {
        return new self(sprintf(
            'The token is not yet valid. "nbf" claim (%s) is later than the current time (%d).',
            $notBefore,
            $now,
        ));
    }

    public static function issuerMismatch(string $expected, string $actual): self
    {
        return new self(sprintf(
            'Issuer mismatch: expected "%s", got "%s".',
            $expected,
            self::printable($actual),
        ));
    }

    public static function audienceMissing(string $expected): self
    {
        return new self(sprintf(
            'Audience claim ("aud") is missing from the token. Expected "%s".',
            $expected
        ));
    }

    public static function audienceMismatch(string $expected): self
    {
        return new self(sprintf(
            'Audience mismatch: expected "%s" but none of the token audiences match.',
            $expected,
        ));
    }

    public static function subjectMissing(): self
    {
        return new self('Subject claim ("sub") is required but missing from the token.');
    }

    public static function subjectMismatch(string $expected, string $actual): self
    {
        return new self(sprintf(
            'Subject mismatch: expected "%s", got "%s".',
            $expected,
            self::printable($actual),
        ));
    }

    public static function jwtIdMissing(): self
    {
        return new self('JWT ID claim ("jti") is required but missing from the token.');
    }

    public static function jwtIdMismatch(string $expected, string $actual): self
    {
        return new self(sprintf(
            'JWT ID mismatch: expected "%s", got "%s".',
            $expected,
            self::printable($actual),
        ));
    }

    public static function issuedAtInFuture(int|float $issuedAt, int $now): self
    {
        return new self(sprintf(
            'The "iat" claim (%s) is in the future compared to the current time (%d).',
            $issuedAt,
            $now,
        ));
    }

    public static function invalidDate(string $claim): self
    {
        return new self(sprintf('The "%s" claim must be a number of seconds.', $claim));
    }

    public static function missingClaim(string $claim): self
    {
        return new self(sprintf(
            'Required claim "%s" is missing from the token payload.',
            $claim
        ));
    }
}
