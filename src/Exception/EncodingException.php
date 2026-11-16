<?php

declare(strict_types=1);

namespace G\Jwt\Exception;

use function sprintf;

/**
 * Thrown when a JWT segment cannot be (de)serialised.
 *
 * Covers the structural encoding concerns of a token — Base64url and JSON —
 * as opposed to cryptographic failures (see {@see SignatureVerificationException})
 * or claim rule violations (see {@see ClaimValidationException}).
 */
final class EncodingException extends JwtException
{
    public static function invalidBase64(string $context): self
    {
        return new self(sprintf(
            'The JWT %s is not valid Base64url.',
            $context,
        ));
    }

    public static function jsonEncodeFailed(string $context, string $reason): self
    {
        return new self(sprintf(
            'Failed to JSON-encode the JWT %s: %s',
            $context,
            $reason,
        ));
    }

    public static function jsonDecodeFailed(string $context, string $reason): self
    {
        return new self(sprintf(
            'Failed to JSON-decode the JWT %s: %s',
            $context,
            $reason,
        ));
    }

    public static function notAnObject(string $context): self
    {
        return new self(sprintf(
            'The JWT %s must decode to a JSON object.',
            $context,
        ));
    }
}
