<?php

declare(strict_types=1);

namespace G\Jwt\Enum;

/**
 * JWK key type ("kty") values as defined in RFC 7517.
 *
 * Determines the cryptographic family of a JSON Web Key.
 */
enum KeyType: string
{
    /** Elliptic Curve (P-256, P-384, P-521) — reserved for v2 */
    case EC = 'EC';

    /** RSA key */
    case RSA = 'RSA';

    /** Octet Key Pair (Ed25519, Ed448, X25519) */
    case OKP = 'OKP';

    /** Octet sequence — symmetric key (HMAC) */
    case OCT = 'oct';

    /**
     * Whether this key type is supported for signature operations in the
     * current version.
     */
    public function isSupportedForSignature(): bool
    {
        return match ($this) {
            self::OCT, self::RSA, self::OKP => true,
            default => false,
        };
    }

    /**
     * Whether the key type represents an asymmetric key pair.
     */
    public function isAsymmetric(): bool
    {
        return match ($this) {
            self::EC, self::RSA, self::OKP => true,
            default => false,
        };
    }
}
