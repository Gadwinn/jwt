<?php

declare(strict_types=1);

namespace G\Jwt\Enum;

/**
 * Supported JWT algorithms.
 *
 * Each case represents a JWT "alg" header value as defined in RFC 7518.
 * The enum provides helpers to query algorithm properties (type, asymmetry, hash)
 * and maps each algorithm to the underlying PHP hashing / signing mechanism.
 */
enum Algorithm: string
{
    /** HMAC using SHA-256 */
    case HS256 = 'HS256';

    /** HMAC using SHA-384 */
    case HS384 = 'HS384';

    /** HMAC using SHA-512 */
    case HS512 = 'HS512';

    /** RSASSA-PKCS1-v1_5 using SHA-256 */
    case RS256 = 'RS256';

    /** RSASSA-PKCS1-v1_5 using SHA-384 */
    case RS384 = 'RS384';

    /** RSASSA-PKCS1-v1_5 using SHA-512 */
    case RS512 = 'RS512';

    /** RSASSA-PSS using SHA-256 and MGF1 with SHA-256 — reserved for v2 */
    case PS256 = 'PS256';

    /** RSASSA-PSS using SHA-384 and MGF1 with SHA-384 — reserved for v2 */
    case PS384 = 'PS384';

    /** RSASSA-PSS using SHA-512 and MGF1 with SHA-512 — reserved for v2 */
    case PS512 = 'PS512';

    /** ECDSA using P-256 and SHA-256 — reserved for v2 */
    case ES256 = 'ES256';

    /** ECDSA using P-384 and SHA-384 — reserved for v2 */
    case ES384 = 'ES384';

    /** ECDSA using P-521 and SHA-512 — reserved for v2 */
    case ES512 = 'ES512';

    /** EdDSA signature algorithms (Ed25519) */
    case EdDSA = 'EdDSA';

    /** Unsigned token — rejected by verifier for security reasons */
    case NONE = 'none';

    // ──── Public helpers ────────────────────────────────────────────

    /**
     * Return the cryptographic algorithm family.
     */
    public function getType(): AlgorithmType
    {
        return match ($this) {
            self::HS256, self::HS384, self::HS512 => AlgorithmType::HMAC,
            self::RS256, self::RS384, self::RS512 => AlgorithmType::RSA,
            self::PS256, self::PS384, self::PS512 => AlgorithmType::RSA_PSS,
            self::ES256, self::ES384, self::ES512 => AlgorithmType::ECDSA,
            self::EdDSA => AlgorithmType::EdDSA,
            self::NONE => AlgorithmType::NONE,
        };
    }

    /**
     * Whether the algorithm uses asymmetric (public / private) keys.
     *
     * Note that "none" is neither symmetric nor asymmetric — it uses no key.
     */
    public function isAsymmetric(): bool
    {
        return match ($this->getType()) {
            AlgorithmType::RSA, AlgorithmType::RSA_PSS, AlgorithmType::ECDSA, AlgorithmType::EdDSA => true,
            default => false,
        };
    }

    /**
     * Whether the algorithm uses a single shared secret (HMAC).
     */
    public function isSymmetric(): bool
    {
        return $this->getType() === AlgorithmType::HMAC;
    }

    /**
     * Return the PHP hash algorithm name (e.g. "sha256") used by this algorithm.
     *
     * Returns null for algorithms that do not map to a simple hash function
     * (EdDSA, NONE).
     */
    public function getHashAlgorithm(): ?string
    {
        return match ($this) {
            self::HS256, self::RS256, self::PS256, self::ES256 => 'sha256',
            self::HS384, self::RS384, self::PS384, self::ES384 => 'sha384',
            self::HS512, self::RS512, self::PS512, self::ES512 => 'sha512',
            default => null,
        };
    }

    /**
     * Return the OpenSSL signature algorithm constant for RSA-based algorithms.
     *
     * Returns null for non-RSA algorithms.
     */
    public function getOpenSSLAlgorithm(): ?int
    {
        return match ($this) {
            self::RS256, self::PS256 => OPENSSL_ALGO_SHA256,
            self::RS384, self::PS384 => OPENSSL_ALGO_SHA384,
            self::RS512, self::PS512 => OPENSSL_ALGO_SHA512,
            default => null,
        };
    }

    /**
     * Whether this algorithm is fully implemented in the current version.
     */
    public function isImplemented(): bool
    {
        return match ($this) {
            self::HS256, self::HS384, self::HS512, self::RS256, self::RS384, self::RS512, self::EdDSA => true,
            default => false,
        };
    }

    /**
     * Resolve an "alg" string to an Algorithm case.
     *
     * Returns null when the string does not match any known algorithm.
     */
    public static function tryFromString(string $alg): ?self
    {
        return self::tryFrom($alg);
    }
}
