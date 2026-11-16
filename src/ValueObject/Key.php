<?php

declare(strict_types=1);

namespace G\Jwt\ValueObject;

use G\Jwt\Enum\Algorithm;

/**
 * Immutable representation of a cryptographic key.
 *
 * Designed to abstract away the differences between symmetric secrets
 * (HMAC) and asymmetric key pairs (RSA, EdDSA):
 *
 *  - HMAC:      $material = the shared secret string, $private = null.
 *  - RSA/EdDSA: $material = PEM-encoded public key, $private = optional PEM private key.
 *
 * The value object performs no cryptographic validation — it is a typed
 * envelope that callers pass to Signer / Verifier implementations.
 */
readonly class Key
{
    /**
     * @param string $material The key material:
     *   - For symmetric algorithms: the raw secret string.
     *   - For asymmetric algorithms: the PEM-encoded public key.
     * @param string|null $private The PEM-encoded private key (asymmetric only).
     * @param Algorithm|null $algorithm Optional hint about which algorithm this key is intended for.
     */
    public function __construct(
        public string $material,
        public ?string $private = null,
        public ?Algorithm $algorithm = null,
    ) {
    }

    /**
     * Whether this key has a private component (asymmetric key pair).
     */
    public function hasPrivateKey(): bool
    {
        return $this->private !== null;
    }

    /**
     * Whether the key is intended for HMAC (algorithm hint set to a symmetric algo).
     */
    public function isSymmetric(): bool
    {
        return $this->algorithm !== null && $this->algorithm->isSymmetric();
    }
}
