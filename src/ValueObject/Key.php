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
 *  - RSA:       $material = PEM public key, $private = optional PEM private key.
 *  - EdDSA:     $material = raw 32-byte public key, $private = optional raw 64-byte secret key.
 *
 * The value object performs no cryptographic validation — it is a typed
 * envelope that callers pass to Signer / Verifier implementations.
 */
readonly class Key
{
    /**
     * @param string $material The key material:
     *   - For symmetric algorithms: the raw secret, at least as long as the hash
     *     (32 bytes for HS256, 48 for HS384, 64 for HS512).
     *   - For RSA: the PEM-encoded public key; for EdDSA: the raw public key.
     * @param string|null $private The private key, in the same format (asymmetric only).
     * @param Algorithm|null $algorithm Optional hint about which algorithm this key is intended for.
     */
    public function __construct(
        #[\SensitiveParameter] public string $material,
        #[\SensitiveParameter] public ?string $private = null,
        public ?Algorithm $algorithm = null,
    ) {
    }

    /**
     * Keeps the key out of var_dump(), print_r() and error pages.
     *
     * @return array<string, mixed>
     */
    public function __debugInfo(): array
    {
        return [
            'material' => '***',
            'private' => $this->private === null ? null : '***',
            'algorithm' => $this->algorithm,
        ];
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
