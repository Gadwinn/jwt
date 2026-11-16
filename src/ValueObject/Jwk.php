<?php

declare(strict_types=1);

namespace G\Jwt\ValueObject;

use G\Jwt\Enum\Algorithm;
use G\Jwt\Enum\KeyType;
use G\Jwt\Exception\KeyException;

/**
 * Immutable representation of a single JSON Web Key (JWK) as defined in RFC 7517.
 *
 * Provides typed access to the standard JWK fields. The value object performs
 * no cryptographic validation — it is a typed envelope consumed by the
 * JWK-to-PEM converter.
 */
readonly class Jwk
{
    public const USE_SIGNATURES = 'sig';

    /**
     * @param KeyType $keyType The "kty" (key type) parameter.
     * @param string $use The "use" parameter (typically "sig" or "enc").
     * @param Algorithm|null $algorithm The "alg" parameter, if present.
     * @param string|null $keyId The "kid" (key ID) parameter, if present.
     * @param array<string, string> $components The key-specific components
     *   (e.g. "n" and "e" for RSA, "x" for OKP, "crv" for OKP, etc.).
     */
    public function __construct(
        public KeyType $keyType,
        public string $use,
        public ?Algorithm $algorithm,
        public ?string $keyId,
        public array $components,
    ) {
    }

    /**
     * Create a Jwk instance from a raw JWK array (typically from a JWKS endpoint).
     *
     * @param array<string, mixed> $data The raw JWK associative array.
     * @return self
     *
     * @throws \G\Jwt\Exception\KeyException When required fields are missing or invalid.
     */
    public static function fromArray(array $data): self
    {
        $kty = isset($data['kty']) && is_string($data['kty']) ? $data['kty'] : '';
        $use = isset($data['use']) && is_string($data['use']) ? $data['use'] : self::USE_SIGNATURES;
        $alg = isset($data['alg']) && is_string($data['alg']) ? $data['alg'] : null;
        $kid = isset($data['kid']) && is_string($data['kid']) ? $data['kid'] : null;

        $keyType = KeyType::tryFrom($kty);
        if ($keyType === null) {
            throw KeyException::unsupportedKeyType($kty);
        }

        return new self(
            keyType: $keyType,
            use: $use,
            algorithm: $alg !== null ? Algorithm::tryFromString($alg) : null,
            keyId: $kid,
            components: self::extractComponents($data),
        );
    }

    /**
     * Whether this key is intended for signature operations.
     */
    public function isForSigning(): bool
    {
        return $this->use === self::USE_SIGNATURES;
    }

    /**
     * Whether this key has a matching key ID.
     */
    public function matchesKeyId(string $kid): bool
    {
        return $this->keyId === $kid;
    }

    /**
     * Get a specific component value, with an optional default.
     */
    public function getComponent(string $name, ?string $default = null): ?string
    {
        return $this->components[$name] ?? $default;
    }

    /**
     * Extract key-specific components from the raw JWK array,
     * excluding standard metadata fields.
     *
     * @param array<string, mixed> $data
     * @return array<string, string>
     */
    private static function extractComponents(array $data): array
    {
        /** @var list<string> $meta */
        static $meta = ['kty', 'use', 'alg', 'kid'];

        $components = [];
        foreach ($data as $key => $value) {
            if (!in_array($key, $meta, true) && is_string($value)) {
                $components[$key] = $value;
            }
        }

        return $components;
    }
}
