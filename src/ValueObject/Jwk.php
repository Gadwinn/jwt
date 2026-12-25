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
    private const OPERATION_VERIFY = 'verify';

    /**
     * @param KeyType $keyType The "kty" (key type) parameter.
     * @param string $use The "use" parameter (typically "sig" or "enc").
     * @param Algorithm|null $algorithm The "alg" parameter, if present.
     * @param string|null $keyId The "kid" (key ID) parameter, if present.
     * @param array<string, string> $components The key-specific components
     *   (e.g. "n" and "e" for RSA, "x" for OKP, "crv" for OKP, etc.).
     * @param list<string>|null $operations The "key_ops" parameter, if present.
     */
    public function __construct(
        public KeyType $keyType,
        public string $use,
        public ?Algorithm $algorithm,
        public ?string $keyId,
        #[\SensitiveParameter] public array $components,
        public ?array $operations = null,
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
    public static function fromArray(#[\SensitiveParameter] array $data): self
    {
        $kty = isset($data['kty']) && is_string($data['kty']) ? $data['kty'] : '';
        $use = isset($data['use']) && is_string($data['use']) ? $data['use'] : self::USE_SIGNATURES;
        $alg = isset($data['alg']) && is_string($data['alg']) ? $data['alg'] : null;
        $kid = isset($data['kid']) && is_string($data['kid']) ? $data['kid'] : null;

        $keyType = KeyType::tryFrom($kty);
        if ($keyType === null) {
            throw KeyException::unsupportedKeyType($kty);
        }

        // Without this, a key reserved to another algorithm (e.g. RSA-OAEP) would become a key
        // without restriction
        $algorithm = $alg !== null ? Algorithm::tryFromString($alg) : null;
        if ($alg !== null && $algorithm === null) {
            throw KeyException::unsupportedAlgorithm($alg);
        }

        $operations = isset($data['key_ops']) && is_array($data['key_ops'])
            ? array_values(array_filter($data['key_ops'], is_string(...)))
            : null;

        return new self(
            keyType: $keyType,
            use: $use,
            algorithm: $algorithm,
            keyId: $kid,
            components: self::extractComponents($data),
            operations: $operations,
        );
    }

    /**
     * Keeps a private or symmetric key out of var_dump(), print_r() and error pages.
     *
     * @return array<string, mixed>
     */
    public function __debugInfo(): array
    {
        return [
            'keyType' => $this->keyType,
            'use' => $this->use,
            'algorithm' => $this->algorithm,
            'keyId' => $this->keyId,
            'components' => array_fill_keys(array_keys($this->components), '***'),
            'operations' => $this->operations,
        ];
    }

    /**
     * Whether this key is intended to verify signatures ("use" and "key_ops").
     */
    public function isForSigning(): bool
    {
        return $this->use === self::USE_SIGNATURES
            && ($this->operations === null || in_array(self::OPERATION_VERIFY, $this->operations, true));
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
