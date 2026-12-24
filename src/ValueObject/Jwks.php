<?php

declare(strict_types=1);

namespace G\Jwt\ValueObject;

use G\Jwt\Exception\KeyException;

/**
 * Immutable container for a JWK Set (JWKS) as defined in RFC 7517 § 5.
 *
 * A JWKS is a JSON object containing an array of JWK objects under the "keys"
 * key. This value object holds the parsed Jwk instances and provides lookup
 * by key ID ("kid").
 */
readonly class Jwks
{
    /**
     * @param list<Jwk> $keys The set of JWK keys.
     */
    public function __construct(
        public array $keys,
    ) {
    }

    /**
     * Create a Jwks from a raw JWKS array (typically fetched from an OIDC endpoint).
     *
     * Keys of an unknown type or algorithm are ignored (RFC 7517 §5): an issuer adding a new
     * kind of key must not break the verification with the others.
     *
     * @param array<string, mixed> $data The raw JWKS associative array.
     * @return self
     *
     * @throws \G\Jwt\Exception\KeyException When the "keys" array is missing or invalid.
     */
    public static function fromArray(array $data): self
    {
        if (! isset($data['keys'])) {
            throw KeyException::invalidKeySet('the "keys" member is missing.');
        }

        if (!is_array($data['keys'])) {
            throw KeyException::invalidKeySet('the "keys" member must be an array.');
        }

        $keys = [];
        foreach ($data['keys'] as $rawJwk) {
            if (!is_array($rawJwk)) {
                throw KeyException::invalidKeySet('each entry in "keys" must be a JWK object.');
            }

            /** @var array<string, mixed> $rawJwk */
            try {
                $keys[] = Jwk::fromArray($rawJwk);
            } catch (KeyException) {
                continue;
            }
        }

        return new self($keys);
    }

    /**
     * Find a JWK by its key ID ("kid").
     *
     * Returns null when no key matches the given ID.
     */
    public function findByKeyId(string $kid): ?Jwk
    {
        foreach ($this->keys as $jwk) {
            if ($jwk->matchesKeyId($kid)) {
                return $jwk;
            }
        }

        return null;
    }

    /**
     * Return only keys intended for signing ("use" = "sig", "key_ops" allowing "verify").
     *
     * @return list<Jwk>
     */
    public function getSigningKeys(): array
    {
        return array_values(
            array_filter(
                $this->keys,
                static fn (Jwk $jwk): bool => $jwk->isForSigning(),
            ),
        );
    }

    /**
     * Whether the key set is empty.
     */
    public function isEmpty(): bool
    {
        return $this->keys === [];
    }

    /**
     * Number of keys in the set.
     */
    public function count(): int
    {
        return count($this->keys);
    }
}
