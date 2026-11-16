<?php

declare(strict_types=1);

namespace G\Jwt\ValueObject;

use G\Jwt\Enum\Algorithm;

/**
 * Immutable representation of a decoded (parsed) JWT token.
 *
 * Holds the three dot-separated parts: header, payload, and signature.
 * Provides typed accessors plus convenience helpers for common header claims.
 */
readonly class Token
{
    /**
     * @param array<string, mixed> $header  The decoded JWT header (associative array).
     * @param array<string, mixed> $payload The decoded JWT payload (associative array).
     * @param string $signature The raw (binary) signature, already Base64url-decoded.
     */
    public function __construct(
        public array $header,
        public array $payload,
        public string $signature,
    ) {
    }

    /**
     * Return the algorithm declared in the token header, or null if absent.
     */
    public function getAlgorithm(): ?Algorithm
    {
        if (! isset($this->header['alg']) || ! is_string($this->header['alg'])) {
            return null;
        }

        return Algorithm::tryFromString($this->header['alg']);
    }

    /**
     * Return a single header value, with an optional default.
     */
    public function getHeaderValue(string $key, mixed $default = null): mixed
    {
        return $this->header[$key] ?? $default;
    }

    /**
     * Return a single payload claim value, with an optional default.
     */
    public function getClaim(string $key, mixed $default = null): mixed
    {
        return $this->payload[$key] ?? $default;
    }

    /**
     * Whether the payload contains a given claim key.
     */
    public function hasClaim(string $key): bool
    {
        return array_key_exists($key, $this->payload);
    }

    /**
     * The key ID ("kid") from the header, if present.
     */
    public function getKeyId(): ?string
    {
        return isset($this->header['kid']) && is_string($this->header['kid'])
            ? $this->header['kid']
            : null;
    }

    /**
     * The token type ("typ") from the header, if present.
     */
    public function getType(): ?string
    {
        return isset($this->header['typ']) && is_string($this->header['typ'])
            ? $this->header['typ']
            : null;
    }
}
