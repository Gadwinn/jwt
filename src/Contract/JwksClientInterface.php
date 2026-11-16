<?php

declare(strict_types=1);

namespace G\Jwt\Contract;

use G\Jwt\ValueObject\Jwks;
use G\Jwt\ValueObject\Key;
use G\Jwt\ValueObject\Token;

/**
 * Contract for retrieving JSON Web Key Sets and resolving the key for a token.
 *
 * Implementations are expected to fetch the JWKS over HTTP and (optionally)
 * cache it to avoid a network round-trip on every verification.
 */
interface JwksClientInterface
{
    /**
     * Fetch and parse the JWKS published at the given URL.
     *
     * @param string $url The JWKS endpoint (e.g. ".../.well-known/jwks.json").
     *
     * @throws \G\Jwt\Exception\JwtException On transport, decoding or key errors.
     */
    public function fetch(string $url): Jwks;

    /**
     * Resolve the verification {@see Key} for a decoded token.
     *
     * The token's "kid" header selects the key when present; otherwise the sole
     * signing key is used when the set is unambiguous.
     *
     * @param string $url The JWKS endpoint.
     * @param Token $token The decoded token whose signature must be verified.
     *
     * @throws \G\Jwt\Exception\KeyException When no matching key can be resolved.
     * @throws \G\Jwt\Exception\JwtException On transport or decoding failure.
     */
    public function resolveKey(string $url, Token $token): Key;
}
