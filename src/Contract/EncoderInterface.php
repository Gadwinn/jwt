<?php

declare(strict_types=1);

namespace G\Jwt\Contract;

use G\Jwt\Enum\Algorithm;
use G\Jwt\ValueObject\Key;

/**
 * Contract for serialising a set of claims into a signed JWT string.
 */
interface EncoderInterface
{
    /**
     * Build, sign and return a compact-serialised JWT.
     *
     * @param array<string, mixed> $payload The registered and private claims.
     * @param Key $key The signing key (secret for HMAC, private key for asymmetric algorithms).
     * @param Algorithm $algorithm The algorithm to sign with.
     * @param array<string, mixed> $header Additional header parameters merged over the defaults ("alg", "typ").
     * @return string The "<header>.<payload>.<signature>" token.
     *
     * @throws \G\Jwt\Exception\JwtException When encoding or signing fails.
     */
    public function encode(
        array $payload,
        #[\SensitiveParameter] Key $key,
        Algorithm $algorithm,
        array $header = []
    ): string;
}
