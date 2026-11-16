<?php

declare(strict_types=1);

namespace G\Jwt\Contract;

use G\Jwt\ValueObject\Token;

/**
 * Contract for parsing a compact-serialised JWT into a {@see Token}.
 *
 * Decoding performs no signature verification and no claim validation; it only
 * splits and deserialises the three segments.
 */
interface DecoderInterface
{
    /**
     * Split and deserialise a compact JWT string.
     *
     * @param string $jwt The "<header>.<payload>.<signature>" token.
     *
     * @throws \G\Jwt\Exception\JwtException When the token is structurally invalid.
     */
    public function decode(string $jwt): Token;
}
