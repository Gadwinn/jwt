<?php

declare(strict_types=1);

namespace G\Jwt\Codec;

use G\Jwt\Contract\DecoderInterface;
use G\Jwt\ValueObject\Token;

/**
 * Default decoder: parses a compact JWT into a {@see Token}.
 *
 * Performs no signature verification and no claim validation.
 */
final readonly class Decoder implements DecoderInterface
{
    public function __construct(private TokenParser $parser = new TokenParser())
    {
    }

    public function decode(#[\SensitiveParameter] string $jwt): Token
    {
        $parts = $this->parser->parse($jwt);

        return new Token($parts['header'], $parts['payload'], $parts['signature']);
    }
}
