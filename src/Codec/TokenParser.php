<?php

declare(strict_types=1);

namespace G\Jwt\Codec;

use G\Jwt\Exception\SignatureVerificationException;

use function count;
use function explode;

/**
 * Splits a compact JWT into its constituent parts.
 *
 * Crucially, it preserves the original "<header>.<payload>" signing input as
 * raw bytes: signature verification must run against the exact bytes that were
 * signed, never against a re-encoding of the decoded claims.
 */
final readonly class TokenParser
{
    public const SEPARATOR = '.';
    private const SEGMENT_COUNT = 3;

    /**
     * @return array{
     *     header: array<string, mixed>,
     *     payload: array<string, mixed>,
     *     signature: string,
     *     signingInput: string
     * }
     *
     * @throws \G\Jwt\Exception\JwtException When the token is structurally invalid.
     */
    public function parse(#[\SensitiveParameter] string $jwt): array
    {
        $segments = explode(self::SEPARATOR, $jwt);

        if (count($segments) !== self::SEGMENT_COUNT) {
            throw SignatureVerificationException::invalidTokenFormat();
        }

        [$encodedHeader, $encodedPayload, $encodedSignature] = $segments;

        return [
            'header' => Json::decodeObject(Base64Url::decode($encodedHeader, 'header'), 'header'),
            'payload' => Json::decodeObject(Base64Url::decode($encodedPayload, 'payload'), 'payload'),
            'signature' => Base64Url::decode($encodedSignature, 'signature'),
            'signingInput' => $encodedHeader . self::SEPARATOR . $encodedPayload,
        ];
    }
}
