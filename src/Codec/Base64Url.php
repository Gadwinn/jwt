<?php

declare(strict_types=1);

namespace G\Jwt\Codec;

use G\Jwt\Exception\EncodingException;

use function base64_decode;
use function base64_encode;
use function rtrim;
use function strtr;

/**
 * Base64url (RFC 4648 § 5) encoding helper.
 *
 * Base64url is the URL-safe, unpadded Base64 variant used throughout the JWT
 * specification (RFC 7515) for the header, payload and signature segments.
 */
final class Base64Url
{
    private const PADDING = '=';
    private const STANDARD = '+/';
    private const URL_SAFE = '-_';

    /**
     * @codeCoverageIgnore
     */
    private function __construct()
    {
    }

    /**
     * Encode raw bytes as an unpadded Base64url string.
     */
    public static function encode(string $data): string
    {
        return rtrim(strtr(base64_encode($data), self::STANDARD, self::URL_SAFE), self::PADDING);
    }

    /**
     * Decode a Base64url string back to raw bytes.
     *
     * Only the canonical form is accepted: with padding, spaces or stray final bits,
     * several strings would stand for one token and defeat a denylist of tokens.
     *
     * @throws EncodingException When the input is not valid Base64url.
     */
    public static function decode(string $data, string $context = 'segment'): string
    {
        $decoded = base64_decode(strtr($data, self::URL_SAFE, self::STANDARD), true);

        if ($decoded === false || self::encode($decoded) !== $data) {
            throw EncodingException::invalidBase64($context);
        }

        return $decoded;
    }
}
