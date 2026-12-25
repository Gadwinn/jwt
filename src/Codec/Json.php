<?php

declare(strict_types=1);

namespace G\Jwt\Codec;

use G\Jwt\Exception\EncodingException;
use JsonException;

use function array_is_list;
use function is_array;
use function json_decode;
use function json_encode;
use function ltrim;

use const JSON_THROW_ON_ERROR;
use const JSON_UNESCAPED_SLASHES;
use const JSON_UNESCAPED_UNICODE;

/**
 * Thin JSON wrapper that converts native {@see JsonException}s into
 * package-level {@see EncodingException}s and guarantees object-shaped output.
 */
final class Json
{
    private const ENCODE_FLAGS = JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE;
    private const OBJECT_START = '{';

    /**
     * @codeCoverageIgnore
     */
    private function __construct()
    {
    }

    /**
     * Encode a value to a compact JSON string.
     *
     * @param array<mixed> $value
     *
     * @throws EncodingException When the value cannot be encoded, or is a list.
     */
    public static function encode(array $value, string $context): string
    {
        if ($value !== [] && array_is_list($value)) {
            throw EncodingException::notAnObject($context);
        }

        try {
            return json_encode((object) $value, self::ENCODE_FLAGS);
        } catch (JsonException $e) {
            throw EncodingException::jsonEncodeFailed($context, $e->getMessage());
        }
    }

    /**
     * Decode a JSON object string to an associative array.
     *
     * @return array<string, mixed>
     *
     * @throws EncodingException When the input is not a valid JSON object.
     */
    public static function decodeObject(string $json, string $context): array
    {
        try {
            $decoded = json_decode($json, true, flags: JSON_THROW_ON_ERROR);
        } catch (JsonException $e) {
            throw EncodingException::jsonDecodeFailed($context, $e->getMessage());
        }

        if (!is_array($decoded) || ltrim($json)[0] !== self::OBJECT_START) {
            throw EncodingException::notAnObject($context);
        }

        /** @var array<string, mixed> $decoded */
        return $decoded;
    }
}
