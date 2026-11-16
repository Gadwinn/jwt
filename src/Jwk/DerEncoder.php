<?php

declare(strict_types=1);

namespace G\Jwt\Jwk;

use function base64_encode;
use function chr;
use function chunk_split;
use function ltrim;
use function ord;
use function strlen;

/**
 * Minimal ASN.1 DER encoder, just enough to turn RSA (n, e) components into a
 * PEM-encoded SubjectPublicKeyInfo that OpenSSL can consume.
 *
 * Implements the subset of X.690 needed for RFC 8017 RSA public keys.
 */
final class DerEncoder
{
    private const TAG_INTEGER = 0x02;
    private const TAG_BIT_STRING = 0x03;
    private const TAG_SEQUENCE = 0x30;

    private const LONG_FORM_FLAG = 0x80;
    private const BYTE_MASK = 0xFF;
    private const BYTE_BITS = 8;
    private const SIGN_BIT = 0x80;
    private const NO_UNUSED_BITS = 0x00;

    private const NULL_BYTE = "\x00";
    private const PEM_LINE_LENGTH = 64;
    private const PEM_HEADER = "-----BEGIN PUBLIC KEY-----\n";
    private const PEM_FOOTER = "-----END PUBLIC KEY-----\n";

    /**
     * DER for AlgorithmIdentifier { rsaEncryption (1.2.840.113549.1.1.1), NULL }.
     */
    private const RSA_ALGORITHM_IDENTIFIER =
        "\x30\x0d\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01\x05\x00";

    /**
     * @codeCoverageIgnore
     */
    private function __construct()
    {
    }

    /**
     * Build a PEM SubjectPublicKeyInfo from raw big-endian RSA components.
     *
     * @param string $modulus  Raw bytes of the modulus (JWK "n").
     * @param string $exponent Raw bytes of the public exponent (JWK "e").
     */
    public static function rsaPublicKeyToPem(string $modulus, string $exponent): string
    {
        $rsaPublicKey = self::sequence(
            self::integer($modulus) . self::integer($exponent),
        );

        $subjectPublicKeyInfo = self::sequence(
            self::RSA_ALGORITHM_IDENTIFIER . self::bitString($rsaPublicKey),
        );

        $base64 = chunk_split(base64_encode($subjectPublicKeyInfo), self::PEM_LINE_LENGTH, "\n");

        return self::PEM_HEADER . $base64 . self::PEM_FOOTER;
    }

    private static function integer(string $bytes): string
    {
        $bytes = ltrim($bytes, self::NULL_BYTE);

        if ($bytes === '') {
            $bytes = self::NULL_BYTE;
        }

        if ((ord($bytes[0]) & self::SIGN_BIT) !== 0) {
            $bytes = self::NULL_BYTE . $bytes;
        }

        return chr(self::TAG_INTEGER) . self::length(strlen($bytes)) . $bytes;
    }

    private static function bitString(string $contents): string
    {
        $contents = chr(self::NO_UNUSED_BITS) . $contents;

        return chr(self::TAG_BIT_STRING) . self::length(strlen($contents)) . $contents;
    }

    private static function sequence(string $contents): string
    {
        return chr(self::TAG_SEQUENCE) . self::length(strlen($contents)) . $contents;
    }

    /**
     * @param int<0, max> $length
     */
    private static function length(int $length): string
    {
        if ($length < self::LONG_FORM_FLAG) {
            return chr($length);
        }

        $bytes = '';
        while ($length > 0) {
            $bytes = chr($length & self::BYTE_MASK) . $bytes;
            $length >>= self::BYTE_BITS;
        }

        return chr((self::LONG_FORM_FLAG | strlen($bytes)) & self::BYTE_MASK) . $bytes;
    }
}
