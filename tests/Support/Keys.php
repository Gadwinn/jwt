<?php

declare(strict_types=1);

namespace G\Jwt\Tests\Support;

use G\Jwt\Codec\Base64Url;
use G\Jwt\ValueObject\Key;

/**
 * Cryptographic key fixtures for tests.
 *
 * The RSA keypair is static (embedded below) on purpose: runtime key
 * generation via openssl_pkey_new() requires a valid openssl.cnf, which is not
 * guaranteed on every CI/dev machine. Signing and verification with an existing
 * PEM key need no such config, so the fixture keeps the suite portable.
 */
final class Keys
{
    /** 64 bytes, enough for HS512 */
    public const SECRET = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
    public const OTHER_SECRET = 'fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210';

    public const WEAK_RSA_PUBLIC = <<<'PEM'
        -----BEGIN PUBLIC KEY-----
        MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQC8ccqJcq+1idqDZBmM7MhBkIvT
        NNrbG4EPqB31bhWQABu/sq5daFjW5FBJH7XOa2YZul5KCAsbK/P84yZkk/eveShL
        fMS6VYavDKEXQcGoVH4IYcT6HrEbkt79eEa0ffUhxFIz/zFQf2CrGmcEq69U4qU7
        8zuTFThSuMdmUqHzoQIDAQAB
        -----END PUBLIC KEY-----
        PEM;

    public const EC_PUBLIC = <<<'PEM'
        -----BEGIN PUBLIC KEY-----
        MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAETCrvnNK9BCXPqrIT2KJnG+kRmNtR
        gr8DJG2ZDelfQwyMC50fRTKHXjdwZtfmp4aWQxqN9oqiiU7XLdUef3a0Dw==
        -----END PUBLIC KEY-----
        PEM;

    private const RSA_PRIVATE = <<<'PEM'
        -----BEGIN PRIVATE KEY-----
        MIIEvAIBADANBgkqhkiG9w0BAQEFAASCBKYwggSiAgEAAoIBAQCk5Jr8zoAIwFUO
        DG63HhLvKbfUaHBsYHmmUZhQqMP+GGj6a/wISIrFhgSIK3X33F+FWEWqpfApUvHv
        3lGkzsR+Fp9C53whvuZRejQ9eGt7xN+pq2OrwVSTo36VMvRQ81p4K97bc1z5xzrX
        o1v9tsZfRrBEPrqCmAdIi6Ct/QPAwSoeVBZk1D9pIuhc4HUIWY9z8BCcDoJMKxD2
        +U+qkOsBeMh3re+G4gJEdcDc5SFXzmF+YkJepNhDBQYdlAFIbBG9UMfzEZ4JPem3
        elWCrspiXZ3CvhMTfEITz2gxlp/hXxlCuWAwV2FZ6NKjcJOnd0DXYRoXKhmjW4Wx
        +s7YgZGfAgMBAAECggEAPglV+DP2vpQhy+HIi7NQW1N+Onc6iMO5MOY04G/GISRs
        5n5W+YTVVOAJd3Omc+SguWnO+BdrJhjzNhQV8mPqUCfRrlmp/YY1X8USv2e9RHj6
        zvpQyu83Ez6pIpfjjEsqJ9kVhMm/2qdmj3eB5g/sTS8qpNpW0EhDQTtq7dqpnUxU
        GPEkqS960aWEH1kddh6c3OK53gVMlgcNRMkwn4tvSJAXya7TEw7t9icRNSuF5bVg
        hFsfhslsR2WIovWeThW8dgGvSFO+Y3XreeuLfkbUHUYBDbweEl4KfJnQE/c+tnB7
        5ES6Gce5L1MqsGXyW1oZPoQ/yw1wc3tdy4wjc6KYZQKBgQDfZ7N6eTD7sf6iyieW
        ibhdK/X1kjTMsDfO54cQg8By79UL5PipyRchW9lh9HeOmHWgGpIAoipZai9ezY7U
        4GWQJmqBDgviTKF9UAV7OKy8WVRKmkbBcwFv82j/tagrQnVr67PFuastwIqbG2HD
        I+Kh9YSbyMhqb5q0RkvJ3w/PxQKBgQC883JNJNGbgoTWjC8NPCTAA8xfYTgA6+0p
        DNnd1nUH3mWzqB2wKjKh2plgdSmc4479+bjYWRdN2RH0qIOfALkFG/ejkJ3GVdhw
        6W/Na/C+LRAh6R/6DJ/WJKdgMiN5BWXho9OMyMp6TfMv6PE1/bEC0cCvdwWnCCXe
        nNn3oTzuEwKBgFIzY/SidwWFfr4DSAG59t5BeKS9ATR3enFk+2t2Lu+bk3Zm75/5
        X8tkcl36h6suKcmZPTOCd7aivX9Sf0WQs44QtIt70Z+YtqrXMM0gE17SN5OjpHk1
        icfZdj7wZkpUj8P/3Avav0N8XwOnVZdpstAI+JwhiqyvF+tRGj3TF4xJAoGAIanN
        x2iz31zVhdPb3iPE+GC03JlZfPCLhDDB7//xQcGhpOxivawG8Ucc5E57Z3QzWZRQ
        FltpB3mQ9WHAcWeTjxF4gS+WrGtG8HbmcFa2wWsN4LzD8aymHWTSXRURtNH9YMHr
        Qr3TNQ8GMJbzwoa8LqBoD9rIqwWMmaigPLoBPPkCgYBHEBKlGNzrHV8ue5PMnnzv
        8Rhta5vPlyyeGB5YC/bJ6RfjTlXmhEt/Bt9iO/7LT/sogewRVHoxLAKDqrMa5/Af
        XgufGwRpLHM9iOPweIwbjcg0Y8Kut7f6ZrTjtJoCIMFBwWo6AMArlPZaloQ9dn4J
        tlQDITN1pzZxV5RAa9dd0A==
        -----END PRIVATE KEY-----

        PEM;

    private const RSA_PUBLIC = <<<'PEM'
        -----BEGIN PUBLIC KEY-----
        MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEApOSa/M6ACMBVDgxutx4S
        7ym31GhwbGB5plGYUKjD/hho+mv8CEiKxYYEiCt199xfhVhFqqXwKVLx795RpM7E
        fhafQud8Ib7mUXo0PXhre8Tfqatjq8FUk6N+lTL0UPNaeCve23Nc+cc616Nb/bbG
        X0awRD66gpgHSIugrf0DwMEqHlQWZNQ/aSLoXOB1CFmPc/AQnA6CTCsQ9vlPqpDr
        AXjId63vhuICRHXA3OUhV85hfmJCXqTYQwUGHZQBSGwRvVDH8xGeCT3pt3pVgq7K
        Yl2dwr4TE3xCE89oMZaf4V8ZQrlgMFdhWejSo3CTp3dA12EaFyoZo1uFsfrO2IGR
        nwIDAQAB
        -----END PUBLIC KEY-----

        PEM;

    /**
     * @return array{key: Key, jwk: array<string, string>}
     */
    public static function rsa(string $kid = 'rsa-1'): array
    {
        $details = openssl_pkey_get_details(openssl_pkey_get_public(self::RSA_PUBLIC));

        return [
            'key' => new Key(self::RSA_PUBLIC, self::RSA_PRIVATE),
            'jwk' => [
                'kty' => 'RSA',
                'use' => 'sig',
                'kid' => $kid,
                'alg' => 'RS256',
                'n' => Base64Url::encode((string) $details['rsa']['n']),
                'e' => Base64Url::encode((string) $details['rsa']['e']),
            ],
        ];
    }

    /**
     * @return array{key: Key, jwk: array<string, string>}
     */
    public static function ed25519(string $kid = 'okp-1'): array
    {
        $keypair = sodium_crypto_sign_keypair();
        $public = sodium_crypto_sign_publickey($keypair);
        $secret = sodium_crypto_sign_secretkey($keypair);

        return [
            'key' => new Key($public, $secret),
            'jwk' => [
                'kty' => 'OKP',
                'use' => 'sig',
                'kid' => $kid,
                'alg' => 'EdDSA',
                'crv' => 'Ed25519',
                'x' => Base64Url::encode($public),
            ],
        ];
    }
}
