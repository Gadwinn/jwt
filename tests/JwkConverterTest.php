<?php

declare(strict_types=1);

namespace G\Jwt\Tests;

use G\Jwt\Codec\Base64Url;
use G\Jwt\Enum\Algorithm;
use G\Jwt\Exception\KeyException;
use G\Jwt\Jwk\JwkConverter;
use G\Jwt\Signer\EdDSASigner;
use G\Jwt\Signer\RsaSigner;
use G\Jwt\Tests\Support\Keys;
use G\Jwt\ValueObject\Jwk;
use PHPUnit\Framework\TestCase;

final class JwkConverterTest extends TestCase
{
    public function testRsaJwkConvertsToVerifiablePublicKey(): void
    {
        $rsa = Keys::rsa();
        $publicKey = (new JwkConverter())->toKey(Jwk::fromArray($rsa['jwk']));

        // Sign with the real private key, verify with the JWK-derived public key.
        $signer = new RsaSigner(Algorithm::RS256);
        $signature = $signer->sign('payload', Algorithm::RS256, $rsa['key']);

        self::assertTrue($signer->verify('payload', $signature, Algorithm::RS256, $publicKey));
        self::assertSame(Algorithm::RS256, $publicKey->algorithm);
    }

    public function testOkpJwkConvertsToVerifiablePublicKey(): void
    {
        $ed = Keys::ed25519();
        $publicKey = (new JwkConverter())->toKey(Jwk::fromArray($ed['jwk']));

        $signer = new EdDSASigner(Algorithm::EdDSA);
        $signature = $signer->sign('payload', Algorithm::EdDSA, $ed['key']);

        self::assertTrue($signer->verify('payload', $signature, Algorithm::EdDSA, $publicKey));
        self::assertSame(Algorithm::EdDSA, $publicKey->algorithm);
    }

    public function testOctJwkConvertsToSecret(): void
    {
        $jwk = Jwk::fromArray([
            'kty' => 'oct',
            'k' => Base64Url::encode('shared-secret'),
        ]);

        $key = (new JwkConverter())->toKey($jwk);

        self::assertSame('shared-secret', $key->material);
    }

    public function testEcKeyTypeIsUnsupported(): void
    {
        $this->expectException(KeyException::class);

        (new JwkConverter())->toKey(Jwk::fromArray(['kty' => 'EC', 'x' => 'a', 'y' => 'b']));
    }

    public function testMissingComponentFails(): void
    {
        $this->expectException(KeyException::class);

        (new JwkConverter())->toKey(Jwk::fromArray(['kty' => 'RSA', 'e' => 'AQAB']));
    }

    public function testInvalidBase64ComponentFails(): void
    {
        $this->expectException(KeyException::class);

        (new JwkConverter())->toKey(Jwk::fromArray(['kty' => 'RSA', 'n' => '!!!!', 'e' => '@@@@']));
    }

    public function testUnsupportedCurveFails(): void
    {
        $this->expectException(KeyException::class);

        (new JwkConverter())->toKey(Jwk::fromArray([
            'kty' => 'OKP',
            'crv' => 'Ed448',
            'x' => Base64Url::encode('x'),
        ]));
    }
}
