<?php

declare(strict_types=1);

namespace G\Jwt\Tests;

use G\Jwt\Enum\Algorithm;
use G\Jwt\Enum\KeyType;
use G\Jwt\Exception\KeyException;
use G\Jwt\ValueObject\HttpResponse;
use G\Jwt\ValueObject\Jwk;
use G\Jwt\ValueObject\Jwks;
use G\Jwt\ValueObject\Key;
use G\Jwt\ValueObject\Token;
use PHPUnit\Framework\TestCase;

final class ValueObjectTest extends TestCase
{
    public function testJwkFromArrayExtractsComponents(): void
    {
        $jwk = Jwk::fromArray([
            'kty' => 'RSA',
            'use' => 'sig',
            'kid' => 'abc',
            'alg' => 'RS256',
            'n' => 'modulus',
            'e' => 'AQAB',
        ]);

        self::assertSame(KeyType::RSA, $jwk->keyType);
        self::assertSame(Algorithm::RS256, $jwk->algorithm);
        self::assertTrue($jwk->isForSigning());
        self::assertTrue($jwk->matchesKeyId('abc'));
        self::assertSame('modulus', $jwk->getComponent('n'));
        self::assertNull($jwk->getComponent('missing'));
        self::assertSame('default', $jwk->getComponent('missing', 'default'));
    }

    public function testJwkFromArrayRejectsUnknownKeyType(): void
    {
        $this->expectException(KeyException::class);

        Jwk::fromArray(['kty' => 'NOPE']);
    }

    public function testJwksFromArrayAndLookups(): void
    {
        $jwks = Jwks::fromArray([
            'keys' => [
                ['kty' => 'RSA', 'use' => 'sig', 'kid' => 'one', 'n' => 'a', 'e' => 'b'],
                ['kty' => 'RSA', 'use' => 'enc', 'kid' => 'two', 'n' => 'c', 'e' => 'd'],
            ],
        ]);

        self::assertSame(2, $jwks->count());
        self::assertFalse($jwks->isEmpty());
        self::assertSame('one', $jwks->findByKeyId('one')?->keyId);
        self::assertNull($jwks->findByKeyId('missing'));
        self::assertCount(1, $jwks->getSigningKeys());
    }

    public function testJwksFromArrayRejectsMissingKeys(): void
    {
        $this->expectException(KeyException::class);

        Jwks::fromArray([]);
    }

    public function testJwksFromArrayRejectsNonArrayKeys(): void
    {
        $this->expectException(KeyException::class);

        Jwks::fromArray(['keys' => 'not-an-array']);
    }

    public function testJwksFromArrayRejectsScalarEntry(): void
    {
        $this->expectException(KeyException::class);

        Jwks::fromArray(['keys' => ['not-an-object']]);
    }

    public function testTokenAccessors(): void
    {
        $token = new Token(
            ['alg' => 'HS256', 'typ' => 'JWT', 'kid' => 'k1'],
            ['sub' => '42', 'iss' => 'me'],
            'rawsig',
        );

        self::assertSame(Algorithm::HS256, $token->getAlgorithm());
        self::assertSame('k1', $token->getKeyId());
        self::assertSame('JWT', $token->getType());
        self::assertSame('42', $token->getClaim('sub'));
        self::assertSame('fallback', $token->getClaim('nope', 'fallback'));
        self::assertTrue($token->hasClaim('iss'));
        self::assertFalse($token->hasClaim('aud'));
        self::assertSame('JWT', $token->getHeaderValue('typ'));
    }

    public function testTokenWithoutAlgorithm(): void
    {
        $token = new Token([], [], '');

        self::assertNull($token->getAlgorithm());
        self::assertNull($token->getKeyId());
        self::assertNull($token->getType());
    }

    public function testKeyHelpers(): void
    {
        $hmac = new Key('secret', null, Algorithm::HS256);
        self::assertFalse($hmac->hasPrivateKey());
        self::assertTrue($hmac->isSymmetric());

        $rsa = new Key('public', 'private', Algorithm::RS256);
        self::assertTrue($rsa->hasPrivateKey());
        self::assertFalse($rsa->isSymmetric());
    }

    public function testHttpResponse(): void
    {
        $ok = new HttpResponse(200, 'body', ['content-type' => ['application/json']]);
        self::assertSame(200, $ok->getStatusCode());
        self::assertSame('body', $ok->getBody());
        self::assertSame(['content-type' => ['application/json']], $ok->getHeaders());
        self::assertTrue($ok->isSuccess());

        self::assertFalse((new HttpResponse(404, '', []))->isSuccess());
    }
}
