<?php

declare(strict_types=1);

namespace G\Jwt\Tests;

use G\Jwt\Enum\Algorithm;
use G\Jwt\Exception\KeyException;
use G\Jwt\Exception\TransportException;
use G\Jwt\Jwk\JwkConverter;
use G\Jwt\Jwks\JwksClient;
use G\Jwt\Signer\RsaSigner;
use G\Jwt\Tests\Support\ArrayCache;
use G\Jwt\Tests\Support\Keys;
use G\Jwt\Tests\Support\QueueHttpClient;
use G\Jwt\ValueObject\HttpResponse;
use G\Jwt\ValueObject\Token;
use PHPUnit\Framework\TestCase;

final class JwksClientTest extends TestCase
{
    private const URL = 'https://issuer.example.com/.well-known/jwks.json';

    /**
     * @param array<string, mixed> ...$jwks
     */
    private function jwksBody(array ...$jwks): string
    {
        return (string) json_encode(['keys' => $jwks]);
    }

    private function token(string $kid): Token
    {
        return new Token(['alg' => 'RS256', 'kid' => $kid], [], '');
    }

    public function testFetchParsesAndCaches(): void
    {
        $rsa = Keys::rsa('rsa-1');
        $http = QueueHttpClient::ok($this->jwksBody($rsa['jwk']));
        $client = new JwksClient($http, new JwkConverter(), new ArrayCache());

        $first = $client->fetch(self::URL);
        $second = $client->fetch(self::URL);

        self::assertSame(1, $second->count());
        self::assertSame(1, $http->calls, 'Second fetch should be served from cache');
        self::assertSame('rsa-1', $first->findByKeyId('rsa-1')?->keyId);
    }

    public function testResolveByKidReturnsVerifiableKey(): void
    {
        $rsa = Keys::rsa('rsa-1');
        $client = new JwksClient(QueueHttpClient::ok($this->jwksBody($rsa['jwk'])), new JwkConverter());

        $publicKey = $client->resolveKey(self::URL, $this->token('rsa-1'));

        $signer = new RsaSigner(Algorithm::RS256);
        $signature = $signer->sign('data', Algorithm::RS256, $rsa['key']);
        self::assertTrue($signer->verify('data', $signature, Algorithm::RS256, $publicKey));
    }

    public function testRotationRefetchesOnCacheMiss(): void
    {
        $old = Keys::rsa('rsa-1');
        $new = Keys::rsa('rsa-2');
        $http = new QueueHttpClient(
            new HttpResponse(200, $this->jwksBody($old['jwk']), []),
            new HttpResponse(200, $this->jwksBody($new['jwk']), []),
        );
        $client = new JwksClient($http, new JwkConverter(), new ArrayCache());

        $key = $client->resolveKey(self::URL, $this->token('rsa-2'));

        self::assertSame(2, $http->calls, 'A cache miss on kid should trigger a refresh');
        self::assertSame(Algorithm::RS256, $key->algorithm);
    }

    public function testResolveWithoutKidUsesSoleSigningKey(): void
    {
        $rsa = Keys::rsa('rsa-1');
        $client = new JwksClient(QueueHttpClient::ok($this->jwksBody($rsa['jwk'])), new JwkConverter());

        $key = $client->resolveKey(self::URL, new Token(['alg' => 'RS256'], [], ''));

        self::assertNotNull($key->material);
    }

    public function testUnexpectedStatusThrows(): void
    {
        $client = new JwksClient(new QueueHttpClient(new HttpResponse(500, 'error', [])), new JwkConverter());

        $this->expectException(TransportException::class);
        $client->fetch(self::URL);
    }

    public function testUnknownKidThrows(): void
    {
        $rsa = Keys::rsa('rsa-1');
        $client = new JwksClient(QueueHttpClient::ok($this->jwksBody($rsa['jwk'])), new JwkConverter());

        $this->expectException(KeyException::class);
        $client->resolveKey(self::URL, $this->token('unknown'));
    }

    public function testUnknownKeyIdsTriggerAtMostOneRefreshPerCooldown(): void
    {
        $rsa = Keys::rsa('rsa-1');
        $http = QueueHttpClient::ok($this->jwksBody($rsa['jwk']));
        $client = new JwksClient($http, new JwkConverter(), new ArrayCache());

        foreach (['unknown-1', 'unknown-2', 'unknown-3'] as $kid) {
            try {
                $client->resolveKey(self::URL, $this->token($kid));
                self::fail('Expected a KeyException for ' . $kid);
            } catch (\G\Jwt\Exception\KeyException) {
                // expected
            }
        }

        self::assertSame(2, $http->calls, 'One initial fetch, then a single forced refresh');
    }

    public function testUnusableKeysAreIgnored(): void
    {
        $rsa = Keys::rsa('rsa-1')['jwk'];
        $body = $this->jwksBody(
            ['kty' => 'AKP', 'kid' => 'post-quantum'],
            ['kid' => 'rsa-1', 'alg' => 'RSA-OAEP'] + $rsa,
            ['kid' => 'rsa-1', 'use' => 'enc'] + $rsa,
            ['kid' => 'rsa-1', 'key_ops' => ['encrypt']] + $rsa,
            Keys::ed25519('rsa-1')['jwk'],
            $rsa,
        );
        $client = new JwksClient(QueueHttpClient::ok($body), new JwkConverter());

        self::assertSame(Algorithm::RS256, $client->resolveKey(self::URL, $this->token('rsa-1'))->algorithm);

        $this->expectException(KeyException::class);

        $client->resolveKey(self::URL, new Token(['alg' => 'HS256', 'kid' => 'rsa-1'], [], ''));
    }

    public function testAnUnreachableIssuerIsNotAskedEveryTime(): void
    {
        $http = new QueueHttpClient(new HttpResponse(503, '', []));
        $client = new JwksClient($http, new JwkConverter(), new ArrayCache());

        for ($i = 0; $i < 3; $i++) {
            try {
                $client->resolveKey(self::URL, $this->token('rsa-1'));
                self::fail('Expected a TransportException.');
            } catch (TransportException) {
                // expected
            }
        }

        self::assertSame(1, $http->calls);
    }

    public function testWithoutKidOnlyAnUnambiguousKeyIsUsed(): void
    {
        $rsa = Keys::rsa('a')['jwk'];
        $okp = Keys::ed25519('b')['jwk'];
        $token = new Token(['alg' => 'RS256'], [], '');
        $resolve = fn (array ...$jwks) => (new JwksClient(
            QueueHttpClient::ok($this->jwksBody(...$jwks)),
            new JwkConverter()
        ))->resolveKey(self::URL, $token);

        self::assertSame(Algorithm::RS256, $resolve($okp, $rsa)->algorithm);

        $this->expectException(KeyException::class);
        $resolve($rsa, ['kid' => 'c'] + $rsa);
    }

    public function testKeyIsNotUsedOutsideItsRole(): void
    {
        $rsa = Keys::rsa('a')['jwk'];
        $unusable = [
            'other algorithm' => ['alg' => 'RS512'] + $rsa,
            'encryption' => ['use' => 'enc'] + $rsa,
            'signing only' => ['key_ops' => ['sign']] + $rsa,
            'other type' => ['kid' => 'a'] + Keys::ed25519()['jwk'],
        ];

        foreach ($unusable as $case => $jwk) {
            $client = new JwksClient(QueueHttpClient::ok($this->jwksBody($jwk)), new JwkConverter());

            try {
                $client->resolveKey(self::URL, $this->token('a'));
                self::fail('Used: ' . $case);
            } catch (KeyException $exception) {
                self::assertStringContainsString('"a"', $exception->getMessage());
            }
        }

        $client = new JwksClient(
            QueueHttpClient::ok($this->jwksBody(['key_ops' => ['verify']] + $rsa)),
            new JwkConverter()
        );
        self::assertSame(Algorithm::RS256, $client->resolveKey(self::URL, $this->token('a'))->algorithm);
    }

    public function testAFailedRefreshIsTriedAgainOnceItsOwnDelayIsOver(): void
    {
        $old = $this->jwksBody(Keys::rsa('old')['jwk']);
        $new = $this->jwksBody(Keys::rsa('new')['jwk']);
        $http = new QueueHttpClient(
            new HttpResponse(200, $old, []),
            new HttpResponse(503, '', []),
            new HttpResponse(200, $new, [])
        );
        $cache = new ArrayCache();
        $client = new JwksClient($http, new JwkConverter(), $cache);
        $client->resolveKey(self::URL, $this->token('old'));

        try {
            $client->resolveKey(self::URL, $this->token('new'));
            self::fail('Expected a TransportException.');
        } catch (TransportException) {
            $cache->delete('g_jwt_jwks_' . sha1(self::URL) . '_failed');
        }

        self::assertSame(Algorithm::RS256, $client->resolveKey(self::URL, $this->token('new'))->algorithm);
    }

    public function testADumpedKeyIsMasked(): void
    {
        $jwk = \G\Jwt\ValueObject\Jwk::fromArray(['kty' => 'oct', 'k' => 'c2VjcmV0', 'kid' => 'a']);

        self::assertStringNotContainsString('c2VjcmV0', print_r($jwk, true));
        self::assertStringContainsString('[k] => ***', print_r($jwk, true));
    }
}
