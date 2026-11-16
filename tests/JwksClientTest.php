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
     * @param array<string, string> ...$jwks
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
}
