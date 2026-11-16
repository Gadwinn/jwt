<?php

declare(strict_types=1);

namespace G\Jwt\Jwks;

use G\Jwt\Codec\Json;
use G\Jwt\Contract\HttpClientInterface;
use G\Jwt\Contract\JwkConverterInterface;
use G\Jwt\Contract\JwksClientInterface;
use G\Jwt\Exception\KeyException;
use G\Jwt\Exception\TransportException;
use G\Jwt\Http\CurlHttpClient;
use G\Jwt\Jwk\JwkConverter;
use G\Jwt\ValueObject\Jwk;
use G\Jwt\ValueObject\Jwks;
use G\Jwt\ValueObject\Key;
use G\Jwt\ValueObject\Token;
use Psr\SimpleCache\CacheInterface;

use function count;
use function is_string;
use function sha1;

/**
 * Fetches and caches JWK Sets, and resolves the verification key for a token.
 *
 * The raw JWKS document is cached (PSR-16) to avoid a network round-trip on
 * every verification. When a token's "kid" is not found in the cached set, the
 * cache is busted once to transparently pick up rotated keys.
 */
final readonly class JwksClient implements JwksClientInterface
{
    private const CACHE_PREFIX = 'g_jwt_jwks_';
    private const DEFAULT_TTL = 3600;
    private const SINGLE_KEY = 1;
    private const REFRESH_SUFFIX = '_refreshed';
    private const REFRESH_COOLDOWN = 60;

    public function __construct(
        private HttpClientInterface $http = new CurlHttpClient(),
        private JwkConverterInterface $converter = new JwkConverter(),
        private ?CacheInterface $cache = null,
        private int $ttl = self::DEFAULT_TTL,
    ) {
    }

    public function fetch(string $url): Jwks
    {
        return $this->load($url, false);
    }

    public function resolveKey(string $url, Token $token): Key
    {
        $kid = $token->getKeyId();

        $jwk = $this->findKey($this->load($url, false), $kid);

        if ($jwk === null && $kid !== null && $this->cache !== null && $this->mayRefresh($url)) {
            $jwk = $this->findKey($this->load($url, true), $kid);
        }

        if ($jwk === null) {
            throw KeyException::keyNotFound($kid);
        }

        return $this->converter->toKey($jwk);
    }

    /**
     * Allows one forced refresh per cooldown period: tokens carrying random
     * "kid" values must not turn every verification into a JWKS download.
     */
    private function mayRefresh(string $url): bool
    {
        $marker = self::CACHE_PREFIX . sha1($url) . self::REFRESH_SUFFIX;

        if ($this->cache === null || $this->cache->get($marker) !== null) {
            return false;
        }

        $this->cache->set($marker, true, self::REFRESH_COOLDOWN);

        return true;
    }

    private function load(string $url, bool $forceRefresh): Jwks
    {
        $cacheKey = self::CACHE_PREFIX . sha1($url);

        if (!$forceRefresh && $this->cache !== null) {
            $cached = $this->cache->get($cacheKey);

            if (is_string($cached)) {
                return Jwks::fromArray(Json::decodeObject($cached, 'JWKS'));
            }
        }

        $response = $this->http->get($url);

        if (!$response->isSuccess()) {
            throw TransportException::unexpectedStatus($url, $response->getStatusCode());
        }

        $body = $response->getBody();
        $jwks = Jwks::fromArray(Json::decodeObject($body, 'JWKS'));

        $this->cache?->set($cacheKey, $body, $this->ttl);

        return $jwks;
    }

    private function findKey(Jwks $jwks, ?string $kid): ?Jwk
    {
        if ($kid !== null) {
            return $jwks->findByKeyId($kid);
        }

        $signingKeys = $jwks->getSigningKeys();

        return count($signingKeys) === self::SINGLE_KEY ? $signingKeys[0] : null;
    }
}
