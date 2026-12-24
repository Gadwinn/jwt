<?php

declare(strict_types=1);

namespace G\Jwt\Jwks;

use G\Jwt\Codec\Json;
use G\Jwt\Contract\HttpClientInterface;
use G\Jwt\Contract\JwkConverterInterface;
use G\Jwt\Contract\JwksClientInterface;
use G\Jwt\Enum\Algorithm;
use G\Jwt\Enum\AlgorithmType;
use G\Jwt\Enum\KeyType;
use G\Jwt\Exception\JwtExceptionInterface;
use G\Jwt\Exception\KeyException;
use G\Jwt\Exception\TransportException;
use G\Jwt\Http\CurlHttpClient;
use G\Jwt\Jwk\JwkConverter;
use G\Jwt\ValueObject\Jwk;
use G\Jwt\ValueObject\Jwks;
use G\Jwt\ValueObject\Key;
use G\Jwt\ValueObject\Token;
use Psr\SimpleCache\CacheInterface;

use function array_filter;
use function array_values;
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
    private const FAILURE_SUFFIX = '_failed';
    private const FAILURE_COOLDOWN = 10;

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

        $algorithm = $token->getAlgorithm();
        $jwk = $this->findKey($this->load($url, false), $kid, $algorithm);
        if ($jwk === null && $kid !== null && $this->cache !== null) {
            // One forced refresh per cooldown period: tokens carrying random "kid" values must not
            // turn every verification into a JWKS download. A failed one has its own, shorter period.
            $marker = self::CACHE_PREFIX . sha1($url) . self::REFRESH_SUFFIX;
            if ($this->cache->get($marker) === null) {
                $jwk = $this->findKey($this->load($url, true), $kid, $algorithm);
                $this->cache->set($marker, true, self::REFRESH_COOLDOWN);
            }
        }
        if ($jwk === null) {
            throw KeyException::keyNotFound($kid);
        }

        return $this->converter->toKey($jwk);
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

        // An unreachable issuer must not make every verification wait for the timeout
        if ($this->cache?->get($cacheKey . self::FAILURE_SUFFIX) !== null) {
            throw TransportException::requestFailed($url, 'a previous attempt just failed');
        }

        try {
            $body = $this->download($url);
            $jwks = Jwks::fromArray(Json::decodeObject($body, 'JWKS'));
        } catch (JwtExceptionInterface $e) {
            $this->cache?->set($cacheKey . self::FAILURE_SUFFIX, true, self::FAILURE_COOLDOWN);

            throw $e;
        }

        $this->cache?->set($cacheKey, $body, $this->ttl);

        return $jwks;
    }

    private function download(string $url): string
    {
        $response = $this->http->get($url);

        if (!$response->isSuccess()) {
            throw TransportException::unexpectedStatus($url, $response->getStatusCode());
        }

        return $response->getBody();
    }

    /**
     * Only signature keys usable with the algorithm of the token are candidates. The caller of
     * verify() still decides whether this algorithm is acceptable.
     */
    private function findKey(Jwks $jwks, ?string $kid, ?Algorithm $algorithm): ?Jwk
    {
        $candidates = array_values(array_filter(
            $jwks->getSigningKeys(),
            static fn (Jwk $jwk): bool => ($kid === null || $jwk->matchesKeyId($kid))
                && ($jwk->algorithm === null || $jwk->algorithm === $algorithm)
                && $jwk->keyType === match ($algorithm?->getType()) {
                    AlgorithmType::HMAC => KeyType::OCT,
                    AlgorithmType::RSA, AlgorithmType::RSA_PSS => KeyType::RSA,
                    AlgorithmType::ECDSA => KeyType::EC,
                    AlgorithmType::EdDSA => KeyType::OKP,
                    default => null,
                },
        ));

        return $kid !== null || count($candidates) === self::SINGLE_KEY ? $candidates[0] ?? null : null;
    }
}
