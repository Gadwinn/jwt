<?php

declare(strict_types=1);

namespace G\Jwt\Contract;

/**
 * Minimal HTTP client contract for JWKS fetching.
 *
 * Modelled after the G\Translator\HttpClientInterface to keep the zero-dependency
 * guarantee. The default implementation relies on ext-curl.
 *
 * This interface lives in the Contract layer because it is injected into the
 * JWKS client and must remain framework-agnostic.
 */
interface HttpClientInterface
{
    /**
     * Perform a GET request and return the raw response body.
     *
     * @param string $url The full URL to fetch.
     * @param array<string, scalar|null> $options Optional request configuration:
     *   - 'timeout'        (int)    Connection timeout in seconds (default: 30).
     *   - 'user_agent'     (string) User-Agent header value.
     *   - 'follow_location' (bool)  Whether to follow redirects (default: true).
     *   - 'max_redirects'   (int)   Maximum number of redirects to follow (default: 3).
     *
     * @return HttpResponseInterface The response, regardless of HTTP status code.
     *
     * @throws \G\Jwt\Exception\JwtException Transport-level failures only
     *                                       (DNS, timeout, TLS). HTTP 4xx/5xx are
     *                                       returned as a normal response.
     */
    public function get(string $url, array $options = []): HttpResponseInterface;
}
