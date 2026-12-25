<?php

declare(strict_types=1);

namespace G\Jwt\Http;

use CurlHandle;
use G\Jwt\Contract\HttpClientInterface;
use G\Jwt\Contract\HttpResponseInterface;
use G\Jwt\Exception\TransportException;
use G\Jwt\ValueObject\HttpResponse;

use function array_key_exists;
use function count;
use function curl_error;
use function curl_exec;
use function curl_getinfo;
use function curl_init;
use function curl_setopt_array;
use function explode;
use function is_numeric;
use function is_string;
use function sprintf;
use function str_starts_with;
use function stripos;
use function strlen;
use function strtolower;
use function trim;

use const CURLINFO_RESPONSE_CODE;
use const CURLPROTO_HTTP;
use const CURLPROTO_HTTPS;
use const CURLOPT_CONNECTTIMEOUT;
use const CURLOPT_FOLLOWLOCATION;
use const CURLOPT_HEADERFUNCTION;
use const CURLOPT_HTTPGET;
use const CURLOPT_MAXREDIRS;
use const CURLOPT_PROTOCOLS;
use const CURLOPT_REDIR_PROTOCOLS;
use const CURLOPT_TIMEOUT;
use const CURLOPT_URL;
use const CURLOPT_USERAGENT;
use const CURLOPT_WRITEFUNCTION;

/**
 * Default {@see HttpClientInterface} implementation backed by ext-curl.
 *
 * Only GET is supported, which is all the JWKS use case requires. HTTP error
 * statuses are returned as a normal {@see HttpResponse}; only transport-level
 * failures raise a {@see TransportException}.
 */
final class CurlHttpClient implements HttpClientInterface
{
    private const DEFAULT_TIMEOUT = 5;
    private const DEFAULT_MAX_BYTES = 1_048_576;
    private const DEFAULT_USER_AGENT = 'G-Jwt-HttpClient';
    private const DEFAULT_FOLLOW = true;
    private const DEFAULT_MAX_REDIRECTS = 3;

    private const OPT_TIMEOUT = 'timeout';
    private const OPT_MAX_BYTES = 'max_bytes';
    private const OPT_USER_AGENT = 'user_agent';
    private const OPT_FOLLOW = 'follow_location';
    private const OPT_MAX_REDIRECTS = 'max_redirects';

    private const HEADER_PARTS = 2;
    private const STATUS_LINE = 'HTTP/';
    private const HTTPS = 'https:';

    public function get(string $url, array $options = []): HttpResponseInterface
    {
        if ($url === '') {
            throw TransportException::requestFailed($url, 'the URL is empty');
        }

        $handle = curl_init();

        if ($handle === false) {
            throw TransportException::requestFailed($url, 'could not initialise the cURL session');
        }

        /** @var array<string, list<string>> $headers */
        $headers = [];

        $body = '';
        $maxBytes = $this->intOption($options, self::OPT_MAX_BYTES, self::DEFAULT_MAX_BYTES);
        $isTooLarge = false;
        // A key set asked over HTTPS must never come from a plain HTTP redirect
        $redirectProtocols = stripos($url, self::HTTPS) === 0 ? CURLPROTO_HTTPS : CURLPROTO_HTTP | CURLPROTO_HTTPS;

        $configured = curl_setopt_array($handle, [
            CURLOPT_URL => $url,
            CURLOPT_HTTPGET => true,
            // Never let a URL or a redirect reach file://, gopher:// and the like.
            CURLOPT_PROTOCOLS => CURLPROTO_HTTP | CURLPROTO_HTTPS,
            CURLOPT_REDIR_PROTOCOLS => $redirectProtocols,
            CURLOPT_CONNECTTIMEOUT => $this->intOption($options, self::OPT_TIMEOUT, self::DEFAULT_TIMEOUT),
            CURLOPT_TIMEOUT => $this->intOption($options, self::OPT_TIMEOUT, self::DEFAULT_TIMEOUT),
            CURLOPT_FOLLOWLOCATION => $this->boolOption($options, self::OPT_FOLLOW, self::DEFAULT_FOLLOW),
            CURLOPT_MAXREDIRS => $this->intOption($options, self::OPT_MAX_REDIRECTS, self::DEFAULT_MAX_REDIRECTS),
            CURLOPT_USERAGENT => $this->stringOption($options, self::OPT_USER_AGENT, self::DEFAULT_USER_AGENT),
            CURLOPT_HEADERFUNCTION => $this->headerCollector($headers),
            CURLOPT_WRITEFUNCTION => static function (
                CurlHandle $handle,
                string $chunk
            ) use (
                &$body,
                &$isTooLarge,
                $maxBytes
            ): int {
                $isTooLarge = strlen($body) + strlen($chunk) > $maxBytes;
                $body .= $isTooLarge ? '' : $chunk;

                return $isTooLarge ? 0 : strlen($chunk);
            },
        ]);

        if ($configured === false) {
            throw TransportException::requestFailed($url, curl_error($handle));
        }

        if (curl_exec($handle) === false) {
            if ($isTooLarge) {
                throw TransportException::requestFailed($url, sprintf('the body exceeds %d bytes', $maxBytes));
            }

            throw TransportException::requestFailed($url, curl_error($handle));
        }

        $statusCode = (int) curl_getinfo($handle, CURLINFO_RESPONSE_CODE);

        return new HttpResponse($statusCode, $body, $headers);
    }

    /**
     * @param array<string, list<string>> $headers
     */
    private function headerCollector(array &$headers): callable
    {
        return static function (CurlHandle $handle, string $line) use (&$headers): int {
            // A redirect or an interim response starts a new block of headers
            if (str_starts_with($line, self::STATUS_LINE)) {
                $headers = [];
            }

            $parts = explode(':', $line, self::HEADER_PARTS);
            if (count($parts) === self::HEADER_PARTS) {
                $name = strtolower(trim($parts[0]));
                $headers[$name][] = trim($parts[1]);
            }

            return strlen($line);
        };
    }

    /**
     * @param array<string, scalar|null> $options
     */
    private function intOption(array $options, string $key, int $default): int
    {
        $value = $options[$key] ?? null;

        return is_numeric($value) ? (int) $value : $default;
    }

    /**
     * @param array<string, scalar|null> $options
     */
    private function boolOption(array $options, string $key, bool $default): bool
    {
        return array_key_exists($key, $options) ? (bool) $options[$key] : $default;
    }

    /**
     * @param array<string, scalar|null> $options
     * @param non-empty-string           $default
     *
     * @return non-empty-string
     */
    private function stringOption(array $options, string $key, string $default): string
    {
        $value = $options[$key] ?? null;

        return is_string($value) && $value !== '' ? $value : $default;
    }
}
