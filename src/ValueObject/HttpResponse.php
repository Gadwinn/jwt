<?php

declare(strict_types=1);

namespace G\Jwt\ValueObject;

use G\Jwt\Contract\HttpResponseInterface;

/**
 * Default immutable implementation of HttpResponseInterface.
 *
 * Returned by the ext-curl based HTTP client. The value object is intentionally
 * framework-agnostic and carries no PSR-7 / PSR-18 dependency.
 */
readonly class HttpResponse implements HttpResponseInterface
{
    public const HTTP_OK = 200;
    public const HTTP_OK_MAX = 299;

    /**
     * @param int $statusCode The HTTP status code (e.g. 200).
     * @param string $body The raw response body.
     * @param array<string, list<string>> $headers Response headers (lowercase keys).
     */
    public function __construct(
        private int $statusCode,
        private string $body,
        private array $headers,
    ) {
    }

    public function getStatusCode(): int
    {
        return $this->statusCode;
    }

    public function getBody(): string
    {
        return $this->body;
    }

    public function getHeaders(): array
    {
        return $this->headers;
    }

    public function isSuccess(): bool
    {
        return self::HTTP_OK <= $this->statusCode && $this->statusCode <= self::HTTP_OK_MAX;
    }
}
