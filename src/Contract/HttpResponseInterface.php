<?php

declare(strict_types=1);

namespace G\Jwt\Contract;

/**
 * Immutable value object representing the result of an HTTP request.
 *
 * Returned by HttpClientInterface::get() for every response, successful or not.
 * The caller is responsible for inspecting the status code.
 */
interface HttpResponseInterface
{
    /**
     * The HTTP status code (e.g. 200, 404, 500).
     */
    public function getStatusCode(): int;

    /**
     * The raw response body.
     */
    public function getBody(): string;

    /**
     * Response headers as an associative array (lowercase keys).
     *
     * @return array<string, list<string>>
     */
    public function getHeaders(): array;

    /**
     * Whether the status code indicates a successful response (2xx).
     */
    public function isSuccess(): bool;
}
