<?php

declare(strict_types=1);

namespace G\Jwt\Tests\Support;

use G\Jwt\Contract\HttpClientInterface;
use G\Jwt\Contract\HttpResponseInterface;
use G\Jwt\ValueObject\HttpResponse;

/**
 * Test double returning queued responses; the last one is repeated.
 */
final class QueueHttpClient implements HttpClientInterface
{
    /** @var list<HttpResponseInterface> */
    private array $responses;

    public int $calls = 0;

    public function __construct(HttpResponseInterface ...$responses)
    {
        $this->responses = $responses;
    }

    public static function ok(string $body): self
    {
        return new self(new HttpResponse(200, $body, []));
    }

    public function get(string $url, array $options = []): HttpResponseInterface
    {
        $index = min($this->calls, count($this->responses) - 1);
        $this->calls++;

        return $this->responses[$index];
    }
}
