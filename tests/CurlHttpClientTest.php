<?php

declare(strict_types=1);

namespace G\Jwt\Tests;

use G\Jwt\Http\CurlHttpClient;
use G\Jwt\Exception\TransportException;
use PHPUnit\Framework\TestCase;

final class CurlHttpClientTest extends TestCase
{
    public function testMalformedUrlRaisesTransportException(): void
    {
        $this->expectException(TransportException::class);

        // A syntactically invalid URL fails inside cURL without any network I/O.
        (new CurlHttpClient())->get('ht!tp://invalid url with spaces');
    }
}
