<?php

declare(strict_types=1);

namespace G\Jwt\Tests;

use G\Jwt\Exception\TransportException;
use G\Jwt\Http\CurlHttpClient;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class CurlHttpClientTest extends TestCase
{
    /** @var resource|null */
    private static $server = null;
    private static string $url = '';

    public static function setUpBeforeClass(): void
    {
        $socket = stream_socket_server('tcp://127.0.0.1:0');
        $address = (string) stream_socket_get_name($socket, false);
        fclose($socket);

        $null = ['file', PHP_OS_FAMILY === 'Windows' ? 'NUL' : '/dev/null', 'w'];
        self::$server = proc_open(
            [PHP_BINARY, '-d', 'xdebug.mode=off', '-S', $address, __DIR__ . '/Fixtures/server.php'],
            [1 => $null, 2 => $null],
            $pipes
        );
        self::$url = 'http://' . $address;

        for ($i = 0; $i < 100 && !@fsockopen('127.0.0.1', (int) substr((string) strrchr($address, ':'), 1)); $i++) {
            usleep(50_000);
        }
    }

    public static function tearDownAfterClass(): void
    {
        if (self::$server !== null) {
            proc_terminate(self::$server);
            proc_close(self::$server);
        }
    }

    public function testMalformedUrlRaisesTransportException(): void
    {
        $this->expectException(TransportException::class);

        // A syntactically invalid URL fails inside cURL without any network I/O.
        (new CurlHttpClient())->get('ht!tp://invalid url with spaces');
    }

    public function testOnlyTheHeadersOfTheFinalResponseAreKept(): void
    {
        $response = (new CurlHttpClient())->get(self::$url . '/redirect');

        self::assertSame(200, $response->getStatusCode());
        self::assertSame('{"keys":[]}', $response->getBody());
        self::assertSame(['last'], $response->getHeaders()['x-hop']);
    }

    /**
     * @param array<string, int> $options
     */
    #[DataProvider('refusedResponses')]
    public function testRefusedResponse(string $path, array $options, string $message): void
    {
        $start = microtime(true);

        try {
            (new CurlHttpClient())->get(self::$url . $path, $options);
            self::fail('Expected a TransportException.');
        } catch (TransportException $e) {
            self::assertMatchesRegularExpression($message, $e->getMessage());
            self::assertLessThan(2.5, microtime(true) - $start);
        }
    }

    /**
     * @return iterable<string, array{string, array<string, int>, string}>
     */
    public static function refusedResponses(): iterable
    {
        yield 'redirect to a local file' => ['/file', [], '/protocol/i'];
        yield 'body too large' => ['/large', [], '/exceeds 1048576 bytes/'];
        yield 'too slow' => ['/slow', ['timeout' => 1], '/timed out/i'];
    }
}
