<?php

declare(strict_types=1);

namespace G\Jwt\Tests;

use G\Jwt\Codec\Base64Url;
use G\Jwt\Codec\Decoder;
use G\Jwt\Codec\Encoder;
use G\Jwt\Codec\TokenParser;
use G\Jwt\Enum\Algorithm;
use G\Jwt\Exception\EncodingException;
use G\Jwt\Exception\SignatureVerificationException;
use G\Jwt\Signer\SignerFactory;
use G\Jwt\Tests\Support\Keys;
use G\Jwt\ValueObject\Key;
use PHPUnit\Framework\TestCase;

final class CodecTest extends TestCase
{
    public function testBase64UrlRoundTrip(): void
    {
        $raw = random_bytes(40);
        $encoded = Base64Url::encode($raw);

        self::assertDoesNotMatchRegularExpression('/[+\/=]/', $encoded);
        self::assertSame($raw, Base64Url::decode($encoded));
    }

    public function testBase64UrlRejectsInvalidInput(): void
    {
        $this->expectException(EncodingException::class);

        Base64Url::decode('not valid base64 !!!');
    }

    public function testEncoderDecoderRoundTrip(): void
    {
        $encoder = new Encoder(new SignerFactory());
        $key = new Key(Keys::SECRET);

        $jwt = $encoder->encode(['sub' => '7', 'name' => 'é'], $key, Algorithm::HS256);
        $token = (new Decoder())->decode($jwt);

        self::assertSame('7', $token->getClaim('sub'));
        self::assertSame('é', $token->getClaim('name'));
        self::assertSame('HS256', $token->getHeaderValue('alg'));
        self::assertSame('JWT', $token->getType());
    }

    public function testEncoderForcesAlgHeaderButKeepsExtras(): void
    {
        $encoder = new Encoder(new SignerFactory());
        $jwt = $encoder->encode(
            [],
            new Key(Keys::SECRET),
            Algorithm::HS256,
            ['alg' => 'none', 'kid' => 'my-key'],
        );

        $token = (new Decoder())->decode($jwt);
        self::assertSame('HS256', $token->getHeaderValue('alg'));
        self::assertSame('my-key', $token->getKeyId());
    }

    public function testParserRejectsWrongSegmentCount(): void
    {
        $this->expectException(SignatureVerificationException::class);

        (new TokenParser())->parse('only.two');
    }

    public function testParserPreservesSigningInput(): void
    {
        $header = Base64Url::encode('{"alg":"HS256"}');
        $payload = Base64Url::encode('{"sub":"1"}');
        $signature = Base64Url::encode('sig');

        $parts = (new TokenParser())->parse("$header.$payload.$signature");

        self::assertSame("$header.$payload", $parts['signingInput']);
        self::assertSame('HS256', $parts['header']['alg']);
        self::assertSame('sig', $parts['signature']);
    }

    public function testParserRejectsNonObjectSegment(): void
    {
        $this->expectException(EncodingException::class);

        $segment = Base64Url::encode('"a string"');
        (new TokenParser())->parse("$segment.$segment.$segment");
    }

    public function testAnEmptyPayloadIsAnObject(): void
    {
        $jwt = (new Encoder(new SignerFactory()))->encode([], new Key(Keys::SECRET), Algorithm::HS256);

        self::assertSame('{}', Base64Url::decode(explode('.', $jwt)[1]));
    }

    public function testAListIsNotAPayload(): void
    {
        $header = Base64Url::encode('{"alg":"HS256"}');
        foreach (['[]', '[1,2]'] as $payload) {
            try {
                (new TokenParser())->parse($header . '.' . Base64Url::encode($payload) . '.');
                self::fail('Accepted: ' . $payload);
            } catch (EncodingException $e) {
                self::assertStringContainsString('JSON object', $e->getMessage());
            }
        }

        $this->expectException(EncodingException::class);

        (new Encoder(new SignerFactory()))->encode(['a', 'b'], new Key(Keys::SECRET), Algorithm::HS256);
    }
}
