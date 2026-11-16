<?php

declare(strict_types=1);

namespace G\Jwt\Tests;

use G\Jwt\Codec\Encoder;
use G\Jwt\Enum\Algorithm;
use G\Jwt\Exception\SignatureVerificationException;
use G\Jwt\Jwt;
use G\Jwt\Signer\SignerFactory;
use G\Jwt\Tests\Support\Keys;
use G\Jwt\ValueObject\Key;
use PHPUnit\Framework\TestCase;

final class JwtTest extends TestCase
{
    protected function setUp(): void
    {
        Jwt::reset();
    }

    protected function tearDown(): void
    {
        Jwt::reset();
    }

    public function testHmacRoundTrip(): void
    {
        $key = new Key('secret');
        $jwt = Jwt::encode(['sub' => '1'], $key, Algorithm::HS256);

        $token = Jwt::verify($jwt, $key, Algorithm::HS256);

        self::assertSame('1', $token->getClaim('sub'));
        self::assertSame(Algorithm::HS256, $token->getAlgorithm());
    }

    public function testRsaRoundTrip(): void
    {
        $rsa = Keys::rsa();
        $jwt = Jwt::encode(['sub' => '1'], $rsa['key'], Algorithm::RS256);

        $token = Jwt::verify($jwt, $rsa['key'], Algorithm::RS256);

        self::assertSame('1', $token->getClaim('sub'));
    }

    public function testEdDsaRoundTrip(): void
    {
        $ed = Keys::ed25519();
        $jwt = Jwt::encode(['sub' => '1'], $ed['key'], Algorithm::EdDSA);

        $token = Jwt::verify($jwt, $ed['key'], Algorithm::EdDSA);

        self::assertSame('1', $token->getClaim('sub'));
    }

    public function testDecodeDoesNotVerify(): void
    {
        $jwt = Jwt::encode(['sub' => '1'], new Key('secret'), Algorithm::HS256);

        $token = Jwt::decode($jwt);

        self::assertSame('1', $token->getClaim('sub'));
    }

    public function testVerifyRejectsWrongKey(): void
    {
        $jwt = Jwt::encode(['sub' => '1'], new Key('secret'), Algorithm::HS256);

        $this->expectException(SignatureVerificationException::class);
        Jwt::verify($jwt, new Key('wrong'), Algorithm::HS256);
    }

    public function testVerifyRejectsTamperedPayload(): void
    {
        $jwt = Jwt::encode(['sub' => '1'], new Key('secret'), Algorithm::HS256);
        [$header, , $signature] = explode('.', $jwt);
        $forgedPayload = rtrim(strtr(base64_encode('{"sub":"admin"}'), '+/', '-_'), '=');

        $this->expectException(SignatureVerificationException::class);
        Jwt::verify("$header.$forgedPayload.$signature", new Key('secret'), Algorithm::HS256);
    }

    public function testVerifyRejectsAlgorithmMismatch(): void
    {
        $jwt = Jwt::encode(['sub' => '1'], new Key('secret'), Algorithm::HS256);

        $this->expectException(SignatureVerificationException::class);
        Jwt::verify($jwt, new Key('secret'), Algorithm::HS512);
    }

    public function testEncodeRejectsNoneAlgorithm(): void
    {
        $this->expectException(SignatureVerificationException::class);
        Jwt::encode(['sub' => '1'], new Key('secret'), Algorithm::NONE);
    }

    public function testValidatorIntegration(): void
    {
        $jwt = Jwt::encode(['sub' => '1', 'exp' => time() + 3600], new Key('secret'), Algorithm::HS256);
        $token = Jwt::verify($jwt, new Key('secret'), Algorithm::HS256);

        Jwt::validator()->requireExpiration()->requireSubject('1')->validate($token);

        $this->expectNotToPerformAssertions();
    }

    public function testSettersOverrideCollaborators(): void
    {
        Jwt::setSignerFactory(new SignerFactory());
        Jwt::setEncoder(new Encoder(new SignerFactory()));

        $jwt = Jwt::encode(['sub' => '1'], new Key('secret'), Algorithm::HS256);
        self::assertSame('1', Jwt::verify($jwt, new Key('secret'), Algorithm::HS256)->getClaim('sub'));
    }

    public function testPublicKeyCannotBeUsedAsHmacSecret(): void
    {
        // Algorithm confusion: the attacker signs an HS256 token with the (public) RSA key
        // and hopes that a verifier holding that key will accept it. Without an expected
        // algorithm the call is refused outright; a verifier wrongly expecting HS256 is
        // still protected by the PEM check.
        $publicPem = Keys::rsa('rsa-1')['key']->material;
        $encode = static fn (string $data): string => rtrim(strtr(base64_encode($data), '+/', '-_'), '=');
        $header = $encode((string) json_encode(['typ' => 'JWT', 'alg' => 'HS256']));
        $payload = $encode((string) json_encode(['sub' => 'admin']));
        $signature = $encode(hash_hmac('sha256', $header . '.' . $payload, $publicPem, true));

        try {
            Jwt::verify($header . '.' . $payload . '.' . $signature, new Key($publicPem), Algorithm::RS256);
            self::fail('An HS256 token must not pass an RS256 verification.');
        } catch (\G\Jwt\Exception\SignatureVerificationException $e) {
            self::assertStringContainsString('Algorithm mismatch', $e->getMessage());
        }

        $this->expectException(\G\Jwt\Exception\KeyException::class);

        Jwt::verify($header . '.' . $payload . '.' . $signature, new Key($publicPem), Algorithm::HS256);
    }

    public function testAlgorithmBoundToTheKeyIsEnforced(): void
    {
        $jwt = Jwt::encode(['sub' => '1'], new Key('secret'), Algorithm::HS256);

        self::assertSame('1', Jwt::verify($jwt, new Key('secret', null, Algorithm::HS256))->getClaim('sub'));

        $this->expectException(\G\Jwt\Exception\SignatureVerificationException::class);

        Jwt::verify($jwt, new Key('secret', null, Algorithm::HS512));
    }

    public function testEmptyHmacSecretIsRefused(): void
    {
        $this->expectException(\G\Jwt\Exception\KeyException::class);

        Jwt::encode(['sub' => '1'], new Key(''), Algorithm::HS256);
    }

    public function testVerifyRequiresAnExpectedAlgorithm(): void
    {
        $jwt = Jwt::encode(['sub' => '1'], new Key('secret'), Algorithm::HS256);

        $this->expectException(\G\Jwt\Exception\SignatureVerificationException::class);
        $this->expectExceptionMessage('No expected algorithm');

        Jwt::verify($jwt, new Key('secret'));
    }
}
