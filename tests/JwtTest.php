<?php

declare(strict_types=1);

namespace G\Jwt\Tests;

use G\Jwt\Codec\Base64Url;
use G\Jwt\Codec\Encoder;
use G\Jwt\Contract\SignerFactoryInterface;
use G\Jwt\Enum\Algorithm;
use G\Jwt\Exception\EncodingException;
use G\Jwt\Exception\KeyException;
use G\Jwt\Exception\SignatureVerificationException;
use G\Jwt\Jwt;
use G\Jwt\Signer\HmacSigner;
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
        $key = new Key(Keys::SECRET);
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
        $jwt = Jwt::encode(['sub' => '1'], new Key(Keys::SECRET), Algorithm::HS256);

        $token = Jwt::decode($jwt);

        self::assertSame('1', $token->getClaim('sub'));
    }

    public function testVerifyRejectsWrongKey(): void
    {
        $jwt = Jwt::encode(['sub' => '1'], new Key(Keys::SECRET), Algorithm::HS256);

        $this->expectException(SignatureVerificationException::class);
        Jwt::verify($jwt, new Key(Keys::OTHER_SECRET), Algorithm::HS256);
    }

    public function testVerifyRejectsTamperedPayload(): void
    {
        $jwt = Jwt::encode(['sub' => '1'], new Key(Keys::SECRET), Algorithm::HS256);
        [$header, , $signature] = explode('.', $jwt);
        $forgedPayload = rtrim(strtr(base64_encode('{"sub":"admin"}'), '+/', '-_'), '=');

        $this->expectException(SignatureVerificationException::class);
        Jwt::verify("$header.$forgedPayload.$signature", new Key(Keys::SECRET), Algorithm::HS256);
    }

    public function testVerifyRejectsAlgorithmMismatch(): void
    {
        $jwt = Jwt::encode(['sub' => '1'], new Key(Keys::SECRET), Algorithm::HS256);

        $this->expectException(SignatureVerificationException::class);
        Jwt::verify($jwt, new Key(Keys::SECRET), Algorithm::HS512);
    }

    public function testEncodeRejectsNoneAlgorithm(): void
    {
        $this->expectException(SignatureVerificationException::class);
        Jwt::encode(['sub' => '1'], new Key(Keys::SECRET), Algorithm::NONE);
    }

    public function testValidatorIntegration(): void
    {
        $jwt = Jwt::encode(['sub' => '1', 'exp' => time() + 3600], new Key(Keys::SECRET), Algorithm::HS256);
        $token = Jwt::verify($jwt, new Key(Keys::SECRET), Algorithm::HS256);

        Jwt::validator()->requireExpiration()->requireSubject('1')->validate($token);

        $this->expectNotToPerformAssertions();
    }

    public function testSettersOverrideCollaborators(): void
    {
        Jwt::setSignerFactory(new SignerFactory());
        Jwt::setEncoder(new Encoder(new SignerFactory()));

        $jwt = Jwt::encode(['sub' => '1'], new Key(Keys::SECRET), Algorithm::HS256);
        self::assertSame('1', Jwt::verify($jwt, new Key(Keys::SECRET), Algorithm::HS256)->getClaim('sub'));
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
        $jwt = Jwt::encode(['sub' => '1'], new Key(Keys::SECRET), Algorithm::HS256);

        self::assertSame('1', Jwt::verify($jwt, new Key(Keys::SECRET, null, Algorithm::HS256))->getClaim('sub'));

        $this->expectException(\G\Jwt\Exception\SignatureVerificationException::class);

        Jwt::verify($jwt, new Key(Keys::SECRET, null, Algorithm::HS512));
    }

    public function testEmptyHmacSecretIsRefused(): void
    {
        $this->expectException(\G\Jwt\Exception\KeyException::class);

        Jwt::encode(['sub' => '1'], new Key(''), Algorithm::HS256);
    }

    public function testVerifyRequiresAnExpectedAlgorithm(): void
    {
        $jwt = Jwt::encode(['sub' => '1'], new Key(Keys::SECRET), Algorithm::HS256);

        $this->expectException(\G\Jwt\Exception\SignatureVerificationException::class);
        $this->expectExceptionMessage('No expected algorithm');

        Jwt::verify($jwt, new Key(Keys::SECRET));
    }

    private static function forge(string $header, string $payload = '{"sub":"1"}'): string
    {
        $input = Base64Url::encode($header) . '.' . Base64Url::encode($payload);

        return $input . '.' . Base64Url::encode(hash_hmac('sha256', $input, Keys::SECRET, true));
    }

    public function testRfc7515ExampleIsVerified(): void
    {
        // RFC 7515, appendix A.1
        $jwt = 'eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9'
            . '.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ'
            . '.dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';
        $secret = Base64Url::decode(
            'AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow'
        );

        $token = Jwt::verify($jwt, new Key($secret), Algorithm::HS256);

        self::assertSame('joe', $token->getClaim('iss'));
    }

    public function testCriticalHeaderIsRefused(): void
    {
        $jwt = self::forge('{"alg":"HS256","crit":["exp"],"exp":1}');

        $this->expectException(SignatureVerificationException::class);
        $this->expectExceptionMessage('crit');

        Jwt::verify($jwt, new Key(Keys::SECRET), Algorithm::HS256);
    }

    public function testExpectedAlgorithmCannotContradictTheKey(): void
    {
        $key = new Key(Keys::SECRET, null, Algorithm::HS512);
        $jwt = Jwt::encode(['sub' => '1'], $key, Algorithm::HS256);

        $this->expectException(SignatureVerificationException::class);
        $this->expectExceptionMessage('bound to "HS512"');

        Jwt::verify($jwt, $key, Algorithm::HS256);
    }

    public function testATokenHasASingleSpelling(): void
    {
        $key = new Key(Keys::SECRET);
        $jwt = Jwt::encode(['sub' => '1'], $key, Algorithm::HS256);
        $last = strpos('ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_', $jwt[-1]);
        $alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';

        // Padding, spaces, and the two unused bits of the last character
        foreach ([$jwt . '=', $jwt . "\n", ' ' . $jwt, substr($jwt, 0, -1) . $alphabet[$last + 1]] as $variant) {
            try {
                Jwt::verify($variant, $key, Algorithm::HS256);
                self::fail('Accepted: ' . addcslashes($variant, "\n"));
            } catch (EncodingException $e) {
                self::assertStringContainsString('Base64url', $e->getMessage());
            }
        }
    }

    public function testSignerFactorySetAfterAFirstUseIsHonoured(): void
    {
        Jwt::encode(['sub' => '1'], new Key(Keys::SECRET), Algorithm::HS256);
        $factory = $this->createMock(SignerFactoryInterface::class);
        $factory->expects($this->once())->method('create')->willReturn(new HmacSigner(Algorithm::HS256));
        Jwt::setSignerFactory($factory);

        Jwt::encode(['sub' => '1'], new Key(Keys::SECRET), Algorithm::HS256);
    }

    public function testUntrustedValuesAreEscapedInMessages(): void
    {
        $jwt = self::forge('{"alg":"HS256\\n[CRITICAL] forged log line"}');

        $this->expectException(SignatureVerificationException::class);
        $this->expectExceptionMessage('HS256\n[CRITICAL]');

        Jwt::verify($jwt, new Key(Keys::SECRET), Algorithm::HS256);
    }

    public function testSecretsStayOutOfDumpsAndTraces(): void
    {
        $key = new Key('short-secret', 'private-secret');

        self::assertStringNotContainsString('secret', print_r($key, true));

        ini_set('zend.exception_ignore_args', '0');
        try {
            Jwt::encode(['sub' => '1'], $key, Algorithm::HS256);
            self::fail('A short secret must be refused.');
        } catch (KeyException $e) {
            foreach ($e->getTrace() as $frame) {
                foreach ($frame['args'] ?? [] as $argument) {
                    self::assertNotInstanceOf(Key::class, $argument, (string) $frame['function']);
                    self::assertNotSame('short-secret', $argument, (string) $frame['function']);
                }
            }
        }
    }

    /**
     * Signatures are compared with those of PHP itself, not with our own verification.
     */
    public function testEveryAlgorithmUsesItsOwnHash(): void
    {
        $rsa = Keys::rsa()['key'];
        $hmac = new Key(Keys::SECRET);

        foreach (['256' => 'sha256', '384' => 'sha384', '512' => 'sha512'] as $size => $hash) {
            $algorithm = Algorithm::from('HS' . $size);
            $parts = explode('.', Jwt::encode(['a' => 1], $hmac, $algorithm));
            $expected = hash_hmac($hash, $parts[0] . '.' . $parts[1], Keys::SECRET, true);

            self::assertSame(Base64Url::encode($expected), $parts[2]);
            self::assertSame(1, Jwt::verify(implode('.', $parts), $hmac, $algorithm)->getClaim('a'));

            $algorithm = Algorithm::from('RS' . $size);
            $parts = explode('.', Jwt::encode(['a' => 1], $rsa, $algorithm));
            openssl_sign($parts[0] . '.' . $parts[1], $expected, (string) $rsa->private, $hash);

            self::assertSame(Base64Url::encode($expected), $parts[2]);
            self::assertSame(1, Jwt::verify(implode('.', $parts), $rsa, $algorithm)->getClaim('a'));
        }
    }

    public function testReservedAlgorithmsAreRefused(): void
    {
        foreach (['none', 'PS256', 'PS384', 'PS512', 'ES256', 'ES384', 'ES512'] as $name) {
            try {
                (new SignerFactory())->create(Algorithm::from($name));
                self::fail($name . ' accepted');
            } catch (SignatureVerificationException $exception) {
                self::assertNotSame('', $exception->getMessage());
            }
        }
    }

    public function testSigningNeedsAPrivateRsaKey(): void
    {
        $this->expectException(KeyException::class);

        Jwt::encode([], new Key(Keys::rsa()['key']->material), Algorithm::RS256);
    }

    public function testKeyOfAnotherKindIsRefusedByRsa(): void
    {
        $token = Jwt::encode([], Keys::rsa()['key'], Algorithm::RS256);

        $this->expectException(KeyException::class);

        Jwt::verify($token, new Key(Keys::EC_PUBLIC), Algorithm::RS256);
    }
}
