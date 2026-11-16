<?php

declare(strict_types=1);

namespace G\Jwt\Tests;

use G\Jwt\Contract\SignerInterface;
use G\Jwt\Contract\VerifierInterface;
use G\Jwt\Enum\Algorithm;
use G\Jwt\Exception\KeyException;
use G\Jwt\Exception\SignatureVerificationException;
use G\Jwt\Signer\EdDSASigner;
use G\Jwt\Signer\HmacSigner;
use G\Jwt\Signer\RsaSigner;
use G\Jwt\Signer\SignerFactory;
use G\Jwt\Tests\Support\Keys;
use G\Jwt\ValueObject\Key;
use PHPUnit\Framework\TestCase;

final class SignerTest extends TestCase
{
    public function testHmacSignVerifyRoundTrip(): void
    {
        $signer = new HmacSigner(Algorithm::HS384);
        $key = new Key('secret');

        $signature = $signer->sign('data', Algorithm::HS384, $key);

        self::assertSame(Algorithm::HS384, $signer->supports());
        self::assertTrue($signer->verify('data', $signature, Algorithm::HS384, $key));
        self::assertFalse($signer->verify('data', $signature, Algorithm::HS384, new Key('other')));
    }

    public function testHmacRejectsForeignAlgorithm(): void
    {
        $this->expectException(SignatureVerificationException::class);

        (new HmacSigner(Algorithm::HS256))->sign('data', Algorithm::HS512, new Key('secret'));
    }

    public function testRsaSignVerifyRoundTrip(): void
    {
        $rsa = Keys::rsa();
        $signer = new RsaSigner(Algorithm::RS256);

        $signature = $signer->sign('data', Algorithm::RS256, $rsa['key']);

        self::assertTrue($signer->verify('data', $signature, Algorithm::RS256, $rsa['key']));
        self::assertFalse($signer->verify('tampered', $signature, Algorithm::RS256, $rsa['key']));
    }

    public function testRsaSignRequiresPrivateKey(): void
    {
        $this->expectException(KeyException::class);

        (new RsaSigner(Algorithm::RS256))->sign('data', Algorithm::RS256, new Key('public-only'));
    }

    public function testEdDsaSignVerifyRoundTrip(): void
    {
        $ed = Keys::ed25519();
        $signer = new EdDSASigner(Algorithm::EdDSA);

        $signature = $signer->sign('data', Algorithm::EdDSA, $ed['key']);

        self::assertTrue($signer->verify('data', $signature, Algorithm::EdDSA, $ed['key']));
        self::assertFalse($signer->verify('tampered', $signature, Algorithm::EdDSA, $ed['key']));
    }

    public function testEdDsaSignRequiresPrivateKey(): void
    {
        $this->expectException(KeyException::class);

        (new EdDSASigner(Algorithm::EdDSA))->sign('data', Algorithm::EdDSA, new Key('public-only'));
    }

    public function testFactoryResolvesEachFamily(): void
    {
        $factory = new SignerFactory();

        $hmac = $factory->create(Algorithm::HS256);
        $rsa = $factory->create(Algorithm::RS512);
        $ed = $factory->create(Algorithm::EdDSA);

        self::assertInstanceOf(HmacSigner::class, $hmac);
        self::assertInstanceOf(RsaSigner::class, $rsa);
        self::assertInstanceOf(EdDSASigner::class, $ed);

        foreach ([$hmac, $rsa, $ed] as $signer) {
            self::assertInstanceOf(SignerInterface::class, $signer);
            self::assertInstanceOf(VerifierInterface::class, $signer);
        }
    }

    public function testFactoryRejectsNone(): void
    {
        $this->expectException(SignatureVerificationException::class);

        (new SignerFactory())->create(Algorithm::NONE);
    }

    public function testFactoryRejectsUnimplemented(): void
    {
        $this->expectException(SignatureVerificationException::class);

        (new SignerFactory())->create(Algorithm::ES256);
    }
}
