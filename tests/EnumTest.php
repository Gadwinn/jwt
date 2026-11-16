<?php

declare(strict_types=1);

namespace G\Jwt\Tests;

use G\Jwt\Enum\Algorithm;
use G\Jwt\Enum\AlgorithmType;
use G\Jwt\Enum\KeyType;
use PHPUnit\Framework\TestCase;

final class EnumTest extends TestCase
{
    public function testAlgorithmTypeMapping(): void
    {
        self::assertSame(AlgorithmType::HMAC, Algorithm::HS256->getType());
        self::assertSame(AlgorithmType::RSA, Algorithm::RS512->getType());
        self::assertSame(AlgorithmType::RSA_PSS, Algorithm::PS256->getType());
        self::assertSame(AlgorithmType::ECDSA, Algorithm::ES256->getType());
        self::assertSame(AlgorithmType::EdDSA, Algorithm::EdDSA->getType());
        self::assertSame(AlgorithmType::NONE, Algorithm::NONE->getType());
    }

    public function testSymmetryHelpers(): void
    {
        self::assertTrue(Algorithm::HS256->isSymmetric());
        self::assertFalse(Algorithm::HS256->isAsymmetric());

        self::assertTrue(Algorithm::RS256->isAsymmetric());
        self::assertTrue(Algorithm::EdDSA->isAsymmetric());

        // "none" is neither symmetric nor asymmetric.
        self::assertFalse(Algorithm::NONE->isSymmetric());
        self::assertFalse(Algorithm::NONE->isAsymmetric());
    }

    public function testHashAndOpenSslMapping(): void
    {
        self::assertSame('sha256', Algorithm::HS256->getHashAlgorithm());
        self::assertSame('sha512', Algorithm::RS512->getHashAlgorithm());
        self::assertNull(Algorithm::EdDSA->getHashAlgorithm());

        self::assertSame(OPENSSL_ALGO_SHA256, Algorithm::RS256->getOpenSSLAlgorithm());
        self::assertNull(Algorithm::HS256->getOpenSSLAlgorithm());
        self::assertNull(Algorithm::EdDSA->getOpenSSLAlgorithm());
    }

    public function testImplementedAlgorithms(): void
    {
        self::assertTrue(Algorithm::HS256->isImplemented());
        self::assertTrue(Algorithm::RS256->isImplemented());
        self::assertTrue(Algorithm::EdDSA->isImplemented());
        self::assertFalse(Algorithm::ES256->isImplemented());
        self::assertFalse(Algorithm::NONE->isImplemented());
    }

    public function testTryFromString(): void
    {
        self::assertSame(Algorithm::HS256, Algorithm::tryFromString('HS256'));
        self::assertNull(Algorithm::tryFromString('NOPE'));
    }

    public function testKeyTypeHelpers(): void
    {
        self::assertTrue(KeyType::OCT->isSupportedForSignature());
        self::assertTrue(KeyType::RSA->isSupportedForSignature());
        self::assertTrue(KeyType::OKP->isSupportedForSignature());
        self::assertFalse(KeyType::EC->isSupportedForSignature());

        self::assertTrue(KeyType::RSA->isAsymmetric());
        self::assertFalse(KeyType::OCT->isAsymmetric());
    }
}
