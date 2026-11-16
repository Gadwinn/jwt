<?php

declare(strict_types=1);

namespace G\Jwt\Signer;

use G\Jwt\Contract\SignerFactoryInterface;
use G\Jwt\Contract\SignerInterface;
use G\Jwt\Contract\VerifierInterface;
use G\Jwt\Enum\Algorithm;
use G\Jwt\Enum\AlgorithmType;
use G\Jwt\Exception\SignatureVerificationException;

/**
 * Default factory mapping each supported {@see Algorithm} to its driver.
 *
 * The "none" algorithm and any algorithm not yet implemented are rejected, so
 * the returned object can always sign and verify the requested algorithm.
 */
final class SignerFactory implements SignerFactoryInterface
{
    public function create(Algorithm $algorithm): SignerInterface&VerifierInterface
    {
        if ($algorithm === Algorithm::NONE) {
            throw SignatureVerificationException::algorithmNoneDisallowed();
        }

        if (!$algorithm->isImplemented()) {
            throw SignatureVerificationException::unsupportedAlgorithm($algorithm->value);
        }

        return match ($algorithm->getType()) {
            AlgorithmType::HMAC => new HmacSigner($algorithm),
            AlgorithmType::RSA => new RsaSigner($algorithm),
            AlgorithmType::EdDSA => new EdDSASigner($algorithm),
            default => throw SignatureVerificationException::unsupportedAlgorithm($algorithm->value),
        };
    }
}
