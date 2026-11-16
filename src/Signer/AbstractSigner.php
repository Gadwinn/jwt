<?php

declare(strict_types=1);

namespace G\Jwt\Signer;

use G\Jwt\Contract\SignerInterface;
use G\Jwt\Contract\VerifierInterface;
use G\Jwt\Enum\Algorithm;
use G\Jwt\Exception\SignatureVerificationException;

/**
 * Shared scaffolding for single-algorithm signer/verifier drivers.
 *
 * Each instance is bound to exactly one {@see Algorithm} (as reflected by
 * {@see SignerInterface::supports()}); the owning {@see SignerFactory} is
 * responsible for handing the correct algorithm to the matching driver.
 */
abstract readonly class AbstractSigner implements SignerInterface, VerifierInterface
{
    public function __construct(protected Algorithm $algorithm)
    {
    }

    public function supports(): Algorithm
    {
        return $this->algorithm;
    }

    /**
     * Reject any request for an algorithm other than the bound one.
     *
     * @throws SignatureVerificationException
     */
    protected function guardAlgorithm(Algorithm $algorithm): void
    {
        if ($algorithm !== $this->algorithm) {
            throw SignatureVerificationException::unsupportedAlgorithm($algorithm->value);
        }
    }
}
