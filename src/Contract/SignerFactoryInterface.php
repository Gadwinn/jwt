<?php

declare(strict_types=1);

namespace G\Jwt\Contract;

use G\Jwt\Enum\Algorithm;

/**
 * Contract for resolving the signer/verifier bound to a given algorithm.
 *
 * The returned object implements both {@see SignerInterface} and
 * {@see VerifierInterface} for the requested algorithm.
 */
interface SignerFactoryInterface
{
    /**
     * Return the signer/verifier handling the given algorithm.
     *
     * @throws \G\Jwt\Exception\SignatureVerificationException When the algorithm
     *         is unsupported, unimplemented, or "none".
     *
     * @return SignerInterface&VerifierInterface
     */
    public function create(Algorithm $algorithm): SignerInterface&VerifierInterface;
}
