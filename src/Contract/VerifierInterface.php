<?php

declare(strict_types=1);

namespace G\Jwt\Contract;

use G\Jwt\Enum\Algorithm;
use G\Jwt\ValueObject\Key;

/**
 * Contract for verifying a JWT signature.
 *
 * Each implementation handles a specific algorithm family (HMAC, RSA, EdDSA).
 */
interface VerifierInterface
{
    /**
     * Verify that the raw signature is valid for the given data and key.
     *
     * @param string $data The concatenated "<base64urlHeader>.<base64urlPayload>" string.
     * @param string $signature The raw (binary) signature extracted from the token.
     * @param Algorithm $algorithm The algorithm declared in the JWT header.
     * @param Key $key The cryptographic key used for verification.
     * @return bool True when the signature is valid.
     *
     * @throws \G\Jwt\Exception\KeyException When the key is not suitable for the algorithm.
     */
    public function verify(
        string $data,
        string $signature,
        Algorithm $algorithm,
        #[\SensitiveParameter] Key $key
    ): bool;

    /**
     * Return the Algorithm case this verifier handles.
     */
    public function supports(): Algorithm;
}
