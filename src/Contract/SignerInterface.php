<?php

declare(strict_types=1);

namespace G\Jwt\Contract;

use G\Jwt\Enum\Algorithm;
use G\Jwt\ValueObject\Key;

/**
 * Contract for signing a JWT header.payload string.
 *
 * Each implementation handles a specific algorithm family (HMAC, RSA).
 */
interface SignerInterface
{
    /**
     * Sign the given data and return the raw (binary) signature.
     *
     * @param string $data The concatenated "<base64urlHeader>.<base64urlPayload>" string.
     * @param Algorithm $algorithm The algorithm declared in the JWT header.
     * @param Key $key The cryptographic key used for signing.
     * @return string The raw binary signature (will be Base64url-encoded by the caller).
     *
     * @throws \G\Jwt\Exception\KeyException When the key is not suitable for the algorithm.
     */
    public function sign(string $data, Algorithm $algorithm, #[\SensitiveParameter] Key $key): string;

    /**
     * Return the Algorithm case this signer handles.
     */
    public function supports(): Algorithm;
}
