<?php

declare(strict_types=1);

namespace G\Jwt\Signer;

use G\Jwt\Enum\Algorithm;
use G\Jwt\Exception\KeyException;
use G\Jwt\Exception\SignatureVerificationException;
use G\Jwt\ValueObject\Key;

use function hash_equals;
use function hash_hmac;
use function str_contains;

/**
 * HMAC signer/verifier (HS256, HS384, HS512).
 *
 * Uses the shared secret carried by {@see Key::$material}. Verification is
 * performed in constant time via {@see hash_equals()}.
 */
final readonly class HmacSigner extends AbstractSigner
{
    private const PEM_MARKER = '-----BEGIN';

    public function sign(string $data, Algorithm $algorithm, Key $key): string
    {
        $this->guardAlgorithm($algorithm);
        $this->guardSecret($key->material);

        return hash_hmac($this->hashAlgorithm(), $data, $key->material, true);
    }

    public function verify(string $data, string $signature, Algorithm $algorithm, Key $key): bool
    {
        $expected = $this->sign($data, $algorithm, $key);

        return hash_equals($expected, $signature);
    }

    /**
     * Refuses an empty secret, and a PEM key used as a secret: a public key
     * is not secret, so accepting it would let anyone forge HMAC tokens
     * (algorithm confusion attack on a verifier expecting RSA tokens).
     *
     * @throws KeyException
     */
    private function guardSecret(string $secret): void
    {
        if ($secret === '') {
            throw KeyException::invalidSecret('the secret is empty.');
        }

        if (str_contains($secret, self::PEM_MARKER)) {
            throw KeyException::invalidSecret('a PEM key cannot be used as an HMAC secret.');
        }
    }

    private function hashAlgorithm(): string
    {
        $hash = $this->algorithm->getHashAlgorithm();

        if ($hash === null) {
            throw SignatureVerificationException::unsupportedAlgorithm($this->algorithm->value);
        }

        return $hash;
    }
}
