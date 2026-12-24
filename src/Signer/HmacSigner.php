<?php

declare(strict_types=1);

namespace G\Jwt\Signer;

use G\Jwt\Enum\Algorithm;
use G\Jwt\Exception\KeyException;
use G\Jwt\Exception\SignatureVerificationException;
use G\Jwt\ValueObject\Key;

use function hash;
use function hash_equals;
use function hash_hmac;
use function sprintf;
use function str_contains;
use function strlen;

/**
 * HMAC signer/verifier (HS256, HS384, HS512).
 *
 * Uses the shared secret carried by {@see Key::$material}. Verification is
 * performed in constant time via {@see hash_equals()}.
 */
final readonly class HmacSigner extends AbstractSigner
{
    private const PEM_MARKER = '-----BEGIN';

    public function sign(string $data, Algorithm $algorithm, #[\SensitiveParameter] Key $key): string
    {
        $this->guardAlgorithm($algorithm);
        $this->guardSecret($key->material);

        return hash_hmac($this->hashAlgorithm(), $data, $key->material, true);
    }

    public function verify(string $data, string $signature, Algorithm $algorithm, #[\SensitiveParameter] Key $key): bool
    {
        $expected = $this->sign($data, $algorithm, $key);

        return hash_equals($expected, $signature);
    }

    /**
     * Refuses a secret shorter than the hash (RFC 7518 §3.2, a short one is found offline from
     * a single token), and a PEM key used as a secret: a public key is not secret, so accepting
     * it would let anyone forge HMAC tokens (algorithm confusion attack on a verifier expecting
     * RSA tokens).
     *
     * @throws KeyException
     */
    private function guardSecret(#[\SensitiveParameter] string $secret): void
    {
        $minimum = strlen(hash($this->hashAlgorithm(), '', true));

        if (strlen($secret) < $minimum) {
            throw KeyException::invalidSecret(sprintf(
                '%s requires at least %d bytes, e.g. random_bytes(%2$d).',
                $this->algorithm->value,
                $minimum,
            ));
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
