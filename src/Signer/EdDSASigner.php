<?php

declare(strict_types=1);

namespace G\Jwt\Signer;

use G\Jwt\Enum\Algorithm;
use G\Jwt\Exception\KeyException;
use G\Jwt\ValueObject\Key;
use SodiumException;

use function sodium_crypto_sign_detached;
use function sodium_crypto_sign_verify_detached;

/**
 * EdDSA (Ed25519) signer/verifier backed by libsodium.
 *
 * Signing requires the 64-byte secret key in {@see Key::$private}; verification
 * uses the 32-byte public key in {@see Key::$material}. Both are raw bytes.
 */
final readonly class EdDSASigner extends AbstractSigner
{
    public function sign(string $data, Algorithm $algorithm, Key $key): string
    {
        $this->guardAlgorithm($algorithm);

        if ($key->private === null || $key->private === '') {
            throw KeyException::privateKeyMissing();
        }

        try {
            return sodium_crypto_sign_detached($data, $key->private);
        } catch (SodiumException $e) {
            throw KeyException::invalidPem($e->getMessage());
        }
    }

    public function verify(string $data, string $signature, Algorithm $algorithm, Key $key): bool
    {
        $this->guardAlgorithm($algorithm);

        if ($signature === '' || $key->material === '') {
            return false;
        }

        try {
            return sodium_crypto_sign_verify_detached($signature, $data, $key->material);
        } catch (SodiumException) {
            return false;
        }
    }
}
