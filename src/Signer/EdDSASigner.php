<?php

declare(strict_types=1);

namespace G\Jwt\Signer;

use G\Jwt\Enum\Algorithm;
use G\Jwt\Exception\KeyException;
use G\Jwt\ValueObject\Key;

use function sodium_crypto_sign_detached;
use function sodium_crypto_sign_verify_detached;
use function strlen;

use const SODIUM_CRYPTO_SIGN_BYTES;
use const SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES;
use const SODIUM_CRYPTO_SIGN_SECRETKEYBYTES;

/**
 * EdDSA (Ed25519) signer/verifier backed by libsodium.
 *
 * Signing requires the 64-byte secret key in {@see Key::$private}; verification
 * uses the 32-byte public key in {@see Key::$material}. Both are raw bytes.
 */
final readonly class EdDSASigner extends AbstractSigner
{
    public function sign(string $data, Algorithm $algorithm, #[\SensitiveParameter] Key $key): string
    {
        $this->guardAlgorithm($algorithm);

        if ($key->private === null || $key->private === '') {
            throw KeyException::privateKeyMissing();
        }

        if (strlen($key->private) !== SODIUM_CRYPTO_SIGN_SECRETKEYBYTES) {
            throw KeyException::invalidLength(
                'Ed25519 secret key',
                SODIUM_CRYPTO_SIGN_SECRETKEYBYTES,
                strlen($key->private)
            );
        }

        return sodium_crypto_sign_detached($data, $key->private);
    }

    public function verify(string $data, string $signature, Algorithm $algorithm, #[\SensitiveParameter] Key $key): bool
    {
        $this->guardAlgorithm($algorithm);

        if (strlen($key->material) !== SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES) {
            throw KeyException::invalidLength(
                'Ed25519 public key',
                SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES,
                strlen($key->material)
            );
        }

        return strlen($signature) === SODIUM_CRYPTO_SIGN_BYTES
            && sodium_crypto_sign_verify_detached($signature, $data, $key->material);
    }
}
