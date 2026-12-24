<?php

declare(strict_types=1);

namespace G\Jwt\Signer;

use G\Jwt\Enum\Algorithm;
use G\Jwt\Exception\KeyException;
use G\Jwt\Exception\SignatureVerificationException;
use G\Jwt\ValueObject\Key;
use OpenSSLAsymmetricKey;

use function is_string;
use function is_int;
use function openssl_error_string;
use function openssl_pkey_get_details;
use function openssl_pkey_get_private;
use function openssl_pkey_get_public;
use function openssl_sign;
use function openssl_verify;
use function sprintf;

use const OPENSSL_KEYTYPE_RSA;

/**
 * RSASSA-PKCS1-v1_5 signer/verifier (RS256, RS384, RS512).
 *
 * Signing requires a PEM private key in {@see Key::$private}; verification uses
 * the PEM public key in {@see Key::$material}.
 */
final readonly class RsaSigner extends AbstractSigner
{
    private const VERIFY_SUCCESS = 1;
    /** RFC 7518 §3.3 */
    private const MIN_BITS = 2048;
    private const UNKNOWN_ERROR = 'unknown OpenSSL error';

    public function sign(string $data, Algorithm $algorithm, #[\SensitiveParameter] Key $key): string
    {
        $this->guardAlgorithm($algorithm);

        if ($key->private === null) {
            throw KeyException::privateKeyMissing();
        }

        $signature = '';
        $private = $this->guardKey(openssl_pkey_get_private($key->private));
        $signed = openssl_sign($data, $signature, $private, $this->opensslAlgorithm());
        if ($signed === false || !is_string($signature)) {
            throw KeyException::invalidPem($this->lastOpenSslError());
        }

        return $signature;
    }

    public function verify(string $data, string $signature, Algorithm $algorithm, #[\SensitiveParameter] Key $key): bool
    {
        $this->guardAlgorithm($algorithm);

        $public = $this->guardKey(openssl_pkey_get_public($key->material));

        return openssl_verify($data, $signature, $public, $this->opensslAlgorithm()) === self::VERIFY_SUCCESS;
    }

    /**
     * @throws KeyException When the key is unreadable, not RSA, or shorter than 2048 bits.
     */
    private function guardKey(OpenSSLAsymmetricKey|false $key): OpenSSLAsymmetricKey
    {
        $details = $key !== false ? openssl_pkey_get_details($key) : false;

        if ($key === false || $details === false) {
            throw KeyException::invalidPem($this->lastOpenSslError());
        }

        if ($details['type'] !== OPENSSL_KEYTYPE_RSA) {
            throw KeyException::invalidPem(sprintf('%s requires an RSA key.', $this->algorithm->value));
        }

        $bits = is_int($details['bits']) ? $details['bits'] : 0;
        if ($bits < self::MIN_BITS) {
            throw KeyException::invalidPem(sprintf(
                'an RSA key of at least %d bits is required, this one has %d.',
                self::MIN_BITS,
                $bits,
            ));
        }

        return $key;
    }

    private function opensslAlgorithm(): int
    {
        $algo = $this->algorithm->getOpenSSLAlgorithm();

        if ($algo === null) {
            throw SignatureVerificationException::unsupportedAlgorithm($this->algorithm->value);
        }

        return $algo;
    }

    private function lastOpenSslError(): string
    {
        $last = self::UNKNOWN_ERROR;

        // The queue is emptied, so that an error never shows up in a later message
        while (($error = openssl_error_string()) !== false) {
            $last = $error;
        }

        return $last;
    }
}
