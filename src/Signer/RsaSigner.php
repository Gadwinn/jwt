<?php

declare(strict_types=1);

namespace G\Jwt\Signer;

use G\Jwt\Enum\Algorithm;
use G\Jwt\Exception\KeyException;
use G\Jwt\Exception\SignatureVerificationException;
use G\Jwt\ValueObject\Key;

use function is_string;
use function openssl_error_string;
use function openssl_sign;
use function openssl_verify;

/**
 * RSASSA-PKCS1-v1_5 signer/verifier (RS256, RS384, RS512).
 *
 * Signing requires a PEM private key in {@see Key::$private}; verification uses
 * the PEM public key in {@see Key::$material}.
 */
final readonly class RsaSigner extends AbstractSigner
{
    private const VERIFY_SUCCESS = 1;
    private const VERIFY_ERROR = -1;

    public function sign(string $data, Algorithm $algorithm, Key $key): string
    {
        $this->guardAlgorithm($algorithm);

        if ($key->private === null) {
            throw KeyException::privateKeyMissing();
        }

        $signature = '';
        $signed = openssl_sign($data, $signature, $key->private, $this->opensslAlgorithm());

        if ($signed === false || !is_string($signature)) {
            throw KeyException::invalidPem($this->lastOpenSslError());
        }

        return $signature;
    }

    public function verify(string $data, string $signature, Algorithm $algorithm, Key $key): bool
    {
        $this->guardAlgorithm($algorithm);

        $result = openssl_verify($data, $signature, $key->material, $this->opensslAlgorithm());

        if ($result === self::VERIFY_ERROR) {
            throw KeyException::invalidPem($this->lastOpenSslError());
        }

        return $result === self::VERIFY_SUCCESS;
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
        $error = openssl_error_string();

        return $error === false ? 'unknown OpenSSL error' : $error;
    }
}
