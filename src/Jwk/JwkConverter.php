<?php

declare(strict_types=1);

namespace G\Jwt\Jwk;

use G\Jwt\Codec\Base64Url;
use G\Jwt\Contract\JwkConverterInterface;
use G\Jwt\Enum\Algorithm;
use G\Jwt\Enum\KeyType;
use G\Jwt\Exception\EncodingException;
use G\Jwt\Exception\KeyException;
use G\Jwt\ValueObject\Jwk;
use G\Jwt\ValueObject\Key;

/**
 * Converts a {@see Jwk} into a verification {@see Key}.
 *
 *  - RSA  → PEM SubjectPublicKeyInfo built from the "n"/"e" components.
 *  - OKP  → raw 32-byte Ed25519 public key from the "x" component.
 *  - oct  → raw shared secret from the "k" component.
 */
final readonly class JwkConverter implements JwkConverterInterface
{
    private const COMPONENT_MODULUS = 'n';
    private const COMPONENT_EXPONENT = 'e';
    private const COMPONENT_CURVE = 'crv';
    private const COMPONENT_PUBLIC = 'x';
    private const COMPONENT_SECRET = 'k';

    private const CURVE_ED25519 = 'Ed25519';

    public function toKey(Jwk $jwk): Key
    {
        return match ($jwk->keyType) {
            KeyType::RSA => $this->fromRsa($jwk),
            KeyType::OKP => $this->fromOkp($jwk),
            KeyType::OCT => $this->fromOct($jwk),
            KeyType::EC => throw KeyException::unsupportedKeyType($jwk->keyType->value),
        };
    }

    private function fromRsa(Jwk $jwk): Key
    {
        $modulus = $this->decodeComponent($jwk, self::COMPONENT_MODULUS);
        $exponent = $this->decodeComponent($jwk, self::COMPONENT_EXPONENT);

        $pem = DerEncoder::rsaPublicKeyToPem($modulus, $exponent);

        return new Key($pem, null, $jwk->algorithm);
    }

    private function fromOkp(Jwk $jwk): Key
    {
        $curve = $jwk->getComponent(self::COMPONENT_CURVE);

        if ($curve !== self::CURVE_ED25519) {
            throw KeyException::unsupportedKeyType($curve ?? $jwk->keyType->value);
        }

        $publicKey = $this->decodeComponent($jwk, self::COMPONENT_PUBLIC);

        return new Key($publicKey, null, Algorithm::EdDSA);
    }

    private function fromOct(Jwk $jwk): Key
    {
        $secret = $this->decodeComponent($jwk, self::COMPONENT_SECRET);

        return new Key($secret, null, $jwk->algorithm);
    }

    /**
     * Read a required JWK component and Base64url-decode it.
     *
     * @throws KeyException When the component is missing or not valid Base64url.
     */
    private function decodeComponent(Jwk $jwk, string $name): string
    {
        $value = $jwk->getComponent($name);

        if ($value === null) {
            throw KeyException::missingComponent($name, $jwk->keyType->value);
        }

        try {
            return Base64Url::decode($value, $name);
        } catch (EncodingException) {
            throw KeyException::invalidBase64($name);
        }
    }
}
