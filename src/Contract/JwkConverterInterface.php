<?php

declare(strict_types=1);

namespace G\Jwt\Contract;

use G\Jwt\ValueObject\Jwk;
use G\Jwt\ValueObject\Key;

/**
 * Contract for converting a {@see Jwk} into a usable {@see Key}.
 *
 * Asymmetric keys are materialised as PEM (RSA) or raw public-key bytes (OKP);
 * symmetric keys expose their raw secret.
 */
interface JwkConverterInterface
{
    /**
     * Convert a JWK into a verification {@see Key}.
     *
     * @throws \G\Jwt\Exception\KeyException When the JWK is malformed or unsupported.
     */
    public function toKey(Jwk $jwk): Key;
}
