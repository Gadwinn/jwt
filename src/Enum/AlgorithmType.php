<?php

declare(strict_types=1);

namespace G\Jwt\Enum;

/**
 * Broad families of JWT signature algorithms.
 */
enum AlgorithmType: string
{
    /** Symmetric HMAC (HS256, HS384, HS512) */
    case HMAC = 'HMAC';

    /** RSASSA-PKCS1-v1_5 (RS256, RS384, RS512) */
    case RSA = 'RSA';

    /** RSASSA-PSS (PS256, PS384, PS512) */
    case RSA_PSS = 'RSA-PSS';

    /** ECDSA (ES256, ES384, ES512) */
    case ECDSA = 'ECDSA';

    /** EdDSA (Ed25519) */
    case EdDSA = 'EdDSA';

    /** No signature */
    case NONE = 'none';
}
