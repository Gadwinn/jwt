<?php

declare(strict_types=1);

namespace G\Jwt\Codec;

use G\Jwt\Contract\EncoderInterface;
use G\Jwt\Contract\SignerFactoryInterface;
use G\Jwt\Enum\Algorithm;
use G\Jwt\ValueObject\Key;

use function array_merge;

/**
 * Default encoder: builds, signs and compact-serialises a JWT.
 *
 * The "alg" header is always forced to the signing algorithm; "typ" defaults to
 * "JWT" but may be overridden through the extra header parameters.
 */
final readonly class Encoder implements EncoderInterface
{
    private const TYPE = 'JWT';

    public function __construct(private SignerFactoryInterface $signerFactory)
    {
    }

    public function encode(
        array $payload,
        #[\SensitiveParameter] Key $key,
        Algorithm $algorithm,
        array $header = []
    ): string {
        $signer = $this->signerFactory->create($algorithm);

        $header = array_merge(['typ' => self::TYPE], $header, ['alg' => $algorithm->value]);

        $signingInput = Base64Url::encode(Json::encode($header, 'header'))
            . TokenParser::SEPARATOR
            . Base64Url::encode(Json::encode($payload, 'payload'));

        $signature = $signer->sign($signingInput, $algorithm, $key);

        return $signingInput . TokenParser::SEPARATOR . Base64Url::encode($signature);
    }
}
