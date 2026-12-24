<?php

declare(strict_types=1);

namespace G\Jwt;

use G\Jwt\Codec\Decoder;
use G\Jwt\Codec\Encoder;
use G\Jwt\Codec\TokenParser;
use G\Jwt\Contract\DecoderInterface;
use G\Jwt\Contract\EncoderInterface;
use G\Jwt\Contract\SignerFactoryInterface;
use G\Jwt\Contract\TokenValidatorInterface;
use G\Jwt\Enum\Algorithm;
use G\Jwt\Exception\SignatureVerificationException;
use G\Jwt\Signer\SignerFactory;
use G\Jwt\Validator\ClaimValidator;
use G\Jwt\ValueObject\Key;
use G\Jwt\ValueObject\Token;
use Psr\Clock\ClockInterface;

use function array_key_exists;
use function is_string;

/**
 * Static facade and main entry point of the library.
 *
 * Usage:
 * ```php
 * use G\Jwt\Jwt;
 * use G\Jwt\ValueObject\Key;
 * use G\Jwt\Enum\Algorithm;
 *
 * $key     = new Key($secret, algorithm: Algorithm::HS256); // at least 32 random bytes
 * $token   = Jwt::encode(['sub' => '42', 'exp' => time() + 3600], $key, Algorithm::HS256);
 * $decoded = Jwt::verify($token, $key);
 *
 * Jwt::validator()
 *     ->requireExpiration()
 *     ->requireIssuer('https://issuer.example.com')
 *     ->validate($decoded);
 * ```
 *
 * Collaborators can be swapped for DI or testing via the setters; pass null to
 * restore the default, or call {@see Jwt::reset()}.
 */
final class Jwt
{
    private static ?EncoderInterface $encoder = null;
    private static ?DecoderInterface $decoder = null;
    private static ?SignerFactoryInterface $signerFactory = null;
    private static ?TokenParser $parser = null;

    /**
     * @codeCoverageIgnore
     */
    private function __construct()
    {
    }

    /**
     * Build, sign and return a compact-serialised JWT.
     *
     * @param array<string, mixed> $payload
     * @param array<string, mixed> $header
     *
     * @throws \G\Jwt\Exception\JwtException
     */
    public static function encode(
        array $payload,
        #[\SensitiveParameter] Key $key,
        Algorithm $algorithm,
        array $header = []
    ): string {
        return self::encoder()->encode($payload, $key, $algorithm, $header);
    }

    /**
     * Parse a token without verifying its signature or validating its claims.
     *
     * @throws \G\Jwt\Exception\JwtException
     */
    public static function decode(#[\SensitiveParameter] string $jwt): Token
    {
        return self::decoder()->decode($jwt);
    }

    /**
     * Verify a token's signature and return the decoded {@see Token}.
     *
     * The expected algorithm is mandatory: the token header "alg" must match
     * it, so a token can never choose how it is verified (algorithm-substitution
     * attacks).
     *
     * @param Algorithm|null $expected The algorithm the token must use; may only
     *        be omitted when the key itself is bound to an algorithm.
     *
     * @throws \G\Jwt\Exception\JwtException
     */
    public static function verify(
        #[\SensitiveParameter] string $jwt,
        #[\SensitiveParameter] Key $key,
        ?Algorithm $expected = null
    ): Token {
        // A key bound to an algorithm (e.g. resolved from a JWKS) pins it,
        // so neither the token header nor the caller can choose another one.
        if ($expected !== null && $key->algorithm !== null && $key->algorithm !== $expected) {
            throw SignatureVerificationException::keyAlgorithmMismatch($expected->value, $key->algorithm->value);
        }

        $parts = self::parser()->parse($jwt);
        $expected ??= $key->algorithm;

        if ($expected === null) {
            throw SignatureVerificationException::algorithmNotSpecified();
        }

        $algorithm = self::resolveAlgorithm($parts['header'], $expected);

        // RFC 7515 §4.1.11: a token whose critical extensions are not understood is invalid
        if (array_key_exists('crit', $parts['header'])) {
            throw SignatureVerificationException::criticalHeaderNotSupported();
        }
        $signer = self::signerFactory()->create($algorithm);

        if (!$signer->verify($parts['signingInput'], $parts['signature'], $algorithm, $key)) {
            throw SignatureVerificationException::hashMismatch();
        }

        return new Token($parts['header'], $parts['payload'], $parts['signature']);
    }

    /**
     * Create a fresh fluent claim validator.
     */
    public static function validator(?ClockInterface $clock = null): TokenValidatorInterface
    {
        return new ClaimValidator($clock);
    }

    public static function setEncoder(?EncoderInterface $encoder): void
    {
        self::$encoder = $encoder;
    }

    public static function setDecoder(?DecoderInterface $decoder): void
    {
        self::$decoder = $decoder;
    }

    public static function setSignerFactory(?SignerFactoryInterface $signerFactory): void
    {
        self::$signerFactory = $signerFactory;
    }

    /**
     * Restore every collaborator to its default (primarily for tests).
     */
    public static function reset(): void
    {
        self::$encoder = null;
        self::$decoder = null;
        self::$signerFactory = null;
        self::$parser = null;
    }

    /**
     * @param array<string, mixed> $header
     *
     * @throws SignatureVerificationException
     */
    private static function resolveAlgorithm(array $header, Algorithm $expected): Algorithm
    {
        $raw = isset($header['alg']) && is_string($header['alg']) ? $header['alg'] : '';
        $algorithm = Algorithm::tryFromString($raw);

        if ($algorithm === null) {
            throw SignatureVerificationException::unsupportedAlgorithm($raw);
        }

        if ($algorithm === Algorithm::NONE) {
            throw SignatureVerificationException::algorithmNoneDisallowed();
        }

        if ($algorithm !== $expected) {
            throw SignatureVerificationException::algorithmMismatch($expected->value, $algorithm->value);
        }

        return $algorithm;
    }

    private static function encoder(): EncoderInterface
    {
        return self::$encoder ?? new Encoder(self::signerFactory());
    }

    private static function decoder(): DecoderInterface
    {
        return self::$decoder ??= new Decoder(self::parser());
    }

    private static function signerFactory(): SignerFactoryInterface
    {
        return self::$signerFactory ??= new SignerFactory();
    }

    private static function parser(): TokenParser
    {
        return self::$parser ??= new TokenParser();
    }
}
