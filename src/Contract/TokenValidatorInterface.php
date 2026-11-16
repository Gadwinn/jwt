<?php

declare(strict_types=1);

namespace G\Jwt\Contract;

use G\Jwt\ValueObject\Token;
use Psr\Clock\ClockInterface;

/**
 * Contract for validating standard JWT claims on a decoded token.
 *
 * Implementations apply the rules described in RFC 7519 § 4.1 for the
 * registered claims: exp, nbf, iat, iss, aud, sub, jti.
 */
interface TokenValidatorInterface
{
    /**
     * Validate the registered claims of the given token.
     *
     * Each callable constraint is invoked only when the corresponding claim
     * is expected to be validated (i.e. the value is non-null).
     *
     * @param Token $token The decoded JWT token.
     *
     * @throws \G\Jwt\Exception\ClaimValidationException When any claim fails validation.
     */
    public function validate(Token $token): void;

    /**
     * Constrain the "exp" (expiration time) claim.
     *
     * @param int<0,max>|null $leewaySeconds Allowed clock skew in seconds (default: 0).
     */
    public function requireExpiration(?int $leewaySeconds = null): static;

    /**
     * Constrain the "nbf" (not before) claim.
     *
     * @param int<0,max>|null $leewaySeconds Allowed clock skew in seconds (default: 0).
     */
    public function requireNotBefore(?int $leewaySeconds = null): static;

    /**
     * Constrain the "iat" (issued at) claim.
     *
     * @param int<0,max>|null $leewaySeconds Allowed clock skew in seconds (default: 0).
     */
    public function requireIssuedAt(?int $leewaySeconds = null): static;

    /**
     * Require a specific issuer ("iss").
     */
    public function requireIssuer(string $issuer): static;

    /**
     * Require a specific audience ("aud").
     */
    public function requireAudience(string $audience): static;

    /**
     * Require a specific subject ("sub").
     */
    public function requireSubject(string $subject): static;

    /**
     * Require a specific JWT ID ("jti").
     */
    public function requireJwtId(string $jwtId): static;

    /**
     * Set a custom PSR-20 clock for time-related claims (useful for testing).
     *
     * @param ClockInterface $clock The reference clock for all time-based validations.
     */
    public function withClock(ClockInterface $clock): static;
}
