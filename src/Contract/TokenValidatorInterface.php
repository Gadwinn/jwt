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
     * "exp" and "nbf" are always checked when the token carries them; the other claims
     * only when the matching constraint is enabled.
     *
     * @param Token $token The decoded JWT token.
     *
     * @throws \G\Jwt\Exception\ClaimValidationException When any claim fails validation.
     */
    public function validate(Token $token): void;

    /**
     * Require the "exp" (expiration time) claim.
     *
     * @param int<0,max>|null $leewaySeconds Allowed clock skew in seconds (default: 0).
     */
    public function requireExpiration(?int $leewaySeconds = null): static;

    /**
     * Require the "nbf" (not before) claim.
     *
     * @param int<0,max>|null $leewaySeconds Allowed clock skew in seconds (default: 0).
     */
    public function requireNotBefore(?int $leewaySeconds = null): static;

    /**
     * Require the "iat" (issued at) claim, not in the future.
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
