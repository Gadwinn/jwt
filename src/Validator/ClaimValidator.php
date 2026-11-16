<?php

declare(strict_types=1);

namespace G\Jwt\Validator;

use G\Jwt\Clock\SystemClock;
use G\Jwt\Contract\TokenValidatorInterface;
use G\Jwt\Exception\ClaimValidationException;
use G\Jwt\ValueObject\Token;
use Psr\Clock\ClockInterface;

use function in_array;
use function is_float;
use function is_int;
use function is_string;

/**
 * Fluent validator for the registered JWT claims (RFC 7519 § 4.1).
 *
 * Only the constraints that are explicitly enabled are checked; an enabled
 * time-based or identity constraint whose claim is absent is treated as a
 * validation failure.
 */
final class ClaimValidator implements TokenValidatorInterface
{
    private const NO_LEEWAY = 0;

    private const CLAIM_EXP = 'exp';
    private const CLAIM_NBF = 'nbf';
    private const CLAIM_IAT = 'iat';
    private const CLAIM_ISS = 'iss';
    private const CLAIM_AUD = 'aud';
    private const CLAIM_SUB = 'sub';
    private const CLAIM_JTI = 'jti';

    private ClockInterface $clock;

    private bool $checkExpiration = false;
    private int $expirationLeeway = self::NO_LEEWAY;

    private bool $checkNotBefore = false;
    private int $notBeforeLeeway = self::NO_LEEWAY;

    private bool $checkIssuedAt = false;
    private int $issuedAtLeeway = self::NO_LEEWAY;

    private ?string $expectedIssuer = null;
    private ?string $expectedAudience = null;
    private ?string $expectedSubject = null;
    private ?string $expectedJwtId = null;

    public function __construct(?ClockInterface $clock = null)
    {
        $this->clock = $clock ?? new SystemClock();
    }

    public function validate(Token $token): void
    {
        $now = $this->clock->now()->getTimestamp();

        $this->validateExpiration($token, $now);
        $this->validateNotBefore($token, $now);
        $this->validateIssuedAt($token, $now);
        $this->validateIssuer($token);
        $this->validateAudience($token);
        $this->validateSubject($token);
        $this->validateJwtId($token);
    }

    public function requireExpiration(?int $leewaySeconds = null): static
    {
        $this->checkExpiration = true;
        $this->expirationLeeway = $leewaySeconds ?? self::NO_LEEWAY;

        return $this;
    }

    public function requireNotBefore(?int $leewaySeconds = null): static
    {
        $this->checkNotBefore = true;
        $this->notBeforeLeeway = $leewaySeconds ?? self::NO_LEEWAY;

        return $this;
    }

    public function requireIssuedAt(?int $leewaySeconds = null): static
    {
        $this->checkIssuedAt = true;
        $this->issuedAtLeeway = $leewaySeconds ?? self::NO_LEEWAY;

        return $this;
    }

    public function requireIssuer(string $issuer): static
    {
        $this->expectedIssuer = $issuer;

        return $this;
    }

    public function requireAudience(string $audience): static
    {
        $this->expectedAudience = $audience;

        return $this;
    }

    public function requireSubject(string $subject): static
    {
        $this->expectedSubject = $subject;

        return $this;
    }

    public function requireJwtId(string $jwtId): static
    {
        $this->expectedJwtId = $jwtId;

        return $this;
    }

    public function withClock(ClockInterface $clock): static
    {
        $this->clock = $clock;

        return $this;
    }

    private function validateExpiration(Token $token, int $now): void
    {
        if (!$this->checkExpiration) {
            return;
        }

        $exp = $this->timestampClaim($token, self::CLAIM_EXP);

        // RFC 7519 §4.1.4: the token must not be accepted on or after its expiration time.
        if ($now >= $exp + $this->expirationLeeway) {
            throw ClaimValidationException::tokenExpired($exp, $now);
        }
    }

    private function validateNotBefore(Token $token, int $now): void
    {
        if (!$this->checkNotBefore) {
            return;
        }

        $nbf = $this->timestampClaim($token, self::CLAIM_NBF);

        if ($now + $this->notBeforeLeeway < $nbf) {
            throw ClaimValidationException::tokenNotYetValid($nbf, $now);
        }
    }

    private function validateIssuedAt(Token $token, int $now): void
    {
        if (!$this->checkIssuedAt) {
            return;
        }

        $iat = $this->timestampClaim($token, self::CLAIM_IAT);

        if ($iat > $now + $this->issuedAtLeeway) {
            throw ClaimValidationException::issuedAtInFuture($iat, $now);
        }
    }

    private function validateIssuer(Token $token): void
    {
        if ($this->expectedIssuer === null) {
            return;
        }

        $issuer = $token->getClaim(self::CLAIM_ISS);

        if (!is_string($issuer)) {
            throw ClaimValidationException::missingClaim(self::CLAIM_ISS);
        }

        if ($issuer !== $this->expectedIssuer) {
            throw ClaimValidationException::issuerMismatch($this->expectedIssuer, $issuer);
        }
    }

    private function validateAudience(Token $token): void
    {
        if ($this->expectedAudience === null) {
            return;
        }

        $audience = $token->getClaim(self::CLAIM_AUD);

        if ($audience === null) {
            throw ClaimValidationException::audienceMissing($this->expectedAudience);
        }

        $audiences = is_string($audience) ? [$audience] : $audience;

        if (!is_array($audiences) || !in_array($this->expectedAudience, $audiences, true)) {
            throw ClaimValidationException::audienceMismatch($this->expectedAudience);
        }
    }

    private function validateSubject(Token $token): void
    {
        if ($this->expectedSubject === null) {
            return;
        }

        $subject = $token->getClaim(self::CLAIM_SUB);

        if (!is_string($subject)) {
            throw ClaimValidationException::subjectMissing();
        }

        if ($subject !== $this->expectedSubject) {
            throw ClaimValidationException::subjectMismatch($this->expectedSubject, $subject);
        }
    }

    private function validateJwtId(Token $token): void
    {
        if ($this->expectedJwtId === null) {
            return;
        }

        $jwtId = $token->getClaim(self::CLAIM_JTI);

        if (!is_string($jwtId)) {
            throw ClaimValidationException::jwtIdMissing();
        }

        if ($jwtId !== $this->expectedJwtId) {
            throw ClaimValidationException::jwtIdMismatch($this->expectedJwtId, $jwtId);
        }
    }

    /**
     * Read a NumericDate claim as an integer timestamp.
     *
     * @throws ClaimValidationException When the claim is absent or not numeric.
     */
    private function timestampClaim(Token $token, string $claim): int
    {
        $value = $token->getClaim($claim);

        if (!is_int($value) && !is_float($value)) {
            throw ClaimValidationException::missingClaim($claim);
        }

        return (int) $value;
    }
}
