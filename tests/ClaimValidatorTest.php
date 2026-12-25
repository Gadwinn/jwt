<?php

declare(strict_types=1);

namespace G\Jwt\Tests;

use G\Jwt\Exception\ClaimValidationException;
use G\Jwt\Tests\Support\FrozenClock;
use G\Jwt\Validator\ClaimValidator;
use G\Jwt\ValueObject\Token;
use PHPUnit\Framework\TestCase;

final class ClaimValidatorTest extends TestCase
{
    private const NOW = 1_700_000_000;

    private function validator(): ClaimValidator
    {
        return new ClaimValidator(FrozenClock::at(self::NOW));
    }

    private function token(array $payload): Token
    {
        return new Token(['alg' => 'HS256'], $payload, '');
    }

    public function testValidTokenPassesAllConstraints(): void
    {
        $token = $this->token([
            'exp' => self::NOW + 100,
            'nbf' => self::NOW - 100,
            'iat' => self::NOW - 100,
            'iss' => 'issuer',
            'aud' => ['api', 'other'],
            'sub' => 'user-1',
            'jti' => 'id-1',
        ]);

        $this->validator()
            ->requireExpiration()
            ->requireNotBefore()
            ->requireIssuedAt()
            ->requireIssuer('issuer')
            ->requireAudience('api')
            ->requireSubject('user-1')
            ->requireJwtId('id-1')
            ->validate($token);

        $this->expectNotToPerformAssertions();
    }

    public function testExpiredTokenFails(): void
    {
        $this->expectException(ClaimValidationException::class);

        $this->validator()->requireExpiration()->validate($this->token(['exp' => self::NOW - 1]));
    }

    public function testExpirationLeewayToleratesSkew(): void
    {
        $this->validator()
            ->requireExpiration(30)
            ->validate($this->token(['exp' => self::NOW - 10]));

        $this->expectNotToPerformAssertions();
    }

    public function testMissingRequiredExpirationFails(): void
    {
        $this->expectException(ClaimValidationException::class);

        $this->validator()->requireExpiration()->validate($this->token([]));
    }

    public function testNotYetValidTokenFails(): void
    {
        $this->expectException(ClaimValidationException::class);

        $this->validator()->requireNotBefore()->validate($this->token(['nbf' => self::NOW + 100]));
    }

    public function testIssuedAtInFutureFails(): void
    {
        $this->expectException(ClaimValidationException::class);

        $this->validator()->requireIssuedAt()->validate($this->token(['iat' => self::NOW + 100]));
    }

    public function testIssuerMismatchFails(): void
    {
        $this->expectException(ClaimValidationException::class);

        $this->validator()->requireIssuer('a')->validate($this->token(['iss' => 'b']));
    }

    public function testAudienceMissingFails(): void
    {
        $this->expectException(ClaimValidationException::class);

        $this->validator()->requireAudience('api')->validate($this->token([]));
    }

    public function testAudienceMismatchFails(): void
    {
        $this->expectException(ClaimValidationException::class);

        $this->validator()->requireAudience('api')->validate($this->token(['aud' => 'web']));
    }

    public function testScalarAudienceMatches(): void
    {
        $this->validator()->requireAudience('api')->validate($this->token(['aud' => 'api']));

        $this->expectNotToPerformAssertions();
    }

    public function testSubjectMissingFails(): void
    {
        $this->expectException(ClaimValidationException::class);

        $this->validator()->requireSubject('x')->validate($this->token([]));
    }

    public function testJwtIdMismatchFails(): void
    {
        $this->expectException(ClaimValidationException::class);

        $this->validator()->requireJwtId('a')->validate($this->token(['jti' => 'b']));
    }

    public function testWithClockOverridesDefault(): void
    {
        $validator = (new ClaimValidator())
            ->withClock(FrozenClock::at(self::NOW))
            ->requireExpiration();

        $validator->validate($this->token(['exp' => self::NOW + 10]));

        $this->expectNotToPerformAssertions();
    }

    public function testTokenIsRefusedAtItsExactExpirationTime(): void
    {
        $this->validator()->requireExpiration()->validate($this->token(['exp' => self::NOW + 1]));
        $this->validator()->requireExpiration(1)->validate($this->token(['exp' => self::NOW]));

        $this->expectException(ClaimValidationException::class);

        $this->validator()->requireExpiration()->validate($this->token(['exp' => self::NOW]));
    }

    public function testExpiryAndNotBeforeAreCheckedWithoutBeingRequired(): void
    {
        $this->validator()->validate($this->token(['exp' => self::NOW + 1, 'nbf' => self::NOW]));

        foreach ([['exp' => self::NOW], ['nbf' => self::NOW + 1], ['exp' => 'tomorrow'], ['exp' => null]] as $payload) {
            try {
                $this->validator()->validate($this->token($payload));
                self::fail('Accepted: ' . json_encode($payload));
            } catch (ClaimValidationException $e) {
                self::assertNotSame('', $e->getMessage());
            }
        }
    }

    public function testHugeDatesDoNotOverflow(): void
    {
        $this->validator()->requireExpiration(30)->validate($this->token(['exp' => 1e300]));
        $this->validator()->requireExpiration(30)->validate($this->token(['exp' => PHP_INT_MAX]));

        $this->expectException(ClaimValidationException::class);

        $this->validator()->requireNotBefore()->validate($this->token(['nbf' => 1e300]));
    }

    public function testLeewayWidensNotBeforeAndIssuedAtUpToTheSecond(): void
    {
        $refused = 0;
        foreach (['nbf' => 'requireNotBefore', 'iat' => 'requireIssuedAt'] as $claim => $method) {
            $this->validator()->$method()->validate($this->token([$claim => self::NOW]));
            $this->validator()->$method(30)->validate($this->token([$claim => self::NOW + 30]));

            try {
                $this->validator()->$method(30)->validate($this->token([$claim => self::NOW + 31]));
            } catch (ClaimValidationException) {
                $refused++;
            }
        }

        self::assertSame(2, $refused);
    }

    public function testEveryRequiredClaimMustBePresent(): void
    {
        $validators = [
            'exp' => $this->validator()->requireExpiration(),
            'nbf' => $this->validator()->requireNotBefore(),
            'iat' => $this->validator()->requireIssuedAt(),
            'iss' => $this->validator()->requireIssuer('i'),
            'aud' => $this->validator()->requireAudience('a'),
            'sub' => $this->validator()->requireSubject('s'),
            'jti' => $this->validator()->requireJwtId('j'),
        ];

        foreach ($validators as $claim => $validator) {
            try {
                $validator->validate($this->token(['other' => 1]));
                self::fail('Accepted without ' . $claim);
            } catch (ClaimValidationException $exception) {
                self::assertNotSame('', $exception->getMessage());
            }
        }
    }

    public function testDatesWithAFractionOfASecond(): void
    {
        $this->validator()->requireNotBefore()->requireIssuedAt()
            ->validate($this->token(['nbf' => self::NOW + 0.9, 'iat' => self::NOW + 0.9]));

        $this->expectException(ClaimValidationException::class);
        $this->validator()->requireIssuedAt()->validate($this->token(['iat' => self::NOW + 1.0]));
    }

    public function testNotBeforeSharesTheLeewayOfTheExpiration(): void
    {
        $claims = ['exp' => self::NOW + 60, 'nbf' => self::NOW + 30];
        $this->validator()->requireExpiration(30)->validate($this->token($claims));
        $this->validator()->requireExpiration(30)->requireNotBefore()->validate($this->token($claims));

        $this->expectException(ClaimValidationException::class);
        $this->validator()->requireExpiration(30)->requireNotBefore(0)->validate($this->token($claims));
    }
}
