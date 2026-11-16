<?php

declare(strict_types=1);

namespace G\Jwt\Clock;

use DateTimeImmutable;
use Psr\Clock\ClockInterface;

/**
 * Default PSR-20 clock returning the current system time (UTC).
 *
 * Used by {@see \G\Jwt\Validator\ClaimValidator} when no clock is injected.
 */
final readonly class SystemClock implements ClockInterface
{
    public function now(): DateTimeImmutable
    {
        return new DateTimeImmutable('now');
    }
}
