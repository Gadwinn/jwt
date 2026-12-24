<?php

declare(strict_types=1);

namespace G\Jwt\Exception;

/**
 * Base class for all G\Jwt exceptions.
 *
 * Extends RuntimeException because every package-level error is a
 * runtime / environmental failure, not a programming mistake (which
 * would warrant LogicException instead).
 *
 * Every concrete exception MUST extend (directly or indirectly) this class.
 */
abstract class JwtException extends \RuntimeException implements JwtExceptionInterface
{
    private const MAX_VALUE_LENGTH = 100;

    /**
     * Makes a value taken from a token or a key set safe to log: control and non-ASCII bytes
     * are escaped, long values are cut.
     */
    final protected static function printable(string $value): string
    {
        $escaped = addcslashes(substr($value, 0, self::MAX_VALUE_LENGTH), "\0..\37\177..\377");

        return strlen($value) > self::MAX_VALUE_LENGTH ? $escaped . '...' : $escaped;
    }
}
