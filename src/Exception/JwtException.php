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
}
