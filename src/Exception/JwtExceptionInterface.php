<?php

declare(strict_types=1);

namespace G\Jwt\Exception;

/**
 * Marker interface for every exception thrown by the G\Jwt package.
 *
 * Catching this interface guarantees you will only handle library-specific
 * errors and never inadvertently swallow a runtime / logic exception from
 * another layer.
 */
interface JwtExceptionInterface extends \Throwable
{
}
