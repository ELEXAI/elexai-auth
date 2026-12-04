<?php

declare(strict_types=1);

namespace Elexai\Auth;

use RuntimeException;

/**
 * The token is missing, malformed, expired or not meant for this service.
 */
final class InvalidToken extends RuntimeException
{
}
