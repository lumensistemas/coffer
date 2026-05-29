<?php

declare(strict_types=1);

namespace LumenSistemas\Coffer\Exception;

use RuntimeException;

/**
 * Thrown for structurally invalid input: bad encoding, truncated envelope,
 * unknown version, or unknown algorithm id. Distinct from authentication
 * failure ({@see DecryptionFailedException}).
 */
final class MalformedMessageException extends RuntimeException implements CofferException {}
