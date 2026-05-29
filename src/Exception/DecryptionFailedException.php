<?php

declare(strict_types=1);

namespace LumenSistemas\Coffer\Exception;

use RuntimeException;

/**
 * Thrown when authentication fails: tampered ciphertext, wrong key, or AAD mismatch.
 *
 * The message is deliberately generic so it cannot leak which check failed.
 */
final class DecryptionFailedException extends RuntimeException implements CofferException {}
