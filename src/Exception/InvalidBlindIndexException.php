<?php

declare(strict_types=1);

namespace LumenSistemas\Coffer\Exception;

use InvalidArgumentException;

/**
 * Thrown when a blind index is requested with parameters the primitive cannot
 * honour: an output length outside the algorithm's bounds, or Argon2id cost
 * limits below libsodium's minimums.
 *
 * It is a programming/configuration error, not a runtime data condition.
 */
final class InvalidBlindIndexException extends InvalidArgumentException implements CofferException {}
