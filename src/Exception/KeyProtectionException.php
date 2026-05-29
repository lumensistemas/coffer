<?php

declare(strict_types=1);

namespace LumenSistemas\Coffer\Exception;

use LogicException;

/**
 * Thrown when code attempts to serialize, export, or otherwise extract a
 * {@see \LumenSistemas\Coffer\Key} through a channel that would leak its
 * material (serialization, var_export round-tripping).
 *
 * It is a programming error, not a runtime condition — hence {@see LogicException}.
 */
final class KeyProtectionException extends LogicException implements CofferException {}
