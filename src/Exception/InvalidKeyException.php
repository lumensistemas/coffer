<?php

declare(strict_types=1);

namespace LumenSistemas\Coffer\Exception;

use InvalidArgumentException;

final class InvalidKeyException extends InvalidArgumentException implements CofferException {}
