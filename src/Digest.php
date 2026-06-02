<?php

declare(strict_types=1);

namespace LumenSistemas\Coffer;

use LumenSistemas\Coffer\Contracts\BlindIndex;
use LumenSistemas\Coffer\Index\Argon2id;
use LumenSistemas\Coffer\Index\Blake2b;

/**
 * Blind-index algorithm selector, mirroring {@see Algo} on the cipher side.
 *
 * Unlike {@see Algo}, the backing value is NOT written into the index output —
 * a blind index is bare bytes, so equality search compares the whole value and
 * a header would only waste column space. The integer is purely a stable
 * identifier callers can persist in their own schema/config to record which
 * scheme a column uses; treat it like a wire format all the same — never
 * renumber or reuse a case, only append.
 */
enum Digest: int
{
    case Blake2b = 1;
    case Argon2id = 2;

    /**
     * Construct a fresh blind-index primitive for this algorithm.
     *
     * Argon2id is built with its default (INTERACTIVE) cost; to tune the cost,
     * use {@see Indexer::argon2id()} or construct {@see Argon2id} directly.
     */
    public function index(): BlindIndex
    {
        return match ($this) {
            self::Blake2b => new Blake2b(),
            self::Argon2id => new Argon2id(),
        };
    }
}
