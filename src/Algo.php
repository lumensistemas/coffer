<?php

declare(strict_types=1);

namespace LumenSistemas\Coffer;

use LumenSistemas\Coffer\Cipher\XChaCha20Poly1305Ietf;
use LumenSistemas\Coffer\Cipher\XSalsa20Poly1305;
use LumenSistemas\Coffer\Contracts\Cipher;

/**
 * Cipher identifiers written into the {@see Coffer} envelope header.
 *
 * The integer backing value is persisted in every message that cipher produces,
 * so it is part of the wire format: never renumber or reuse an existing case,
 * and only ever append new ones. {@see Coffer::decrypt()} maps the byte back to
 * a case to select the right cipher (see {@see Coffer}).
 */
enum Algo: int
{
    case XSalsa20Poly1305 = 1;
    case XChaCha20Poly1305Ietf = 2;

    /**
     * Construct a fresh, stateless cipher instance for this algorithm.
     */
    public function cipher(): Cipher
    {
        return match ($this) {
            self::XSalsa20Poly1305 => new XSalsa20Poly1305(),
            self::XChaCha20Poly1305Ietf => new XChaCha20Poly1305Ietf(),
        };
    }
}
