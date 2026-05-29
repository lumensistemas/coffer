<?php

declare(strict_types=1);

namespace LumenSistemas\Coffer\Encoding;

use LumenSistemas\Coffer\Contracts\Encoding;

/**
 * Identity encoding: raw binary passed through unchanged.
 *
 * The default. Use it when the message is stored or transmitted as bytes and
 * does not need to survive a text-only channel.
 */
final class Raw implements Encoding
{
    /**
     * {@inheritDoc}
     */
    public function encode(string $binary): string
    {
        return $binary;
    }

    /**
     * {@inheritDoc}
     *
     * Always succeeds: every byte string is valid raw input.
     */
    public function decode(string $text): string
    {
        return $text;
    }
}
