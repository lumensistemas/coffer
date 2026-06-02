<?php

declare(strict_types=1);

namespace LumenSistemas\Coffer\Concerns;

/**
 * Unambiguous domain-separation framing for blind-index inputs.
 *
 * A blind index folds a per-field context label in front of the value. Naive
 * concatenation is unsafe: `("ab", "c")` and `("a", "bc")` would both hash
 * `"abc"` and collide across fields. Length-prefixing the context removes the
 * ambiguity, so a value indexed under one field can never match another.
 */
trait FramesIndexInput
{
    /**
     * Frame a context + input pair into a single, collision-free byte string.
     */
    private static function frame(string $context, string $input): string
    {
        return pack('N', mb_strlen($context, '8bit')).$context.$input;
    }
}
