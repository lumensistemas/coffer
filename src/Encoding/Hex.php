<?php

declare(strict_types=1);

namespace LumenSistemas\Coffer\Encoding;

use LumenSistemas\Coffer\Contracts\Encoding;
use LumenSistemas\Coffer\Exception\MalformedMessageException;
use SodiumException;

/**
 * Lowercase hexadecimal (base16).
 *
 * Uses libsodium's constant-time conversion helpers, so timing does not leak
 * information about the encoded bytes — relevant when encoding key material.
 * Doubles the byte length; prefer {@see Base64Url} when size matters.
 */
final class Hex implements Encoding
{
    /**
     * {@inheritDoc}
     */
    public function encode(string $binary): string
    {
        return sodium_bin2hex($binary);
    }

    /**
     * {@inheritDoc}
     */
    public function decode(string $text): string
    {
        try {
            return sodium_hex2bin($text);
        } catch (SodiumException $e) {
            throw new MalformedMessageException('Invalid hex input.', $e->getCode(), previous: $e);
        }
    }
}
