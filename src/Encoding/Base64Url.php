<?php

declare(strict_types=1);

namespace LumenSistemas\Coffer\Encoding;

use LumenSistemas\Coffer\Contracts\Encoding;
use LumenSistemas\Coffer\Exception\MalformedMessageException;
use SodiumException;

/**
 * URL-safe, unpadded base64 (RFC 4648 §5).
 *
 * Uses libsodium's constant-time conversion helpers, so timing does not leak
 * information about the encoded bytes — relevant when encoding key material.
 * Output uses the `-` and `_` alphabet with no `=` padding, safe to drop into
 * URLs, filenames, and JSON without escaping.
 */
final class Base64Url implements Encoding
{
    private const int VARIANT = SODIUM_BASE64_VARIANT_URLSAFE_NO_PADDING;

    /**
     * {@inheritDoc}
     */
    public function encode(string $binary): string
    {
        return sodium_bin2base64($binary, self::VARIANT);
    }

    /**
     * {@inheritDoc}
     */
    public function decode(string $text): string
    {
        try {
            return sodium_base642bin($text, self::VARIANT);
        } catch (SodiumException $e) {
            throw new MalformedMessageException('Invalid base64url input.', $e->getCode(), previous: $e);
        }
    }
}
