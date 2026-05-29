<?php

declare(strict_types=1);

namespace LumenSistemas\Coffer\Contracts;

use LumenSistemas\Coffer\Exception\MalformedMessageException;

/**
 * A reversible text encoding for binary blobs (keys and envelopes).
 *
 * Implementations MUST be lossless round-trips: `decode(encode($x)) === $x` for
 * every binary string $x. They carry no secret state and apply no compression
 * or encryption — encoding only changes the alphabet, never the entropy.
 */
interface Encoding
{
    /**
     * Encode raw binary into this encoding's text alphabet.
     *
     * @param string $binary arbitrary binary data
     *
     * @return string the encoded text
     */
    public function encode(string $binary): string;

    /**
     * Decode text previously produced by {@see encode()} back to raw binary.
     *
     * @param string $text text in this encoding's alphabet
     *
     * @throws MalformedMessageException when $text is not valid for this encoding
     * @return string the decoded binary
     */
    public function decode(string $text): string;
}
