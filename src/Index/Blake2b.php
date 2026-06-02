<?php

declare(strict_types=1);

namespace LumenSistemas\Coffer\Index;

use LumenSistemas\Coffer\Concerns\FramesIndexInput;
use LumenSistemas\Coffer\Contracts\BlindIndex;
use LumenSistemas\Coffer\Exception\InvalidBlindIndexException;
use LumenSistemas\Coffer\Key;
use SensitiveParameter;

/**
 * BLAKE2b keyed-hash blind index via libsodium's crypto_generichash.
 *
 * Fast and the right default for high-entropy fields (email addresses, full
 * names, account numbers) where an attacker cannot realistically enumerate the
 * possible plaintexts. The key is bound in as the hash key, so the digest is
 * unforgeable without it; the per-field context is mixed into the message.
 *
 * For low-entropy, guessable fields (phone numbers, dates of birth, national
 * IDs) prefer {@see Argon2id}, whose deliberate slowness blunts offline guessing
 * should the key ever leak — something a fast hash like BLAKE2b cannot do.
 *
 * @see https://doc.libsodium.org/hashing/generic_hashing
 */
final class Blake2b implements BlindIndex
{
    use FramesIndexInput;
    /** Smallest permitted output length in bytes (16). */
    public const int MIN_LENGTH = SODIUM_CRYPTO_GENERICHASH_BYTES_MIN;

    /** Largest permitted output length in bytes (64). */
    public const int MAX_LENGTH = SODIUM_CRYPTO_GENERICHASH_BYTES_MAX;

    /**
     * {@inheritDoc}
     */
    public function compute(#[SensitiveParameter] string $input, Key $key, int $length, string $context = ''): string
    {
        if ($length < self::MIN_LENGTH || $length > self::MAX_LENGTH) {
            throw new InvalidBlindIndexException(sprintf('BLAKE2b blind index length must be between %d and %d bytes, got %d.', self::MIN_LENGTH, self::MAX_LENGTH, $length));
        }

        return sodium_crypto_generichash(self::frame($context, $input), $key->bytes(), $length);
    }
}
