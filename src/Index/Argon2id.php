<?php

declare(strict_types=1);

namespace LumenSistemas\Coffer\Index;

use LumenSistemas\Coffer\Concerns\FramesIndexInput;
use LumenSistemas\Coffer\Contracts\BlindIndex;
use LumenSistemas\Coffer\Exception\InvalidBlindIndexException;
use LumenSistemas\Coffer\Key;
use SensitiveParameter;

/**
 * Argon2id memory-hard blind index via libsodium's crypto_pwhash.
 *
 * Built for low-entropy, guessable fields (phone numbers, dates of birth,
 * national IDs). A fast hash over such a field is brute-forceable offline if the
 * key leaks — the attacker simply hashes every candidate. Argon2id makes each
 * guess deliberately slow and memory-hungry, so that attack stays expensive.
 *
 * Argon2id requires a salt, but a blind index must be deterministic, so a random
 * salt is impossible. Instead both the password and the salt are derived as
 * domain-separated keyed BLAKE2b hashes of the framed input: the secret key is
 * therefore bound into the result twice (crypto_pwhash itself takes no key), the
 * salt is unique per value yet reproducible, and equal inputs map to equal
 * digests — exactly what an equality search needs.
 *
 * The cost parameters are fixed per instance because they change the output:
 * a stored index can only be matched by recomputing it with the same cost.
 * They default to libsodium's INTERACTIVE preset, since the index is recomputed
 * on every write AND every search query; raise them for more sensitive data.
 *
 * @see https://doc.libsodium.org/password_hashing/default_phf
 */
final class Argon2id implements BlindIndex
{
    use FramesIndexInput;
    // libsodium's crypto_pwhash minimums. The C library defines these, but PHP's
    // sodium extension does not surface them as constants, so mirror them here.

    /** Smallest permitted output length in bytes (crypto_pwhash_BYTES_MIN). */
    public const int MIN_LENGTH = 16;

    /** Smallest permitted ops limit (crypto_pwhash_OPSLIMIT_MIN). */
    public const int MIN_OPS_LIMIT = 1;

    /** Smallest permitted memory limit in bytes (crypto_pwhash_MEMLIMIT_MIN). */
    public const int MIN_MEM_LIMIT = 8192;

    private const string PASSWORD_DOMAIN = 'coffer.argon2id.password';
    private const string SALT_DOMAIN = 'coffer.argon2id.salt';

    /**
     * @param int $opsLimit crypto_pwhash operations limit (CPU cost)
     * @param int $memLimit crypto_pwhash memory limit in bytes
     *
     * @throws InvalidBlindIndexException when a cost limit is below libsodium's minimum
     */
    public function __construct(
        private int $opsLimit = SODIUM_CRYPTO_PWHASH_OPSLIMIT_INTERACTIVE,
        private int $memLimit = SODIUM_CRYPTO_PWHASH_MEMLIMIT_INTERACTIVE,
    ) {
        if ($opsLimit < self::MIN_OPS_LIMIT) {
            throw new InvalidBlindIndexException(sprintf('Argon2id ops limit must be at least %d, got %d.', self::MIN_OPS_LIMIT, $opsLimit));
        }

        if ($memLimit < self::MIN_MEM_LIMIT) {
            throw new InvalidBlindIndexException(sprintf('Argon2id memory limit must be at least %d bytes, got %d.', self::MIN_MEM_LIMIT, $memLimit));
        }
    }

    /**
     * {@inheritDoc}
     */
    public function compute(#[SensitiveParameter] string $input, Key $key, int $length, string $context = ''): string
    {
        if ($length < self::MIN_LENGTH) {
            throw new InvalidBlindIndexException(sprintf('Argon2id blind index length must be at least %d bytes, got %d.', self::MIN_LENGTH, $length));
        }

        $framed = self::frame($context, $input);

        // Both keyed by the secret key, so the output depends on it twice over;
        // the salt is deterministic (searchable) yet unique per value.
        $password = sodium_crypto_generichash(self::PASSWORD_DOMAIN.$framed, $key->bytes());
        $salt = sodium_crypto_generichash(self::SALT_DOMAIN.$framed, $key->bytes(), SODIUM_CRYPTO_PWHASH_SALTBYTES);

        return sodium_crypto_pwhash(
            $length,
            $password,
            $salt,
            $this->opsLimit,
            $this->memLimit,
            SODIUM_CRYPTO_PWHASH_ALG_ARGON2ID13,
        );
    }
}
