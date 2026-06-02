<?php

declare(strict_types=1);

namespace LumenSistemas\Coffer\Contracts;

use LumenSistemas\Coffer\Exception\InvalidBlindIndexException;
use LumenSistemas\Coffer\Key;
use SensitiveParameter;

/**
 * A deterministic, keyed digest of a plaintext, suitable as a blind index.
 *
 * Unlike a {@see Cipher} — which is randomised, so the same plaintext encrypts
 * differently every time — a blind index is DETERMINISTIC: the same
 * `($input, $key, $length, $context)` always yields the same bytes. That is the
 * whole point. It lets a database answer `WHERE column_bidx = ?` against
 * encrypted data without ever decrypting it.
 *
 * The trade-off is inherent and unavoidable: a blind index leaks equality.
 * Identical plaintexts produce identical indexes, so anyone who can read the
 * column can see which rows share a value. Choose the implementation to match
 * the input's entropy — {@see \LumenSistemas\Coffer\Index\Blake2b} for
 * high-entropy fields, {@see \LumenSistemas\Coffer\Index\Argon2id} for
 * low-entropy, guessable ones (it makes offline guessing expensive if the key
 * ever leaks). Implementations are stateless apart from fixed cost parameters.
 *
 * The index key MUST be distinct from any encryption key, and each field should
 * use its own `$context` label so indexes cannot be correlated across columns.
 */
interface BlindIndex
{
    /**
     * Derive the blind index for a value.
     *
     * @param string $input the plaintext to index (the empty string is valid)
     * @param Key $key the keyed-digest key; MUST differ from the encryption key
     * @param int $length output length in bytes; longer means fewer collisions
     * @param string $context a per-field domain-separation label, folded in
     *                        unambiguously so distinct fields never collide
     *
     * @throws InvalidBlindIndexException when $length is outside the algorithm's supported range
     * @return string the raw binary index (deterministic for equal inputs)
     */
    public function compute(
        #[SensitiveParameter]
        string $input,
        Key $key,
        int $length,
        string $context = '',
    ): string;
}
