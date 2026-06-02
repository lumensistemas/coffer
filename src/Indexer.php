<?php

declare(strict_types=1);

namespace LumenSistemas\Coffer;

use JsonSerializable;
use LumenSistemas\Coffer\Concerns\ProtectsSecrets;
use LumenSistemas\Coffer\Contracts\BlindIndex;
use LumenSistemas\Coffer\Contracts\Encoding;
use LumenSistemas\Coffer\Encoding\Hex;
use LumenSistemas\Coffer\Index\Argon2id;
use LumenSistemas\Coffer\Index\Blake2b;
use SensitiveParameter;

/**
 * High-level API for blind indexes — the searchable counterpart to {@see Coffer}.
 *
 * A blind index is a deterministic, keyed digest of a plaintext that you store
 * beside the Coffer-encrypted value. The ciphertext stays opaque; the index lets
 * the database answer `WHERE column_bidx = ?` without ever decrypting anything:
 *
 *     $cipher  = Coffer::xchacha($encryptionKey);
 *     $email   = Indexer::blake2b($indexKey, context: 'users.email');
 *
 *     $row['email_enc']  = $cipher->encrypt($plaintextEmail);   // the real value
 *     $row['email_bidx'] = $email->of($plaintextEmail);         // the search handle
 *     // later: SELECT ... WHERE email_bidx = :bidx  bind $email->of($query)
 *
 * Pick the algorithm by the field's entropy: {@see Blake2b()} for high-entropy
 * values, {@see Argon2id()} for low-entropy, guessable ones. Two rules keep an
 * index safe: the `$key` MUST be distinct from the encryption key, and each
 * field MUST use its own `$context`, or indexes can be correlated across columns.
 *
 * Because it wraps a {@see Key}, an Indexer is — like {@see Coffer} — hostile to
 * accidental disclosure: it cannot be (un)serialized, cloned, JSON-encoded, or
 * round-tripped through `var_export()`, and its debug output redacts the key.
 * It does not own the key; the caller remains responsible for {@see Key::wipe()}.
 *
 * Caveat shared by every blind index: it leaks equality. Equal plaintexts give
 * equal indexes, and hashes can collide, so treat a match as a candidate set —
 * always confirm against the decrypted value rather than trusting the index alone.
 */
final readonly class Indexer implements JsonSerializable
{
    use ProtectsSecrets;

    /** Default output length in bytes (128 bits): compact and collision-resistant. */
    public const int DEFAULT_LENGTH = 16;

    private Encoding $encoding;

    /**
     * @param BlindIndex $index the digest primitive; prefer the {@see Blake2b()}/{@see Argon2id()} constructors
     * @param Key $key the blind-index key; MUST differ from the encryption key
     * @param null|Encoding $encoding text encoding for the returned index; hex by default (DB-column friendly)
     * @param string $context per-field domain-separation label, stamped into every index this instance produces
     * @param int $length output length in bytes passed through to the primitive
     */
    public function __construct(
        private BlindIndex $index,
        private Key $key,
        ?Encoding $encoding = null,
        private string $context = '',
        private int $length = self::DEFAULT_LENGTH,
    ) {
        $this->encoding = $encoding ?? new Hex();
    }

    /**
     * Redact the wrapped key from debug output, leaving only the non-secret
     * configuration visible.
     *
     * @return array<string, int|string>
     */
    public function __debugInfo(): array
    {
        $class = $this->index::class;

        return [
            'index' => ($pos = mb_strrpos($class, '\\')) === false ? $class : mb_substr($class, $pos + 1),
            'encoding' => $this->encoding::class,
            'context' => $this->context,
            'length' => $this->length,
            'key' => '[redacted]',
        ];
    }

    /**
     * Build a BLAKE2b-backed indexer for high-entropy fields (email, name, account no.).
     */
    public static function blake2b(
        Key $key,
        ?Encoding $encoding = null,
        string $context = '',
        int $length = self::DEFAULT_LENGTH,
    ): self {
        return new self(new Blake2b(), $key, $encoding, $context, $length);
    }

    /**
     * Build an Argon2id-backed indexer for low-entropy, guessable fields (phone, DOB, national ID).
     *
     * The cost defaults to libsodium's INTERACTIVE preset because the index is
     * recomputed on every write and every search; raise it for more sensitive
     * data, but remember a stored index only matches when recomputed at the same
     * cost, so changing it invalidates existing values.
     */
    public static function argon2id(
        Key $key,
        ?Encoding $encoding = null,
        string $context = '',
        int $length = self::DEFAULT_LENGTH,
        int $opsLimit = SODIUM_CRYPTO_PWHASH_OPSLIMIT_INTERACTIVE,
        int $memLimit = SODIUM_CRYPTO_PWHASH_MEMLIMIT_INTERACTIVE,
    ): self {
        return new self(new Argon2id($opsLimit, $memLimit), $key, $encoding, $context, $length);
    }

    /**
     * Generate a fresh random key for blind indexing (32 bytes, like any Coffer key).
     *
     * Use a different key per purpose: never reuse your encryption key here.
     */
    public static function generateKey(): Key
    {
        return Key::generate();
    }

    /**
     * Compute the encoded blind index for a value.
     *
     * Deterministic: the same value (under this instance's key, context, and
     * length) always returns the same string, which is what makes equality search
     * work. Feed both the value being stored and the value being searched for
     * through the same instance.
     *
     * @param string $value the plaintext to index (the empty string is valid)
     *
     * @return string the encoded index, ready to store or bind into a query
     */
    public function of(#[SensitiveParameter] string $value): string
    {
        return $this->encoding->encode($this->index->compute($value, $this->key, $this->length, $this->context));
    }
}
