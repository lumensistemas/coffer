<?php

declare(strict_types=1);

namespace LumenSistemas\Coffer;

use JsonSerializable;
use LumenSistemas\Coffer\Contracts\Aead;
use LumenSistemas\Coffer\Contracts\Cipher;
use LumenSistemas\Coffer\Contracts\Encoding;
use LumenSistemas\Coffer\Encoding\Raw;
use LumenSistemas\Coffer\Exception\DecryptionFailedException;
use LumenSistemas\Coffer\Exception\KeyProtectionException;
use LumenSistemas\Coffer\Exception\MalformedMessageException;
use SensitiveParameter;

/**
 * High-level API: self-describing, encoded messages.
 *
 * Envelope layout (before encoding):
 *
 *     version (1 byte) || algo id (1 byte) || cipher payload
 *
 * The header lets {@see decrypt()} pick the right cipher automatically and
 * leaves room to evolve the format without breaking old messages. For raw,
 * headerless, interop-friendly bytes use the {@see Cipher} classes directly.
 *
 * Because a Coffer wraps a {@see Key}, it is deliberately hostile to accidental
 * disclosure — exactly like {@see Key} itself. It cannot be (un)serialized,
 * cloned, JSON-encoded, or round-tripped through `var_export()`, and its debug
 * output redacts the key (see the matching guards below). It does not, however,
 * *own* the key: the caller keeps responsibility for {@see Key::wipe()}.
 */
final readonly class Coffer implements JsonSerializable
{
    public const int VERSION = 1;
    private const int HEADER_BYTES = 2;

    private Cipher $cipher;
    private Encoding $encoding;

    /**
     * @param Algo $algo cipher used for {@see encrypt()} and stamped into the header
     * @param Key $key the 32-byte key for both encryption and decryption
     * @param null|Encoding $encoding text encoding for the returned/accepted message; raw binary by default
     */
    public function __construct(
        private Algo $algo,
        private Key $key,
        ?Encoding $encoding = null,
    ) {
        $this->cipher = $algo->cipher();
        $this->encoding = $encoding ?? new Raw();
    }

    /**
     * Block serialization (modern path): a Coffer wraps a {@see Key}, so it must
     * never be written to a serialized blob, cache, session, or queue payload.
     *
     * @throws KeyProtectionException
     * @return never
     */
    public function __serialize(): array
    {
        throw new KeyProtectionException('A Coffer cannot be serialized.');
    }

    /**
     * Block deserialization (modern path).
     *
     * @param array<array-key, mixed> $data
     *
     * @throws KeyProtectionException
     */
    public function __unserialize(array $data): void
    {
        throw new KeyProtectionException('A Coffer cannot be unserialized.');
    }

    /**
     * Block serialization (legacy path) for engines/extensions that bypass __serialize.
     *
     * @throws KeyProtectionException
     * @return never
     */
    public function __sleep(): array
    {
        throw new KeyProtectionException('A Coffer cannot be serialized.');
    }

    /**
     * Block deserialization (legacy path).
     *
     * @throws KeyProtectionException
     */
    public function __wakeup(): void
    {
        throw new KeyProtectionException('A Coffer cannot be unserialized.');
    }

    /**
     * Block var_export() round-tripping, which would otherwise emit the wrapped key.
     *
     * @param array<array-key, mixed> $state
     *
     * @throws KeyProtectionException
     */
    public static function __set_state(array $state): self
    {
        throw new KeyProtectionException('A Coffer cannot be exported via var_export().');
    }

    /**
     * Block cloning so the wrapped key is never silently duplicated into a second
     * facade that escapes the caller's control.
     *
     * @throws KeyProtectionException
     */
    public function __clone(): void
    {
        throw new KeyProtectionException('A Coffer cannot be cloned.');
    }

    /**
     * Redact the wrapped key from debug output (var_dump, dd, debuggers), leaving
     * only the non-secret configuration visible.
     *
     * @return array<string, string>
     */
    public function __debugInfo(): array
    {
        return [
            'algo' => $this->algo->name,
            'encoding' => $this->encoding::class,
            'key' => '[redacted]',
        ];
    }

    /**
     * Block JSON encoding: a Coffer must never be emitted in an API response,
     * log line, or JSON payload.
     *
     * @throws KeyProtectionException
     * @return never
     */
    public function jsonSerialize(): mixed
    {
        throw new KeyProtectionException('A Coffer cannot be JSON-encoded.');
    }

    /**
     * Build a facade backed by XSalsa20-Poly1305 (no AAD support).
     */
    public static function xsalsa(Key $key, ?Encoding $encoding = null): self
    {
        return new self(Algo::XSalsa20Poly1305, $key, $encoding);
    }

    /**
     * Build a facade backed by XChaCha20-Poly1305-IETF (AAD supported).
     */
    public static function xchacha(Key $key, ?Encoding $encoding = null): self
    {
        return new self(Algo::XChaCha20Poly1305Ietf, $key, $encoding);
    }

    /**
     * Generate a fresh random key usable with any algorithm (all use 32-byte keys).
     */
    public static function generateKey(): Key
    {
        return Key::generate();
    }

    /**
     * Encrypt a plaintext into a self-describing, encoded message.
     *
     * The message carries a version + algorithm header, so {@see decrypt()} needs
     * no out-of-band knowledge of which cipher produced it.
     *
     * @param string $plaintext arbitrary binary data (the empty string is valid)
     * @param string $aad Optional associated data; authenticated, not encrypted.
     *                    Must be supplied identically to {@see decrypt()}.
     *
     * @throws MalformedMessageException when $aad is non-empty but this facade's cipher is not an AEAD
     * @return string the encoded `version || algo || nonce || ciphertext || tag` envelope
     */
    public function encrypt(#[SensitiveParameter] string $plaintext, #[SensitiveParameter] string $aad = ''): string
    {
        $header = chr(self::VERSION).chr($this->algo->value);

        return $this->encoding->encode($header.$this->cipherEncrypt($plaintext, $aad));
    }

    /**
     * Decode, verify, and decrypt a message produced by {@see encrypt()}.
     *
     * The cipher is selected from the envelope header, not from this facade's
     * configured algorithm — only the key and (if any) the AAD must match.
     *
     * @param string $message an encoded envelope
     * @param string $aad the same associated data supplied at encryption time
     *
     * @throws MalformedMessageException when the encoding, header, version, or algorithm id is invalid,
     *                                   or $aad is non-empty for a non-AEAD message
     * @throws DecryptionFailedException when authentication fails: tampering, wrong key, or AAD mismatch
     * @return string the recovered plaintext
     */
    public function decrypt(string $message, #[SensitiveParameter] string $aad = ''): string
    {
        $framed = $this->encoding->decode($message);

        if (mb_strlen($framed, '8bit') < self::HEADER_BYTES) {
            throw new MalformedMessageException('Envelope too short to contain a header.');
        }

        $version = ord($framed[0]);

        if ($version !== self::VERSION) {
            throw new MalformedMessageException(sprintf('Unsupported envelope version %d.', $version));
        }

        $algo = Algo::tryFrom(ord($framed[1]));

        if ($algo === null) {
            throw new MalformedMessageException(sprintf('Unknown algorithm id %d.', ord($framed[1])));
        }

        return $this->cipherDecrypt($algo->cipher(), mb_substr($framed, self::HEADER_BYTES, null, '8bit'), $aad);
    }

    private function cipherEncrypt(#[SensitiveParameter] string $plaintext, #[SensitiveParameter] string $aad): string
    {
        if ($aad === '') {
            return $this->cipher->encrypt($plaintext, $this->key);
        }

        if (!$this->cipher instanceof Aead) {
            throw new MalformedMessageException($this->algo->name.' does not support associated data.');
        }

        return $this->cipher->encryptWithAad($plaintext, $aad, $this->key);
    }

    private function cipherDecrypt(Cipher $cipher, string $payload, #[SensitiveParameter] string $aad): string
    {
        if ($aad === '') {
            return $cipher->decrypt($payload, $this->key);
        }

        if (!$cipher instanceof Aead) {
            throw new MalformedMessageException('Message cipher does not support associated data.');
        }

        return $cipher->decryptWithAad($payload, $aad, $this->key);
    }
}
