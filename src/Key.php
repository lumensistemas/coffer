<?php

declare(strict_types=1);

namespace LumenSistemas\Coffer;

use LumenSistemas\Coffer\Contracts\Encoding;
use LumenSistemas\Coffer\Encoding\Raw;
use JsonSerializable;
use LumenSistemas\Coffer\Exception\InvalidKeyException;
use LumenSistemas\Coffer\Exception\KeyProtectionException;
use SensitiveParameter;

/**
 * An immutable 32-byte symmetric key.
 *
 * Both supported ciphers use a 256-bit key (SODIUM_CRYPTO_SECRETBOX_KEYBYTES ===
 * SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_KEYBYTES === 32), so a single value
 * object serves both.
 *
 * The class is deliberately hostile to accidental disclosure:
 *
 *  - the constructor parameter is {@see SensitiveParameter}, so the key never
 *    appears in stack traces;
 *  - it cannot be (un)serialized — `serialize()`, `__sleep`, `__wakeup`, and
 *    `var_export()` round-tripping all throw {@see KeyProtectionException};
 *  - `var_dump()`/debug output is redacted via {@see __debugInfo()};
 *  - `json_encode()` throws via {@see jsonSerialize()};
 *  - it cannot be cloned ({@see __clone()} throws), so the material is never
 *    silently duplicated;
 *  - the material is zeroed in {@see wipe()} and on destruction.
 *
 * Material only leaves through the explicit {@see bytes()} / {@see toString()}
 * accessors. There is intentionally no `__toString()`, so accidental string
 * interpolation cannot expose the key.
 */
final class Key implements JsonSerializable
{
    public const int BYTES = 32;

    // Not readonly: wipe() zeroes it in place via sodium_memzero (by-ref),
    // which also nulls the reference — hence the nullable type.
    private function __construct(
        #[SensitiveParameter]
        private ?string $bytes,
    ) {}

    public function __destruct()
    {
        $this->wipe();
    }

    /**
     * Block serialization (modern path): the key must never be written to a
     * serialized blob, cache, session, or queue payload.
     *
     * @return never
     *
     * @throws KeyProtectionException
     */
    public function __serialize(): array
    {
        throw new KeyProtectionException('A Key cannot be serialized.');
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
        throw new KeyProtectionException('A Key cannot be unserialized.');
    }

    /**
     * Block serialization (legacy path) for engines/extensions that bypass __serialize.
     *
     * @return never
     *
     * @throws KeyProtectionException
     */
    public function __sleep(): array
    {
        throw new KeyProtectionException('A Key cannot be serialized.');
    }

    /**
     * Block deserialization (legacy path).
     *
     * @throws KeyProtectionException
     */
    public function __wakeup(): void
    {
        throw new KeyProtectionException('A Key cannot be unserialized.');
    }

    /**
     * Block var_export() round-tripping, which would otherwise emit the raw bytes.
     *
     * @param array<array-key, mixed> $state
     *
     * @throws KeyProtectionException
     */
    public static function __set_state(array $state): self
    {
        throw new KeyProtectionException('A Key cannot be exported via var_export().');
    }

    /**
     * Block JSON encoding: the key must never be emitted in an API response,
     * log line, or JSON payload.
     *
     * @return never
     *
     * @throws KeyProtectionException
     */
    public function jsonSerialize(): mixed
    {
        throw new KeyProtectionException('A Key cannot be JSON-encoded.');
    }

    /**
     * Block cloning so the secret is never silently duplicated into a second
     * lifetime that escapes {@see wipe()}.
     *
     * @throws KeyProtectionException
     */
    public function __clone(): void
    {
        throw new KeyProtectionException('A Key cannot be cloned.');
    }

    /**
     * Redact the key material from debug output (var_dump, dd, debuggers).
     *
     * @return array<string, string>
     */
    public function __debugInfo(): array
    {
        return ['bytes' => $this->bytes === null ? '[wiped]' : '[redacted]'];
    }

    /**
     * Wrap raw key material (must be exactly 32 bytes).
     *
     * @throws InvalidKeyException
     */
    public static function fromBytes(#[SensitiveParameter] string $bytes): self
    {
        $len = mb_strlen($bytes, '8bit');

        if ($len !== self::BYTES) {
            throw new InvalidKeyException(sprintf('Key must be exactly %d bytes, got %d.', self::BYTES, $len));
        }

        return new self($bytes);
    }

    /**
     * Decode a key from its textual encoding (raw by default).
     *
     * @throws InvalidKeyException
     */
    public static function fromString(#[SensitiveParameter] string $encoded, ?Encoding $encoding = null): self
    {
        return self::fromBytes(($encoding ?? new Raw())->decode($encoded));
    }

    /**
     * Generate a fresh cryptographically-random key.
     */
    public static function generate(): self
    {
        return new self(random_bytes(self::BYTES));
    }

    /**
     * The raw 32-byte key material.
     *
     * Handle with care: prefer passing the {@see Key} object around and call
     * {@see wipe()} when done rather than copying these bytes into other variables.
     */
    public function bytes(): string
    {
        if ($this->bytes === null) {
            throw new InvalidKeyException('Key has been wiped and can no longer be used.');
        }

        return $this->bytes;
    }

    /**
     * Render the key in a textual encoding for storage or transport.
     *
     * @param null|Encoding $encoding Target encoding; raw binary by default.
     *                                Pair with {@see fromString()} using the same encoding.
     */
    public function toString(?Encoding $encoding = null): string
    {
        return ($encoding ?? new Raw())->encode($this->bytes());
    }

    /**
     * Zero the underlying key material in place.
     *
     * Best-effort defence against the key lingering in memory. After this the
     * instance must not be used again. Note it cannot reach copies already made
     * via {@see bytes()} or {@see toString()}.
     */
    public function wipe(): void
    {
        if ($this->bytes !== null) {
            sodium_memzero($this->bytes);
            $this->bytes = null;
        }
    }
}
