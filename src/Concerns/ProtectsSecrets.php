<?php

declare(strict_types=1);

namespace LumenSistemas\Coffer\Concerns;

use LumenSistemas\Coffer\Exception\KeyProtectionException;

/**
 * Makes a secret-bearing value object hostile to accidental disclosure.
 *
 * Any object that wraps key material — {@see \LumenSistemas\Coffer\Key} and the
 * facades that hold one — must never leak through serialization, cloning, JSON,
 * or `var_export()`. This trait centralises those guards so every such type
 * fails the same way; each using class still defines its own {@see __debugInfo()}
 * (the safe, redacted view differs per type) and any wiping it needs.
 */
trait ProtectsSecrets
{
    /**
     * Block serialization (modern path): the secret must never be written to a
     * serialized blob, cache, session, or queue payload.
     *
     * @throws KeyProtectionException
     * @return never
     */
    public function __serialize(): array
    {
        throw self::disclosure('serialized');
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
        throw self::disclosure('unserialized');
    }

    /**
     * Block serialization (legacy path) for engines/extensions that bypass __serialize.
     *
     * @throws KeyProtectionException
     * @return never
     */
    public function __sleep(): array
    {
        throw self::disclosure('serialized');
    }

    /**
     * Block deserialization (legacy path).
     *
     * @throws KeyProtectionException
     */
    public function __wakeup(): void
    {
        throw self::disclosure('unserialized');
    }

    /**
     * Block var_export() round-tripping, which would otherwise emit the raw material.
     *
     * @param array<array-key, mixed> $state
     *
     * @throws KeyProtectionException
     */
    public static function __set_state(array $state): self
    {
        throw self::disclosure('exported via var_export()');
    }

    /**
     * Block cloning so the secret is never silently duplicated into a second
     * lifetime that escapes the owner's control.
     *
     * @throws KeyProtectionException
     */
    public function __clone(): void
    {
        throw self::disclosure('cloned');
    }

    /**
     * Block JSON encoding: the secret must never be emitted in an API response,
     * log line, or JSON payload.
     *
     * @throws KeyProtectionException
     * @return never
     */
    public function jsonSerialize(): mixed
    {
        throw self::disclosure('JSON-encoded');
    }

    /**
     * Compose a refusal naming the concrete type, e.g. "A Key cannot be cloned.".
     */
    private static function disclosure(string $action): KeyProtectionException
    {
        $class = static::class;
        $name = ($pos = mb_strrpos($class, '\\')) === false ? $class : mb_substr($class, $pos + 1);

        return new KeyProtectionException(sprintf('A %s cannot be %s.', $name, $action));
    }
}
