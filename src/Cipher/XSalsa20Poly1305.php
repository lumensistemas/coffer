<?php

declare(strict_types=1);

namespace LumenSistemas\Coffer\Cipher;

use LumenSistemas\Coffer\Contracts\Cipher;
use LumenSistemas\Coffer\Exception\DecryptionFailedException;
use LumenSistemas\Coffer\Exception\MalformedMessageException;
use LumenSistemas\Coffer\Key;
use SensitiveParameter;

/**
 * XSalsa20-Poly1305 authenticated encryption via libsodium's crypto_secretbox.
 *
 * Raw, headerless message layout: `nonce (24 bytes) || ciphertext || MAC (16 bytes)`.
 * The 24-byte (192-bit) nonce is large enough to be generated randomly per
 * message without practical collision risk, so no counter management is needed.
 *
 * This construction does NOT authenticate associated data; use
 * {@see XChaCha20Poly1305Ietf} when you need AAD.
 *
 * @see https://doc.libsodium.org/secret-key_cryptography/secretbox
 */
final class XSalsa20Poly1305 implements Cipher
{
    /** Nonce length in bytes (24). */
    public const int NONCE_BYTES = SODIUM_CRYPTO_SECRETBOX_NONCEBYTES;

    /**
     * {@inheritDoc}
     */
    public function encrypt(#[SensitiveParameter] string $plaintext, Key $key): string
    {
        $nonce = random_bytes(self::NONCE_BYTES);

        return $nonce.sodium_crypto_secretbox($plaintext, $nonce, $key->bytes());
    }

    /**
     * {@inheritDoc}
     */
    public function decrypt(string $message, Key $key): string
    {
        if (mb_strlen($message, '8bit') < self::NONCE_BYTES + SODIUM_CRYPTO_SECRETBOX_MACBYTES) {
            throw new MalformedMessageException('Message too short for XSalsa20-Poly1305.');
        }

        $nonce = mb_substr($message, 0, self::NONCE_BYTES, '8bit');
        $cipher = mb_substr($message, self::NONCE_BYTES, null, '8bit');

        $plain = sodium_crypto_secretbox_open($cipher, $nonce, $key->bytes());

        if ($plain === false) {
            throw new DecryptionFailedException('Unable to decrypt message.');
        }

        return $plain;
    }

    /**
     * {@inheritDoc}
     */
    public function generateKey(): Key
    {
        return Key::fromBytes(sodium_crypto_secretbox_keygen());
    }
}
