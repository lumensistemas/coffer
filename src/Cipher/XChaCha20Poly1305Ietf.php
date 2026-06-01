<?php

declare(strict_types=1);

namespace LumenSistemas\Coffer\Cipher;

use LumenSistemas\Coffer\Contracts\Aead;
use LumenSistemas\Coffer\Exception\DecryptionFailedException;
use LumenSistemas\Coffer\Exception\MalformedMessageException;
use LumenSistemas\Coffer\Key;
use SensitiveParameter;

/**
 * XChaCha20-Poly1305-IETF AEAD via libsodium's crypto_aead_xchacha20poly1305_ietf.
 *
 * Raw, headerless message layout: `nonce (24 bytes) || ciphertext || tag (16 bytes)`.
 * The 24-byte (192-bit) extended nonce is large enough to be generated randomly
 * per message without practical collision risk, so no counter management is
 * needed. Supports authenticated associated data (AAD); the plain
 * {@see encrypt()}/{@see decrypt()} methods are the AAD-less special case.
 *
 * @see https://doc.libsodium.org/secret-key_cryptography/aead/chacha20-poly1305/xchacha20-poly1305_construction
 */
final class XChaCha20Poly1305Ietf implements Aead
{
    /** Nonce length in bytes (24). */
    public const int NONCE_BYTES = SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_NPUBBYTES;

    /**
     * {@inheritDoc}
     */
    public function encrypt(#[SensitiveParameter] string $plaintext, Key $key): string
    {
        return $this->encryptWithAad($plaintext, '', $key);
    }

    /**
     * {@inheritDoc}
     */
    public function decrypt(string $message, Key $key): string
    {
        return $this->decryptWithAad($message, '', $key);
    }

    /**
     * {@inheritDoc}
     */
    public function encryptWithAad(#[SensitiveParameter] string $plaintext, #[SensitiveParameter] string $aad, Key $key): string
    {
        $nonce = random_bytes(self::NONCE_BYTES);

        return $nonce.sodium_crypto_aead_xchacha20poly1305_ietf_encrypt(
            $plaintext,
            $aad,
            $nonce,
            $key->bytes(),
        );
    }

    /**
     * {@inheritDoc}
     */
    public function decryptWithAad(string $message, #[SensitiveParameter] string $aad, Key $key): string
    {
        if (mb_strlen($message, '8bit') < self::NONCE_BYTES + SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_ABYTES) {
            throw new MalformedMessageException('Message too short for XChaCha20-Poly1305-IETF.');
        }

        $nonce = mb_substr($message, 0, self::NONCE_BYTES, '8bit');
        $cipher = mb_substr($message, self::NONCE_BYTES, null, '8bit');

        $plain = sodium_crypto_aead_xchacha20poly1305_ietf_decrypt(
            $cipher,
            $aad,
            $nonce,
            $key->bytes(),
        );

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
        return Key::fromBytes(sodium_crypto_aead_xchacha20poly1305_ietf_keygen());
    }
}
