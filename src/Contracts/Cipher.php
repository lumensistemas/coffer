<?php

declare(strict_types=1);

namespace LumenSistemas\Coffer\Contracts;

use LumenSistemas\Coffer\Exception\DecryptionFailedException;
use LumenSistemas\Coffer\Exception\MalformedMessageException;
use LumenSistemas\Coffer\Key;
use SensitiveParameter;

/**
 * A symmetric authenticated cipher (AEAD or secretbox-style).
 *
 * Implementations are stateless and produce a self-contained message — a fresh
 * random nonce is generated per call and prepended to the ciphertext — so
 * callers never generate, store, or reuse nonces themselves. Output is raw,
 * headerless binary intended for interop with other libsodium implementations;
 * for self-describing, encodable messages use {@see \LumenSistemas\Coffer\Coffer}.
 */
interface Cipher
{
    /**
     * Encrypt a plaintext under the given key.
     *
     * @param string $plaintext arbitrary binary data (the empty string is valid)
     * @param Key $key the 32-byte symmetric key
     *
     * @return string raw binary message laid out as `nonce || ciphertext || tag`
     */
    public function encrypt(#[SensitiveParameter] string $plaintext, Key $key): string;

    /**
     * Verify and decrypt a message produced by {@see encrypt()} under the same key.
     *
     * @param string $message raw binary message (`nonce || ciphertext || tag`)
     * @param Key $key the key the message was encrypted under
     *
     * @throws MalformedMessageException when $message is shorter than a valid nonce + tag
     * @throws DecryptionFailedException when authentication fails: tampered ciphertext or wrong key
     * @return string the recovered plaintext
     */
    public function decrypt(string $message, Key $key): string;

    /**
     * Generate a fresh, cryptographically-random key valid for this cipher.
     */
    public function generateKey(): Key;
}
