<?php

declare(strict_types=1);

namespace LumenSistemas\Coffer\Contracts;

use LumenSistemas\Coffer\Exception\DecryptionFailedException;
use LumenSistemas\Coffer\Exception\MalformedMessageException;
use LumenSistemas\Coffer\Key;
use SensitiveParameter;

/**
 * A cipher that additionally authenticates associated data (AAD).
 *
 * The AAD is authenticated but NOT encrypted: it travels with the plaintext
 * integrity guarantee but not its confidentiality, and is never part of the
 * returned message. The exact same AAD must be supplied at decryption time, or
 * authentication fails. Typical AAD: a version tag, record id, or context label
 * that binds the ciphertext to where it is allowed to be used.
 *
 * XSalsa20-Poly1305 (crypto_secretbox) cannot authenticate AAD, so only the
 * IETF AEAD cipher implements this contract.
 */
interface Aead extends Cipher
{
    /**
     * Encrypt a plaintext, binding it to the given associated data.
     *
     * @param string $plaintext arbitrary binary data (the empty string is valid)
     * @param string $aad associated data to authenticate (not encrypted; not stored)
     * @param Key $key the 32-byte symmetric key
     *
     * @return string raw binary message laid out as `nonce || ciphertext || tag`
     */
    public function encryptWithAad(#[SensitiveParameter] string $plaintext, #[SensitiveParameter] string $aad, Key $key): string;

    /**
     * Verify and decrypt a message, requiring a matching key and AAD.
     *
     * @param string $message raw binary message (`nonce || ciphertext || tag`)
     * @param string $aad the same associated data supplied at encryption time
     * @param Key $key the key the message was encrypted under
     *
     * @throws MalformedMessageException when $message is shorter than a valid nonce + tag
     * @throws DecryptionFailedException when authentication fails: tampered ciphertext, wrong key, or AAD mismatch
     * @return string the recovered plaintext
     */
    public function decryptWithAad(string $message, #[SensitiveParameter] string $aad, Key $key): string;
}
