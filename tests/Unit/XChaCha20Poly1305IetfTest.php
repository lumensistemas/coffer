<?php

declare(strict_types=1);

use LumenSistemas\Coffer\Cipher\XChaCha20Poly1305Ietf;
use LumenSistemas\Coffer\Exception\DecryptionFailedException;
use LumenSistemas\Coffer\Exception\MalformedMessageException;

beforeEach(function (): void {
    $this->cipher = new XChaCha20Poly1305Ietf();
    $this->key = $this->cipher->generateKey();
});

it('round-trips a plaintext', function (): void {
    $message = $this->cipher->encrypt('attack at dawn', $this->key);

    expect($this->cipher->decrypt($message, $this->key))->toBe('attack at dawn');
});

it('round-trips with associated data', function (): void {
    $message = $this->cipher->encryptWithAad('attack at dawn', 'context-v1', $this->key);

    expect($this->cipher->decryptWithAad($message, 'context-v1', $this->key))->toBe('attack at dawn');
});

it('produces a different nonce per call', function (): void {
    $a = $this->cipher->encrypt('same', $this->key);
    $b = $this->cipher->encrypt('same', $this->key);

    expect($a)->not->toBe($b);
});

it('rejects a message when the AAD differs', function (): void {
    $message = $this->cipher->encryptWithAad('attack at dawn', 'context-v1', $this->key);

    $this->cipher->decryptWithAad($message, 'context-v2', $this->key);
})->throws(DecryptionFailedException::class);

it('rejects a tampered message', function (): void {
    $message = $this->cipher->encrypt('attack at dawn', $this->key);
    $message[mb_strlen((string) $message, '8bit') - 1] = $message[mb_strlen((string) $message, '8bit') - 1] ^ "\x01";

    $this->cipher->decrypt($message, $this->key);
})->throws(DecryptionFailedException::class);

it('rejects the wrong key', function (): void {
    $message = $this->cipher->encrypt('attack at dawn', $this->key);

    $this->cipher->decrypt($message, $this->cipher->generateKey());
})->throws(DecryptionFailedException::class);

it('rejects a truncated message', function (): void {
    $this->cipher->decrypt('too short', $this->key);
})->throws(MalformedMessageException::class);
