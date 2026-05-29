<?php

declare(strict_types=1);

use LumenSistemas\Coffer\Algo;
use LumenSistemas\Coffer\Coffer;
use LumenSistemas\Coffer\Encoding\Base64Url;
use LumenSistemas\Coffer\Exception\DecryptionFailedException;
use LumenSistemas\Coffer\Exception\MalformedMessageException;
use LumenSistemas\Coffer\Key;

it('round-trips through the xchacha facade', function (): void {
    $coffer = Coffer::xchacha(Coffer::generateKey());

    $message = $coffer->encrypt('attack at dawn');

    expect($coffer->decrypt($message))->toBe('attack at dawn');
});

it('round-trips through the xsalsa facade', function (): void {
    $coffer = Coffer::xsalsa(Coffer::generateKey());

    $message = $coffer->encrypt('attack at dawn');

    expect($coffer->decrypt($message))->toBe('attack at dawn');
});

it('writes a version + algo header', function (): void {
    $coffer = Coffer::xchacha(Coffer::generateKey());

    $framed = $coffer->encrypt('x');

    expect(ord($framed[0]))->toBe(Coffer::VERSION)
        ->and(ord($framed[1]))->toBe(Algo::XChaCha20Poly1305Ietf->value);
});

it('auto-selects the cipher from the header on decrypt', function (): void {
    $key = Key::generate();

    // Encrypt with xsalsa, decrypt with a facade configured for xchacha:
    // the header must drive cipher selection, not the facade default.
    $message = (new Coffer(Algo::XSalsa20Poly1305, $key))->encrypt('hello');

    expect((new Coffer(Algo::XChaCha20Poly1305Ietf, $key))->decrypt($message))->toBe('hello');
});

it('round-trips associated data through the facade', function (): void {
    $coffer = Coffer::xchacha(Coffer::generateKey());

    $message = $coffer->encrypt('attack at dawn', 'context-v1');

    expect($coffer->decrypt($message, 'context-v1'))->toBe('attack at dawn');
});

it('rejects associated data with a non-AEAD cipher', function (): void {
    $coffer = Coffer::xsalsa(Coffer::generateKey());

    $coffer->encrypt('x', 'aad');
})->throws(MalformedMessageException::class);

it('round-trips through a base64url encoding', function (): void {
    $coffer = Coffer::xchacha(Coffer::generateKey(), new Base64Url());

    $message = $coffer->encrypt('attack at dawn');

    expect($message)->toMatch('/^[A-Za-z0-9_-]+$/')
        ->and($coffer->decrypt($message))->toBe('attack at dawn');
});

it('rejects an unknown algorithm id', function (): void {
    $key = Key::generate();
    $framed = chr(Coffer::VERSION).chr(99).str_repeat("\x00", 64);

    (new Coffer(Algo::XChaCha20Poly1305Ietf, $key))->decrypt($framed);
})->throws(MalformedMessageException::class);

it('rejects a tampered ciphertext', function (): void {
    $coffer = Coffer::xchacha(Coffer::generateKey());
    $message = $coffer->encrypt('attack at dawn');
    $message[mb_strlen($message, '8bit') - 1] = $message[mb_strlen($message, '8bit') - 1] ^ "\x01";

    $coffer->decrypt($message);
})->throws(DecryptionFailedException::class);
