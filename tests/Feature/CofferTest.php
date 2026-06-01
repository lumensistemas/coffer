<?php

declare(strict_types=1);

use LumenSistemas\Coffer\Algo;
use LumenSistemas\Coffer\Coffer;
use LumenSistemas\Coffer\Encoding\Base64Url;
use LumenSistemas\Coffer\Exception\DecryptionFailedException;
use LumenSistemas\Coffer\Exception\KeyProtectionException;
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

it('rejects an envelope shorter than the header', function (): void {
    Coffer::xchacha(Coffer::generateKey())->decrypt("\x01");
})->throws(MalformedMessageException::class);

it('rejects an unsupported envelope version', function (): void {
    $framed = chr(99).chr(Algo::XChaCha20Poly1305Ietf->value).str_repeat("\x00", 64);

    Coffer::xchacha(Coffer::generateKey())->decrypt($framed);
})->throws(MalformedMessageException::class);

it('rejects associated data when decrypting a non-AEAD message', function (): void {
    $key = Key::generate();
    $message = Coffer::xsalsa($key)->encrypt('hello');

    Coffer::xsalsa($key)->decrypt($message, 'aad');
})->throws(MalformedMessageException::class);

it('cannot be serialized', function (): void {
    serialize(Coffer::xchacha(Coffer::generateKey()));
})->throws(KeyProtectionException::class);

it('cannot be unserialized', function (): void {
    // Hand-crafted payload naming the class — must refuse to hydrate.
    unserialize('O:27:"LumenSistemas\Coffer\Coffer":0:{}');
})->throws(KeyProtectionException::class);

it('blocks the legacy serialization path', function (): void {
    // __serialize() shadows __sleep() in serialize(), so exercise it directly.
    Coffer::xchacha(Coffer::generateKey())->__sleep();
})->throws(KeyProtectionException::class);

it('blocks the legacy deserialization path', function (): void {
    Coffer::xchacha(Coffer::generateKey())->__wakeup();
})->throws(KeyProtectionException::class);

it('cannot be JSON-encoded', function (): void {
    json_encode(Coffer::xchacha(Coffer::generateKey()));
})->throws(KeyProtectionException::class);

it('cannot be cloned', function (): void {
    $coffer = Coffer::xchacha(Coffer::generateKey());

    // Wrapped in a closure so the clone is a used return value; a bare
    // `clone $coffer;` statement gets stripped as dead code by Rector.
    expect(static fn (): Coffer => clone $coffer)->toThrow(KeyProtectionException::class);
});

it('cannot be exported via var_export', function (): void {
    Coffer::__set_state(['algo' => Algo::XChaCha20Poly1305Ietf]);
})->throws(KeyProtectionException::class);

it('redacts the key from debug output', function (): void {
    $dump = print_r(Coffer::xchacha(Coffer::generateKey())->__debugInfo(), true);

    expect($dump)->toContain('[redacted]')
        ->and($dump)->toContain('XChaCha20Poly1305Ietf');
});

it('does not leak key material through var_dump', function (): void {
    $coffer = new Coffer(Algo::XChaCha20Poly1305Ietf, Key::fromBytes(str_repeat("\x41", Key::BYTES)));

    ob_start();
    var_dump($coffer);
    $dump = (string) ob_get_clean();

    expect($dump)->not->toContain(str_repeat('A', Key::BYTES))
        ->and($dump)->toContain('[redacted]');
});
