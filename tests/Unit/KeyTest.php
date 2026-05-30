<?php

declare(strict_types=1);

use LumenSistemas\Coffer\Encoding\Base64Url;
use LumenSistemas\Coffer\Encoding\Hex;
use LumenSistemas\Coffer\Exception\InvalidKeyException;
use LumenSistemas\Coffer\Exception\KeyProtectionException;
use LumenSistemas\Coffer\Key;

it('wraps exactly 32 bytes', function (): void {
    $raw = str_repeat("\x01", Key::BYTES);

    expect(Key::fromBytes($raw)->bytes())->toBe($raw);
});

it('generates a 32-byte key', function (): void {
    expect(mb_strlen(Key::generate()->bytes(), '8bit'))->toBe(Key::BYTES);
});

it('rejects key material of the wrong length', function (): void {
    Key::fromBytes('short');
})->throws(InvalidKeyException::class);

it('round-trips through hex', function (): void {
    $key = Key::generate();

    expect(Key::fromString($key->toString(new Hex()), new Hex())->bytes())->toBe($key->bytes());
});

it('round-trips through base64url', function (): void {
    $key = Key::generate();

    expect(Key::fromString($key->toString(new Base64Url()), new Base64Url())->bytes())->toBe($key->bytes());
});

it('cannot be serialized', function (): void {
    serialize(Key::generate());
})->throws(KeyProtectionException::class);

it('cannot be unserialized', function (): void {
    // Hand-crafted payload naming the class — must refuse to hydrate.
    unserialize('O:24:"LumenSistemas\Coffer\Key":0:{}');
})->throws(KeyProtectionException::class);

it('cannot be JSON-encoded', function (): void {
    json_encode(Key::generate());
})->throws(KeyProtectionException::class);

it('cannot be cloned', function (): void {
    $key = Key::generate();

    // Wrapped in a closure so the clone is a used return value; a bare
    // `clone $key;` statement gets stripped as dead code by Rector.
    expect(static fn (): Key => clone $key)->toThrow(KeyProtectionException::class);
});

it('blocks the legacy serialization path', function (): void {
    // __serialize() shadows __sleep() in serialize(), so exercise it directly.
    Key::generate()->__sleep();
})->throws(KeyProtectionException::class);

it('blocks the legacy deserialization path', function (): void {
    Key::generate()->__wakeup();
})->throws(KeyProtectionException::class);

it('cannot be exported via var_export', function (): void {
    Key::__set_state(['bytes' => str_repeat("\x01", Key::BYTES)]);
})->throws(KeyProtectionException::class);

it('cannot be used after being wiped', function (): void {
    $key = Key::generate();
    $key->wipe();

    $key->bytes();
})->throws(InvalidKeyException::class);

it('redacts its material from debug output', function (): void {
    $dump = print_r(Key::generate()->__debugInfo(), true);

    expect($dump)->toContain('[redacted]');
});

it('does not leak material through var_dump', function (): void {
    $key = Key::fromBytes(str_repeat("\x41", Key::BYTES)); // 'AAAA...'

    ob_start();
    var_dump($key);
    $dump = (string) ob_get_clean();

    expect($dump)->not->toContain(str_repeat('A', Key::BYTES))
        ->and($dump)->toContain('[redacted]');
});
