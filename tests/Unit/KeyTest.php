<?php

declare(strict_types=1);

use LumenSistemas\Coffer\Encoding\Base64Url;
use LumenSistemas\Coffer\Encoding\Hex;
use LumenSistemas\Coffer\Exception\InvalidKeyException;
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
