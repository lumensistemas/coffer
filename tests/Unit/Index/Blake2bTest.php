<?php

declare(strict_types=1);

use LumenSistemas\Coffer\Exception\InvalidBlindIndexException;
use LumenSistemas\Coffer\Exception\InvalidKeyException;
use LumenSistemas\Coffer\Index\Blake2b;
use LumenSistemas\Coffer\Key;

beforeEach(function (): void {
    $this->index = new Blake2b();
    $this->key = Key::generate();
});

it('is deterministic for equal inputs', function (): void {
    $a = $this->index->compute('alice@example.com', $this->key, 16);
    $b = $this->index->compute('alice@example.com', $this->key, 16);

    expect($a)->toBe($b);
});

it('produces the requested output length', function (): void {
    expect(mb_strlen((string) $this->index->compute('x', $this->key, 32), '8bit'))->toBe(32);
});

it('differs for different inputs', function (): void {
    $a = $this->index->compute('alice@example.com', $this->key, 16);
    $b = $this->index->compute('bob@example.com', $this->key, 16);

    expect($a)->not->toBe($b);
});

it('differs under a different key', function (): void {
    $a = $this->index->compute('alice@example.com', $this->key, 16);
    $b = $this->index->compute('alice@example.com', Key::generate(), 16);

    expect($a)->not->toBe($b);
});

it('differs under a different context', function (): void {
    $a = $this->index->compute('alice@example.com', $this->key, 16, 'users.email');
    $b = $this->index->compute('alice@example.com', $this->key, 16, 'contacts.email');

    expect($a)->not->toBe($b);
});

it('is unambiguous across the context boundary', function (): void {
    // Naive concatenation would let these collide: "ab"+"c" === "a"+"bc".
    $a = $this->index->compute('c', $this->key, 16, 'ab');
    $b = $this->index->compute('bc', $this->key, 16, 'a');

    expect($a)->not->toBe($b);
});

it('indexes the empty string', function (): void {
    expect(mb_strlen((string) $this->index->compute('', $this->key, 16), '8bit'))->toBe(16);
});

it('rejects a length below the minimum', function (): void {
    $this->index->compute('x', $this->key, Blake2b::MIN_LENGTH - 1);
})->throws(InvalidBlindIndexException::class);

it('rejects a length above the maximum', function (): void {
    $this->index->compute('x', $this->key, Blake2b::MAX_LENGTH + 1);
})->throws(InvalidBlindIndexException::class);

it('cannot be computed with a wiped key', function (): void {
    $key = Key::generate();
    $key->wipe();

    $this->index->compute('x', $key, 16);
})->throws(InvalidKeyException::class);
