<?php

declare(strict_types=1);

use LumenSistemas\Coffer\Exception\InvalidBlindIndexException;
use LumenSistemas\Coffer\Exception\InvalidKeyException;
use LumenSistemas\Coffer\Index\Argon2id;
use LumenSistemas\Coffer\Key;

beforeEach(function (): void {
    // INTERACTIVE cost keeps the suite fast; behaviour is identical at any cost.
    $this->index = new Argon2id();
    $this->key = Key::generate();
});

it('is deterministic for equal inputs', function (): void {
    $a = $this->index->compute('555-0100', $this->key, 16);
    $b = $this->index->compute('555-0100', $this->key, 16);

    expect($a)->toBe($b);
});

it('produces the requested output length', function (): void {
    expect(mb_strlen((string) $this->index->compute('555-0100', $this->key, 32), '8bit'))->toBe(32);
});

it('differs for different inputs', function (): void {
    $a = $this->index->compute('555-0100', $this->key, 16);
    $b = $this->index->compute('555-0199', $this->key, 16);

    expect($a)->not->toBe($b);
});

it('differs under a different key', function (): void {
    $a = $this->index->compute('555-0100', $this->key, 16);
    $b = $this->index->compute('555-0100', Key::generate(), 16);

    expect($a)->not->toBe($b);
});

it('differs under a different context', function (): void {
    $a = $this->index->compute('555-0100', $this->key, 16, 'users.phone');
    $b = $this->index->compute('555-0100', $this->key, 16, 'users.fax');

    expect($a)->not->toBe($b);
});

it('differs when the cost parameters change', function (): void {
    $cheap = (new Argon2id())->compute('555-0100', $this->key, 16);
    $dearer = (new Argon2id(
        SODIUM_CRYPTO_PWHASH_OPSLIMIT_INTERACTIVE + 1,
    ))->compute('555-0100', $this->key, 16);

    expect($cheap)->not->toBe($dearer);
});

it('indexes the empty string', function (): void {
    expect(mb_strlen((string) $this->index->compute('', $this->key, 16), '8bit'))->toBe(16);
});

it('rejects a length below the minimum', function (): void {
    $this->index->compute('x', $this->key, Argon2id::MIN_LENGTH - 1);
})->throws(InvalidBlindIndexException::class);

it('rejects an ops limit below the minimum', function (): void {
    new Argon2id(Argon2id::MIN_OPS_LIMIT - 1);
})->throws(InvalidBlindIndexException::class);

it('rejects a memory limit below the minimum', function (): void {
    new Argon2id(memLimit: Argon2id::MIN_MEM_LIMIT - 1);
})->throws(InvalidBlindIndexException::class);

it('cannot be computed with a wiped key', function (): void {
    $key = Key::generate();
    $key->wipe();

    $this->index->compute('x', $key, 16);
})->throws(InvalidKeyException::class);
