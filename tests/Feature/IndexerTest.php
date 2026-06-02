<?php

declare(strict_types=1);

use LumenSistemas\Coffer\Encoding\Base64Url;
use LumenSistemas\Coffer\Encoding\Raw;
use LumenSistemas\Coffer\Exception\KeyProtectionException;
use LumenSistemas\Coffer\Indexer;
use LumenSistemas\Coffer\Key;

it('produces a deterministic, searchable index through the blake2b facade', function (): void {
    $indexer = Indexer::blake2b(Indexer::generateKey(), context: 'users.email');

    // The stored handle and the query handle must match for equality search.
    $stored = $indexer->of('alice@example.com');
    $query = $indexer->of('alice@example.com');

    expect($stored)->toBe($query);
});

it('produces a deterministic index through the argon2id facade', function (): void {
    $indexer = Indexer::argon2id(Indexer::generateKey(), context: 'users.phone');

    expect($indexer->of('555-0100'))->toBe($indexer->of('555-0100'));
});

it('hex-encodes the index by default', function (): void {
    $bidx = Indexer::blake2b(Indexer::generateKey())->of('x');

    expect($bidx)->toMatch('/^[0-9a-f]+$/')
        ->and(mb_strlen($bidx, '8bit'))->toBe(Indexer::DEFAULT_LENGTH * 2);
});

it('honours a base64url encoding', function (): void {
    $bidx = Indexer::blake2b(Indexer::generateKey(), new Base64Url())->of('x');

    expect($bidx)->toMatch('/^[A-Za-z0-9_-]+$/');
});

it('honours a raw encoding and the requested length', function (): void {
    $bidx = Indexer::blake2b(Indexer::generateKey(), new Raw(), length: 24)->of('x');

    expect(mb_strlen($bidx, '8bit'))->toBe(24);
});

it('separates indexes by context so columns cannot be correlated', function (): void {
    $key = Indexer::generateKey();
    $email = Indexer::blake2b($key, context: 'users.email');
    $alias = Indexer::blake2b($key, context: 'users.alias');

    expect($email->of('alice@example.com'))->not->toBe($alias->of('alice@example.com'));
});

it('cannot be serialized', function (): void {
    serialize(Indexer::blake2b(Indexer::generateKey()));
})->throws(KeyProtectionException::class);

it('cannot be unserialized', function (): void {
    // Hand-crafted payload naming the class — must refuse to hydrate.
    unserialize('O:28:"LumenSistemas\Coffer\Indexer":0:{}');
})->throws(KeyProtectionException::class);

it('blocks the legacy serialization path', function (): void {
    // __serialize() shadows __sleep() in serialize(), so exercise it directly.
    Indexer::blake2b(Indexer::generateKey())->__sleep();
})->throws(KeyProtectionException::class);

it('blocks the legacy deserialization path', function (): void {
    Indexer::blake2b(Indexer::generateKey())->__wakeup();
})->throws(KeyProtectionException::class);

it('cannot be JSON-encoded', function (): void {
    json_encode(Indexer::blake2b(Indexer::generateKey()));
})->throws(KeyProtectionException::class);

it('cannot be cloned', function (): void {
    $indexer = Indexer::blake2b(Indexer::generateKey());

    // Wrapped in a closure so the clone is a used return value; a bare
    // `clone $indexer;` statement gets stripped as dead code by Rector.
    expect(static fn (): Indexer => clone $indexer)->toThrow(KeyProtectionException::class);
});

it('cannot be exported via var_export', function (): void {
    Indexer::__set_state(['context' => 'users.email']);
})->throws(KeyProtectionException::class);

it('redacts the key from debug output', function (): void {
    $dump = print_r(Indexer::blake2b(Indexer::generateKey(), context: 'users.email')->__debugInfo(), true);

    expect($dump)->toContain('[redacted]')
        ->and($dump)->toContain('Blake2b')
        ->and($dump)->toContain('users.email');
});

it('does not leak key material through var_dump', function (): void {
    $indexer = Indexer::blake2b(Key::fromBytes(str_repeat("\x41", Key::BYTES)));

    ob_start();
    var_dump($indexer);
    $dump = (string) ob_get_clean();

    expect($dump)->not->toContain(str_repeat('A', Key::BYTES))
        ->and($dump)->toContain('[redacted]');
});
