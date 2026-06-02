# Coffer

Pure-PHP symmetric authenticated encryption built on libsodium.

First release ciphers:

- **XSalsa20-Poly1305** — `crypto_secretbox` (no AAD)
- **XChaCha20-Poly1305-IETF** — `crypto_aead_xchacha20poly1305_ietf` (AAD supported)

Plus **blind indexes** (BLAKE2b / Argon2id) for exact-match search over
encrypted data — see [Searchable encryption](#searchable-encryption--blind-indexes).

## Requirements

- PHP >= 8.3
- ext-sodium

## Install

```bash
composer require lumensistemas/coffer
```

## Usage

### High-level — `Coffer` facade

Self-describing messages (`version || algo || payload`), so `decrypt()` picks the
right cipher automatically. Optional, configurable text encoding.

```php
use LumenSistemas\Coffer\Coffer;
use LumenSistemas\Coffer\Encoding\Base64Url;

$key    = Coffer::generateKey();
$coffer = Coffer::xchacha($key, new Base64Url()); // or Coffer::xsalsa(...)

$message = $coffer->encrypt('attack at dawn');
$plain   = $coffer->decrypt($message);

// Associated data (XChaCha20-Poly1305-IETF only):
$message = $coffer->encrypt('attack at dawn', 'context-v1');
$plain   = $coffer->decrypt($message, 'context-v1');
```

Encodings: `Raw` (default), `Base64Url`, `Hex`.

### Searchable encryption — blind indexes

To look encrypted data up by exact value without decrypting it, store a **blind
index** beside the ciphertext: a deterministic, keyed digest of the plaintext.
Equal values produce equal indexes, so the database can answer
`WHERE column_bidx = ?` while the real value stays encrypted.

```php
use LumenSistemas\Coffer\Coffer;
use LumenSistemas\Coffer\Indexer;

$encryptionKey = Coffer::generateKey();
$indexKey      = Indexer::generateKey();   // MUST be a different key

$cipher = Coffer::xchacha($encryptionKey);
$email  = Indexer::blake2b($indexKey, context: 'users.email');

// On write:
$row = [
    'email_enc'  => $cipher->encrypt($plaintextEmail), // the real, encrypted value
    'email_bidx' => $email->of($plaintextEmail),       // the search handle
];

// On read — recompute the index of the value you are searching for:
// SELECT ... WHERE email_bidx = :bidx   bind $email->of($query)
```

Pick the algorithm by the field's entropy:

- **`Indexer::blake2b()`** — fast keyed hash for high-entropy fields (email, name,
  account number).
- **`Indexer::argon2id()`** — memory-hard, for low-entropy / guessable fields
  (phone, date of birth, national ID). Deliberately slow so that, if the index
  key ever leaks, brute-forcing the small value space stays expensive. The cost
  defaults to libsodium's INTERACTIVE preset and is tunable:
  `Indexer::argon2id($indexKey, context: 'users.ssn', opsLimit: ..., memLimit: ...)`.
  Changing the cost changes the output, so existing indexes must be recomputed.

Defaults: hex encoding (DB-column friendly; override with any `Encoding`) and a
16-byte (128-bit) digest (`length:` is configurable).

**Things to know:**

- A blind index leaks *equality*: identical plaintexts yield identical indexes,
  so anyone who can read the column sees which rows share a value. Argon2id
  raises the cost of *offline guessing if the key leaks*; BLAKE2b does not.
- Use a **dedicated index key** (never the encryption key) and a distinct
  **`context`** per field, so indexes cannot be correlated across columns.
- A hash can collide — treat a match as a *candidate set* and confirm against the
  decrypted value rather than trusting the index alone.

### Low-level — index and cipher classes

The `Index\Blake2b` and `Index\Argon2id` primitives (implementing
`Contracts\BlindIndex`) return raw, bare digest bytes if you want to handle
encoding and storage yourself.

### Low-level — cipher classes

Raw, headerless bytes (`nonce || ciphertext+tag`) for interop with other
libsodium implementations.

```php
use LumenSistemas\Coffer\Cipher\XChaCha20Poly1305Ietf;

$cipher  = new XChaCha20Poly1305Ietf();
$key     = $cipher->generateKey();

$message = $cipher->encrypt('attack at dawn', $key);
$plain   = $cipher->decrypt($message, $key);

$message = $cipher->encryptWithAad('attack at dawn', 'context-v1', $key);
$plain   = $cipher->decryptWithAad($message, 'context-v1', $key);
```

## Test

```bash
composer install
vendor/bin/pest
```

## License

MIT
