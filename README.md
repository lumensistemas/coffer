# Coffer

Pure-PHP symmetric authenticated encryption built on libsodium.

First release ciphers:

- **XSalsa20-Poly1305** — `crypto_secretbox` (no AAD)
- **XChaCha20-Poly1305-IETF** — `crypto_aead_xchacha20poly1305_ietf` (AAD supported)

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
