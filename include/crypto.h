#ifndef PWMAN_CRYPTO_H
#define PWMAN_CRYPTO_H

#include <sodium.h>
#include <stddef.h>
#include <stdint.h>

#define KDF_SALT_BYTES crypto_pwhash_SALTBYTES      /* 16 */
#define KEY_BYTES      crypto_aead_xchacha20poly1305_ietf_KEYBYTES   /* 32 */
#define NONCE_BYTES    crypto_aead_xchacha20poly1305_ietf_NPUBBYTES  /* 24 */
#define TAG_BYTES      crypto_aead_xchacha20poly1305_ietf_ABYTES     /* 16 */

/* Must init libsodium once at program start. Returns 0 on success. */
int crypto_init(void);

/* Derive a 32-byte key from the master password + salt using Argon2id.
 * opslimit/memlimit are stored in the vault header so future opens use
 * the same parameters the vault was created with. */
int derive_key(const char *password, const unsigned char salt[KDF_SALT_BYTES],
                uint32_t opslimit, uint32_t memlimit,
                unsigned char out_key[KEY_BYTES]);

/* Encrypt plaintext with XChaCha20-Poly1305 (authenticated encryption).
 * Generates a fresh random nonce (written to out_nonce) and writes
 * ciphertext+tag to out_cipher (must have room for plaintext_len + TAG_BYTES).
 * Returns 0 on success. */
int encrypt_blob(const unsigned char key[KEY_BYTES],
                  const unsigned char *plaintext, size_t plaintext_len,
                  unsigned char out_nonce[NONCE_BYTES],
                  unsigned char *out_cipher, unsigned long long *out_cipher_len);

/* Decrypt and verify ciphertext+tag. Returns 0 on success, -1 if the key is
 * wrong or the data was tampered with (auth tag mismatch) -- these two
 * cases are indistinguishable on purpose, so we never leak which one it was. */
int decrypt_blob(const unsigned char key[KEY_BYTES],
                  const unsigned char nonce[NONCE_BYTES],
                  const unsigned char *cipher, unsigned long long cipher_len,
                  unsigned char *out_plain, unsigned long long *out_plain_len);

#endif
