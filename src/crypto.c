#include "crypto.h"

#include <string.h>

int crypto_init(void) {
    if (sodium_init() < 0) {
        return -1;
    }
    return 0;
}

int derive_key(const char *password, const unsigned char salt[KDF_SALT_BYTES],
                uint32_t opslimit, uint32_t memlimit,
                unsigned char out_key[KEY_BYTES]) {
    int rc = crypto_pwhash(out_key, KEY_BYTES,
                            password, strlen(password),
                            salt,
                            opslimit, (size_t)memlimit,
                            crypto_pwhash_ALG_ARGON2ID13);
    return rc; /* 0 on success; -1 typically means out of memory */
}

int encrypt_blob(const unsigned char key[KEY_BYTES],
                  const unsigned char *plaintext, size_t plaintext_len,
                  unsigned char out_nonce[NONCE_BYTES],
                  unsigned char *out_cipher, unsigned long long *out_cipher_len) {
    randombytes_buf(out_nonce, NONCE_BYTES);

    int rc = crypto_aead_xchacha20poly1305_ietf_encrypt(
        out_cipher, out_cipher_len,
        plaintext, plaintext_len,
        NULL, 0,     /* no additional authenticated data */
        NULL,        /* nsec, unused by this construction */
        out_nonce, key);
    return rc;
}

int decrypt_blob(const unsigned char key[KEY_BYTES],
                  const unsigned char nonce[NONCE_BYTES],
                  const unsigned char *cipher, unsigned long long cipher_len,
                  unsigned char *out_plain, unsigned long long *out_plain_len) {
    int rc = crypto_aead_xchacha20poly1305_ietf_decrypt(
        out_plain, out_plain_len,
        NULL,
        cipher, cipher_len,
        NULL, 0,
        nonce, key);
    return rc; /* -1 on auth failure: wrong key or tampered data */
}
