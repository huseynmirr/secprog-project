/* Unit tests for the internal modules (crypto, entries, validate,
 * storage), run directly against their functions rather than through
 * the CLI. See tests/test_cli.sh for CLI-level / integration tests.
 *
 * Covers the Checkpoint 3 requirement: "test cases ... covering
 * encryption and decryption correctness, authentication failure paths,
 * and input-validation edge cases." (Secure deletion doesn't apply to
 * this project -- see REPORT.md -- so its equivalent here is the
 * memory-handling checks: mlock/munlock don't crash and memzero
 * actually clears a buffer, both tested below.) */

#include "test_common.h"

#include "common.h"
#include "crypto.h"
#include "entries.h"
#include "secmem.h"
#include "storage.h"
#include "validate.h"

#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* ---------- crypto.c: encryption/decryption correctness ---------- */

static void test_crypto_roundtrip(void) {
    unsigned char salt[KDF_SALT_BYTES];
    randombytes_buf(salt, sizeof(salt));

    unsigned char key[KEY_BYTES];
    int rc = derive_key("correct horse battery staple", salt,
                         crypto_pwhash_OPSLIMIT_INTERACTIVE,
                         (uint32_t)crypto_pwhash_MEMLIMIT_INTERACTIVE, key);
    CHECK(rc == 0, "derive_key succeeds for a normal password");

    const unsigned char plaintext[] = "the quick brown fox jumps over the lazy dog";
    unsigned char nonce[NONCE_BYTES];
    unsigned char cipher[sizeof(plaintext) + TAG_BYTES];
    unsigned long long cipher_len = 0;

    rc = encrypt_blob(key, plaintext, sizeof(plaintext), nonce, cipher, &cipher_len);
    CHECK(rc == 0, "encrypt_blob succeeds");
    CHECK(cipher_len == sizeof(plaintext) + TAG_BYTES, "ciphertext length is plaintext + tag");
    CHECK(memcmp(cipher, plaintext, sizeof(plaintext)) != 0,
          "ciphertext does not contain the plaintext verbatim");

    unsigned char decrypted[sizeof(plaintext)];
    unsigned long long decrypted_len = 0;
    rc = decrypt_blob(key, nonce, cipher, cipher_len, decrypted, &decrypted_len);
    CHECK(rc == 0, "decrypt_blob succeeds with the correct key and nonce");
    CHECK(decrypted_len == sizeof(plaintext), "decrypted length matches original plaintext length");
    CHECK(memcmp(decrypted, plaintext, sizeof(plaintext)) == 0,
          "decrypted plaintext matches the original exactly");
}

static void test_crypto_wrong_key_rejected(void) {
    unsigned char salt[KDF_SALT_BYTES];
    randombytes_buf(salt, sizeof(salt));
    unsigned char key1[KEY_BYTES], key2[KEY_BYTES];
    derive_key("password-one", salt, crypto_pwhash_OPSLIMIT_INTERACTIVE,
               (uint32_t)crypto_pwhash_MEMLIMIT_INTERACTIVE, key1);
    derive_key("password-two", salt, crypto_pwhash_OPSLIMIT_INTERACTIVE,
               (uint32_t)crypto_pwhash_MEMLIMIT_INTERACTIVE, key2);
    CHECK(memcmp(key1, key2, KEY_BYTES) != 0,
          "different passwords (same salt) derive different keys");

    const unsigned char plaintext[] = "secret entry data";
    unsigned char nonce[NONCE_BYTES];
    unsigned char cipher[sizeof(plaintext) + TAG_BYTES];
    unsigned long long cipher_len = 0;
    encrypt_blob(key1, plaintext, sizeof(plaintext), nonce, cipher, &cipher_len);

    unsigned char decrypted[sizeof(plaintext)];
    unsigned long long decrypted_len = 0;
    int rc = decrypt_blob(key2, nonce, cipher, cipher_len, decrypted, &decrypted_len);
    CHECK(rc != 0, "decrypting with the wrong key fails");
}

static void test_crypto_tamper_detected(void) {
    unsigned char key[KEY_BYTES];
    randombytes_buf(key, sizeof(key));

    const unsigned char plaintext[] = "entries: github, email, bank";
    unsigned char nonce[NONCE_BYTES];
    unsigned char cipher[sizeof(plaintext) + TAG_BYTES];
    unsigned long long cipher_len = 0;
    encrypt_blob(key, plaintext, sizeof(plaintext), nonce, cipher, &cipher_len);

    /* Flip one bit in the ciphertext, as if an attacker (or disk
     * corruption) modified the vault file. */
    cipher[0] ^= 0x01;

    unsigned char decrypted[sizeof(plaintext)];
    unsigned long long decrypted_len = 0;
    int rc = decrypt_blob(key, nonce, cipher, cipher_len, decrypted, &decrypted_len);
    CHECK(rc != 0, "a single flipped ciphertext bit is detected and rejected (Poly1305 tag)");
}

/* ---------- entries.c: serialize/parse roundtrip + malformed input ---------- */

static void test_entries_roundtrip(void) {
    Vault v;
    v.count = 2;
    snprintf(v.entries[0].name, PWMAN_NAME_MAX, "github");
    snprintf(v.entries[0].username, PWMAN_USER_MAX, "alice");
    snprintf(v.entries[0].password, PWMAN_PASS_MAX, "p@ssw0rd!");
    snprintf(v.entries[0].notes, PWMAN_NOTES_MAX, "work account");
    snprintf(v.entries[1].name, PWMAN_NAME_MAX, "email");
    snprintf(v.entries[1].username, PWMAN_USER_MAX, "alice@example.com");
    snprintf(v.entries[1].password, PWMAN_PASS_MAX, "hunter2");
    snprintf(v.entries[1].notes, PWMAN_NOTES_MAX, "%s", "");

    char buf[4096];
    long n = serialize_entries(&v, buf, sizeof(buf));
    CHECK(n > 0, "serialize_entries succeeds for a normal vault");

    Vault parsed;
    int rc = parse_entries(buf, (size_t)n, &parsed);
    CHECK(rc == 0, "parse_entries succeeds on serializer output");
    CHECK(parsed.count == 2, "parsed entry count matches original");
    CHECK(strcmp(parsed.entries[0].name, "github") == 0, "entry 0 name roundtrips");
    CHECK(strcmp(parsed.entries[0].password, "p@ssw0rd!") == 0, "entry 0 password roundtrips exactly");
    CHECK(strcmp(parsed.entries[1].notes, "") == 0, "an empty notes field roundtrips as empty");
}

static void test_entries_empty_vault(void) {
    Vault v;
    v.count = 0;
    char buf[64];
    long n = serialize_entries(&v, buf, sizeof(buf));
    CHECK(n == 0, "serializing an empty vault produces zero bytes");

    Vault parsed;
    parsed.count = 99; /* sentinel, should be reset to 0 */
    int rc = parse_entries(buf, (size_t)n, &parsed);
    CHECK(rc == 0, "parsing zero bytes succeeds (empty vault is valid)");
    CHECK(parsed.count == 0, "parsing an empty buffer yields zero entries");
}

static void test_entries_malformed_rejected(void) {
    Vault parsed;

    /* Missing fields: only 2 of the 4 required tab-separated fields. */
    const char *too_few = "github\talice\n";
    int rc = parse_entries(too_few, strlen(too_few), &parsed);
    CHECK(rc != 0, "a line with too few fields is rejected, not silently truncated");

    /* Too many fields: an extra tab where notes should end the line. */
    const char *too_many = "github\talice\tpw\tnotes\textra\n";
    rc = parse_entries(too_many, strlen(too_many), &parsed);
    CHECK(rc != 0, "a line with too many fields is rejected");
}

/* ---------- validate.c: input-validation edge cases ---------- */

static void test_validate_field(void) {
    const char *reason = NULL;

    CHECK(validate_field("github", 64, 0, &reason) == 0, "a normal value passes validation");

    CHECK(validate_field("", 64, 0, &reason) != 0, "an empty value is rejected when not allowed");
    CHECK(validate_field("", 64, 1, &reason) == 0, "an empty value is accepted when explicitly allowed");

    char too_long[100];
    memset(too_long, 'a', sizeof(too_long) - 1);
    too_long[sizeof(too_long) - 1] = '\0';
    CHECK(validate_field(too_long, 64, 0, &reason) != 0,
          "a value at/over the field's max length is rejected (no silent truncation)");

    CHECK(validate_field("has\ttab", 64, 0, &reason) != 0, "a tab character is rejected");
    CHECK(validate_field("has\nnewline", 64, 0, &reason) != 0, "a newline character is rejected");
    CHECK(validate_field("has\x1b" "escape", 64, 0, &reason) != 0,
          "a raw ESC (0x1B) control character is rejected");

    /* Exactly at the boundary: max_len - 1 characters must be accepted. */
    char boundary[64];
    memset(boundary, 'x', 63);
    boundary[63] = '\0';
    CHECK(validate_field(boundary, 64, 0, &reason) == 0,
          "a value of exactly max_len - 1 characters is accepted");
}

/* ---------- storage.c: authentication failure paths + access control ---------- */

static void test_storage_auth_and_access_control(void) {
    const char *vault_path = "test_vault.bin";
    unlink(vault_path);

    int rc = vault_create(vault_path, "correct-password");
    CHECK(rc == 0, "vault_create succeeds for a fresh path");

    struct stat st;
    CHECK(stat(vault_path, &st) == 0 && (st.st_mode & 0777) == 0600,
          "the created vault file has exactly 0600 permissions");

    Vault v;
    rc = vault_open(vault_path, "wrong-password", &v);
    CHECK(rc != 0, "vault_open fails with the wrong master password");

    rc = vault_open(vault_path, "correct-password", &v);
    CHECK(rc == 0, "vault_open succeeds with the correct master password");
    CHECK(v.count == 0, "a freshly created vault has no entries");

    /* Per-user access control: loosen the permissions to group-readable
     * and confirm vault_open now refuses the file even with the correct
     * password, rather than relying solely on the filesystem to enforce
     * this. */
    chmod(vault_path, 0640);
    rc = vault_open(vault_path, "correct-password", &v);
    CHECK(rc != 0, "vault_open refuses a group-readable vault even with the correct password");
    chmod(vault_path, 0600); /* restore for the next check */

    /* Symlink refusal: point a second path at the real vault and confirm
     * vault_open refuses to follow it. */
    const char *link_path = "test_vault_link.bin";
    unlink(link_path);
    CHECK(symlink(vault_path, link_path) == 0, "test setup: creating the symlink succeeds");
    rc = vault_open(link_path, "correct-password", &v);
    CHECK(rc != 0, "vault_open refuses to follow a symlink");
    unlink(link_path);

    unlink(vault_path);
}

static void test_storage_tampered_vault_rejected(void) {
    const char *vault_path = "test_vault_tamper.bin";
    unlink(vault_path);
    vault_create(vault_path, "a-password");

    /* Flip a byte near the end of the file (inside the ciphertext, past
     * the fixed-size plaintext header) to simulate corruption/tampering. */
    FILE *f = fopen(vault_path, "r+b");
    CHECK(f != NULL, "test setup: opening the vault file for tampering succeeds");
    if (f) {
        fseek(f, -1, SEEK_END);
        int c = fgetc(f);
        fseek(f, -1, SEEK_CUR);
        fputc(c ^ 0xFF, f);
        fclose(f);
    }

    Vault v;
    int rc = vault_open(vault_path, "a-password", &v);
    CHECK(rc != 0, "a tampered vault file fails to open even with the correct password");

    unlink(vault_path);
}

static void test_storage_passwd_rotation(void) {
    const char *vault_path = "test_vault_passwd.bin";
    unlink(vault_path);
    vault_create(vault_path, "old-password");

    Vault v;
    vault_open(vault_path, "old-password", &v);
    snprintf(v.entries[0].name, PWMAN_NAME_MAX, "site");
    snprintf(v.entries[0].username, PWMAN_USER_MAX, "user");
    snprintf(v.entries[0].password, PWMAN_PASS_MAX, "pw");
    snprintf(v.entries[0].notes, PWMAN_NOTES_MAX, "%s", "");
    v.count = 1;
    vault_save(vault_path, "old-password", &v);

    int rc = vault_change_password(vault_path, "wrong-old-password", "new-password");
    CHECK(rc != 0, "vault_change_password refuses with the wrong current password");

    rc = vault_change_password(vault_path, "old-password", "new-password");
    CHECK(rc == 0, "vault_change_password succeeds with the correct current password");

    rc = vault_open(vault_path, "old-password", &v);
    CHECK(rc != 0, "the old master password no longer works after rotation");

    rc = vault_open(vault_path, "new-password", &v);
    CHECK(rc == 0, "the new master password works after rotation");
    CHECK(v.count == 1 && strcmp(v.entries[0].name, "site") == 0,
          "entries survive a master password rotation");

    unlink(vault_path);
}

/* ---------- secmem.c: locking/wiping don't crash and actually wipe ---------- */

static void test_secmem_wipes_buffer(void) {
    char buf[64];
    memset(buf, 'A', sizeof(buf));
    secure_lock(buf, sizeof(buf)); /* best-effort; may fail under tight RLIMIT_MEMLOCK */
    secure_unlock(buf, sizeof(buf));

    int all_zero = 1;
    for (size_t i = 0; i < sizeof(buf); i++) {
        if (buf[i] != 0) { all_zero = 0; break; }
    }
    CHECK(all_zero, "secure_unlock zeroes the buffer it is given");
}

int main(void) {
    if (sodium_init() < 0) {
        fprintf(stderr, "libsodium init failed\n");
        return 1;
    }

    test_crypto_roundtrip();
    test_crypto_wrong_key_rejected();
    test_crypto_tamper_detected();

    test_entries_roundtrip();
    test_entries_empty_vault();
    test_entries_malformed_rejected();

    test_validate_field();

    test_storage_auth_and_access_control();
    test_storage_tampered_vault_rejected();
    test_storage_passwd_rotation();

    test_secmem_wipes_buffer();

    TEST_SUMMARY_AND_EXIT();
}
