#include "storage.h"
#include "entries.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define HEADER_LEN (VAULT_MAGIC_LEN + KDF_SALT_BYTES + 4 + 4 + NONCE_BYTES)
#define MAX_PLAINTEXT (64 * 1024)
#define MAX_CIPHER (MAX_PLAINTEXT + TAG_BYTES)

typedef struct {
    unsigned char salt[KDF_SALT_BYTES];
    uint32_t opslimit;
    uint32_t memlimit;
    unsigned char nonce[NONCE_BYTES];
} VaultHeader;

static void put_u32(unsigned char *p, uint32_t v) {
    p[0] = (unsigned char)(v & 0xff);
    p[1] = (unsigned char)((v >> 8) & 0xff);
    p[2] = (unsigned char)((v >> 16) & 0xff);
    p[3] = (unsigned char)((v >> 24) & 0xff);
}

static uint32_t get_u32(const unsigned char *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

/* Reads the whole file at `path` into a heap buffer. Caller frees. */
static int read_whole_file(const char *path, unsigned char **out_buf, size_t *out_len) {
    FILE *f = fopen(path, "rb");
    if (!f) return -1;

    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return -1; }
    long size = ftell(f);
    if (size < 0) { fclose(f); return -1; }
    rewind(f);

    unsigned char *buf = malloc((size_t)size);
    if (!buf) { fclose(f); return -1; }

    size_t read_bytes = fread(buf, 1, (size_t)size, f);
    fclose(f);
    if (read_bytes != (size_t)size) { free(buf); return -1; }

    *out_buf = buf;
    *out_len = (size_t)size;
    return 0;
}

static int parse_header(const unsigned char *buf, size_t len, VaultHeader *hdr,
                         const unsigned char **cipher, size_t *cipher_len) {
    if (len < HEADER_LEN) return -1;
    if (memcmp(buf, VAULT_MAGIC, VAULT_MAGIC_LEN) != 0) return -1;

    size_t off = VAULT_MAGIC_LEN;
    memcpy(hdr->salt, buf + off, KDF_SALT_BYTES); off += KDF_SALT_BYTES;
    hdr->opslimit = get_u32(buf + off); off += 4;
    hdr->memlimit = get_u32(buf + off); off += 4;
    memcpy(hdr->nonce, buf + off, NONCE_BYTES); off += NONCE_BYTES;

    *cipher = buf + off;
    *cipher_len = len - off;
    return 0;
}

/* Writes magic+header+ciphertext to `path` atomically: write to a temp
 * file in the same directory, fsync it, then rename over the target.
 * Also sets file permissions to 0600 so only the owner can read it. */
static int atomic_write_vault(const char *path, const VaultHeader *hdr,
                               const unsigned char *cipher, size_t cipher_len) {
    char tmp_path[512];
    int n = snprintf(tmp_path, sizeof(tmp_path), "%s.tmp-XXXXXX", path);
    if (n < 0 || (size_t)n >= sizeof(tmp_path)) return -1;

    int fd = mkstemp(tmp_path);
    if (fd < 0) return -1;

    unsigned char header_buf[HEADER_LEN];
    size_t off = 0;
    memcpy(header_buf + off, VAULT_MAGIC, VAULT_MAGIC_LEN); off += VAULT_MAGIC_LEN;
    memcpy(header_buf + off, hdr->salt, KDF_SALT_BYTES); off += KDF_SALT_BYTES;
    put_u32(header_buf + off, hdr->opslimit); off += 4;
    put_u32(header_buf + off, hdr->memlimit); off += 4;
    memcpy(header_buf + off, hdr->nonce, NONCE_BYTES); off += NONCE_BYTES;

    int ok = 1;
    if (write(fd, header_buf, HEADER_LEN) != (ssize_t)HEADER_LEN) ok = 0;
    if (ok && write(fd, cipher, cipher_len) != (ssize_t)cipher_len) ok = 0;
    if (ok && fsync(fd) != 0) ok = 0;
    if (fchmod(fd, S_IRUSR | S_IWUSR) != 0) ok = 0; /* 0600, owner read/write only */

    close(fd);

    if (!ok) {
        unlink(tmp_path);
        return -1;
    }
    if (rename(tmp_path, path) != 0) {
        unlink(tmp_path);
        return -1;
    }
    return 0;
}

static int encrypt_and_write(const char *path, const char *password,
                              const unsigned char salt[KDF_SALT_BYTES],
                              uint32_t opslimit, uint32_t memlimit,
                              const Vault *vault) {
    unsigned char key[KEY_BYTES];
    if (derive_key(password, salt, opslimit, memlimit, key) != 0) {
        return -1;
    }

    char plaintext[MAX_PLAINTEXT];
    long plain_len = serialize_entries(vault, plaintext, sizeof(plaintext));
    if (plain_len < 0) {
        sodium_memzero(key, sizeof(key));
        return -1;
    }

    unsigned char cipher[MAX_CIPHER];
    unsigned long long cipher_len = 0;
    VaultHeader hdr;
    memcpy(hdr.salt, salt, KDF_SALT_BYTES);
    hdr.opslimit = opslimit;
    hdr.memlimit = memlimit;

    int rc = encrypt_blob(key, (const unsigned char *)plaintext, (size_t)plain_len,
                           hdr.nonce, cipher, &cipher_len);

    sodium_memzero(key, sizeof(key));
    sodium_memzero(plaintext, sizeof(plaintext));

    if (rc != 0) return -1;

    rc = atomic_write_vault(path, &hdr, cipher, (size_t)cipher_len);
    sodium_memzero(cipher, sizeof(cipher));
    return rc;
}

int vault_create(const char *path, const char *password) {
    struct stat st;
    if (stat(path, &st) == 0) {
        errno = EEXIST;
        return -1; /* refuse to clobber an existing vault */
    }

    unsigned char salt[KDF_SALT_BYTES];
    randombytes_buf(salt, sizeof(salt));
    uint32_t opslimit = crypto_pwhash_OPSLIMIT_INTERACTIVE;
    uint32_t memlimit = (uint32_t)crypto_pwhash_MEMLIMIT_INTERACTIVE;

    Vault empty;
    empty.count = 0;

    return encrypt_and_write(path, password, salt, opslimit, memlimit, &empty);
}

int vault_open(const char *path, const char *password, Vault *out_vault) {
    unsigned char *buf = NULL;
    size_t len = 0;
    if (read_whole_file(path, &buf, &len) != 0) {
        return -1;
    }

    VaultHeader hdr;
    const unsigned char *cipher;
    size_t cipher_len;
    if (parse_header(buf, len, &hdr, &cipher, &cipher_len) != 0) {
        free(buf);
        return -1;
    }

    unsigned char key[KEY_BYTES];
    if (derive_key(password, hdr.salt, hdr.opslimit, hdr.memlimit, key) != 0) {
        free(buf);
        return -1;
    }

    unsigned char plain[MAX_PLAINTEXT];
    unsigned long long plain_len = 0;
    int rc = decrypt_blob(key, hdr.nonce, cipher, cipher_len, plain, &plain_len);
    sodium_memzero(key, sizeof(key));

    if (rc != 0) {
        /* Wrong master password, or the vault was tampered with --
         * deliberately indistinguishable to the caller. */
        sodium_memzero(plain, sizeof(plain));
        free(buf);
        return -1;
    }

    rc = parse_entries((const char *)plain, (size_t)plain_len, out_vault);
    sodium_memzero(plain, sizeof(plain));
    free(buf);
    return rc;
}

int vault_save(const char *path, const char *password, const Vault *vault) {
    /* Preserve the existing salt/KDF params -- only the entries change. */
    unsigned char *buf = NULL;
    size_t len = 0;
    if (read_whole_file(path, &buf, &len) != 0) {
        return -1;
    }
    VaultHeader hdr;
    const unsigned char *cipher;
    size_t cipher_len;
    int rc = parse_header(buf, len, &hdr, &cipher, &cipher_len);
    free(buf);
    if (rc != 0) return -1;

    return encrypt_and_write(path, password, hdr.salt, hdr.opslimit, hdr.memlimit, vault);
}

int vault_change_password(const char *path, const char *old_password,
                           const char *new_password) {
    Vault vault;
    if (vault_open(path, old_password, &vault) != 0) {
        return -1; /* wrong old password, or vault unreadable */
    }

    unsigned char new_salt[KDF_SALT_BYTES];
    randombytes_buf(new_salt, sizeof(new_salt));
    uint32_t opslimit = crypto_pwhash_OPSLIMIT_INTERACTIVE;
    uint32_t memlimit = (uint32_t)crypto_pwhash_MEMLIMIT_INTERACTIVE;

    int rc = encrypt_and_write(path, new_password, new_salt, opslimit, memlimit, &vault);
    sodium_memzero(&vault, sizeof(vault)); /* entries held plaintext passwords */
    return rc;
}
