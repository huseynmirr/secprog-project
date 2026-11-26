#include "storage.h"
#include "entries.h"
#include "pwlog.h"
#include "secmem.h"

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

/* Per-user access control (Checkpoint 3).
 *
 * This is a single-user local CLI tool, not a multi-tenant service, so
 * "per-user access control on every record operation" is implemented as:
 * every operation that touches the vault file first verifies, in code
 * (not just by relying on the umask at creation time), that the file
 * - is a regular file, not a symlink (opened with O_NOFOLLOW so this is
 *   enforced atomically by the kernel, closing the TOCTOU window a
 *   separate lstat()-then-open() check would leave open);
 * - is owned by the OS user running pwman right now (getuid());
 * - has no group or other permission bits set at all.
 * Any check failing refuses the operation before a single byte of the
 * file is read, and is logged as ACCESS_DENIED. This stops another local
 * user (or a symlink planted by one) from ever being handed vault bytes
 * through this program, even if the vault file's permissions were
 * somehow loosened after creation. See REPORT.md, Security Analysis. */
static int secure_open_existing(const char *path, int flags) {
    int fd = open(path, flags | O_NOFOLLOW);
    if (fd < 0) {
        return -1; /* missing, or a symlink (O_NOFOLLOW) */
    }

    struct stat st;
    if (fstat(fd, &st) != 0) {
        close(fd);
        return -1;
    }
    if (!S_ISREG(st.st_mode) ||
        st.st_uid != getuid() ||
        (st.st_mode & (S_IRWXG | S_IRWXO)) != 0) {
        log_event("ACCESS_DENIED", "reason=ownership_or_permissions");
        close(fd);
        errno = EACCES;
        return -1;
    }
    return fd;
}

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

/* Reads the whole file at `path` into a heap buffer, after the
 * ownership/permission/no-symlink check in secure_open_existing().
 * Caller frees. */
static int read_whole_file(const char *path, unsigned char **out_buf, size_t *out_len) {
    int fd = secure_open_existing(path, O_RDONLY);
    if (fd < 0) return -1;

    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size < 0) { close(fd); return -1; }
    size_t size = (size_t)st.st_size;

    unsigned char *buf = malloc(size > 0 ? size : 1);
    if (!buf) { close(fd); return -1; }

    size_t total_read = 0;
    while (total_read < size) {
        ssize_t n = read(fd, buf + total_read, size - total_read);
        if (n < 0) { close(fd); free(buf); return -1; }
        if (n == 0) break; /* file shrank under us; treat as a read error below */
        total_read += (size_t)n;
    }
    close(fd);
    if (total_read != size) { free(buf); return -1; }

    *out_buf = buf;
    *out_len = size;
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
    secure_lock(key, sizeof(key));
    if (derive_key(password, salt, opslimit, memlimit, key) != 0) {
        secure_unlock(key, sizeof(key));
        return -1;
    }

    char plaintext[MAX_PLAINTEXT];
    secure_lock(plaintext, sizeof(plaintext));
    long plain_len = serialize_entries(vault, plaintext, sizeof(plaintext));
    if (plain_len < 0) {
        secure_unlock(key, sizeof(key));
        secure_unlock(plaintext, sizeof(plaintext));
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

    secure_unlock(key, sizeof(key));
    secure_unlock(plaintext, sizeof(plaintext));

    if (rc != 0) return -1;

    rc = atomic_write_vault(path, &hdr, cipher, (size_t)cipher_len);
    sodium_memzero(cipher, sizeof(cipher)); /* ciphertext isn't secret, but tidy regardless */
    return rc;
}

int vault_create(const char *path, const char *password) {
    struct stat st;
    /* lstat (not stat) so a symlink left at `path` -- dangling or not --
     * is also treated as "something is already here" and refused, rather
     * than silently followed. */
    if (lstat(path, &st) == 0) {
        errno = EEXIST;
        log_event("VAULT_CREATE_REFUSED", "reason=path_exists");
        return -1; /* refuse to clobber an existing vault or symlink */
    }

    unsigned char salt[KDF_SALT_BYTES];
    randombytes_buf(salt, sizeof(salt));
    uint32_t opslimit = crypto_pwhash_OPSLIMIT_INTERACTIVE;
    uint32_t memlimit = (uint32_t)crypto_pwhash_MEMLIMIT_INTERACTIVE;

    Vault empty;
    empty.count = 0;

    int rc = encrypt_and_write(path, password, salt, opslimit, memlimit, &empty);
    log_event(rc == 0 ? "VAULT_CREATED" : "VAULT_CREATE_FAILED", NULL);
    return rc;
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
    secure_lock(key, sizeof(key));
    if (derive_key(password, hdr.salt, hdr.opslimit, hdr.memlimit, key) != 0) {
        secure_unlock(key, sizeof(key));
        free(buf);
        return -1;
    }

    unsigned char plain[MAX_PLAINTEXT];
    secure_lock(plain, sizeof(plain));
    unsigned long long plain_len = 0;
    int rc = decrypt_blob(key, hdr.nonce, cipher, cipher_len, plain, &plain_len);
    secure_unlock(key, sizeof(key));

    if (rc != 0) {
        /* Wrong master password, or the vault was tampered with --
         * deliberately indistinguishable to the caller, logged the same
         * way either way so the log itself can't be used to tell them
         * apart (that distinction is exactly what an attacker probing
         * the vault would want to learn). */
        log_event("AUTH_FAILURE", NULL);
        secure_unlock(plain, sizeof(plain));
        free(buf);
        return -1;
    }

    rc = parse_entries((const char *)plain, (size_t)plain_len, out_vault);
    secure_unlock(plain, sizeof(plain));
    free(buf);
    log_event(rc == 0 ? "AUTH_SUCCESS" : "VAULT_PARSE_FAILED", NULL);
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

    rc = encrypt_and_write(path, password, hdr.salt, hdr.opslimit, hdr.memlimit, vault);
    log_event(rc == 0 ? "VAULT_SAVED" : "VAULT_SAVE_FAILED", NULL);
    return rc;
}

int vault_change_password(const char *path, const char *old_password,
                           const char *new_password) {
    Vault vault;
    secure_lock(&vault, sizeof(vault));
    if (vault_open(path, old_password, &vault) != 0) {
        secure_unlock(&vault, sizeof(vault));
        return -1; /* wrong old password, or vault unreadable */
    }

    unsigned char new_salt[KDF_SALT_BYTES];
    randombytes_buf(new_salt, sizeof(new_salt));
    uint32_t opslimit = crypto_pwhash_OPSLIMIT_INTERACTIVE;
    uint32_t memlimit = (uint32_t)crypto_pwhash_MEMLIMIT_INTERACTIVE;

    int rc = encrypt_and_write(path, new_password, new_salt, opslimit, memlimit, &vault);
    secure_unlock(&vault, sizeof(vault)); /* entries held plaintext passwords */
    log_event(rc == 0 ? "PASSWORD_CHANGED" : "PASSWORD_CHANGE_FAILED", NULL);
    return rc;
}
