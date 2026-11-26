#ifndef PWMAN_LOG_H
#define PWMAN_LOG_H

/* Structured logging of key security-relevant events.
 *
 * Log line format (one line per event, append-only):
 *   <ISO-8601 UTC timestamp> <EVENT> uid=<n> [key=value ...]
 *
 * Hard rule enforced by every call site in this program (see the audit
 * note in REPORT.md's Security Analysis): NOTHING that can unlock the
 * vault or read a secret is ever passed to log_event -- no master
 * password, no derived key, no entry password, no raw vault plaintext.
 * Only event names, outcomes (success/failure), entry *names* (which are
 * labels, not secrets), and error categories are logged. This is checked
 * for manually at every call site and additionally covered by
 * tests/test_cli.sh, which greps the log file after a full test run for
 * every secret used during the run and asserts none of them appear.
 *
 * The log file is created at PWMAN_LOG_PATH with 0600 permissions next to
 * the vault, so only the vault's owner can read it (same threat model as
 * the vault itself: an attacker who can already read other users' files
 * has bigger problems, but we don't make it free). */

#define PWMAN_LOG_PATH "pwman.log"

/* Appends one structured log line. `event` is a short upper-snake-case
 * event name (e.g. "AUTH_FAILURE"). `detail` is an optional extra
 * key=value fragment appended to the line, or NULL for none -- callers
 * must never pass a secret through it (see above). Logging failures are
 * silently ignored: a log write must never crash or block the program,
 * and never leak *why* logging failed to the user (see log.c). */
void log_event(const char *event, const char *detail);

#endif
