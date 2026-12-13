# pam_split_token

`pam_split_token` is a PAM authentication helper module. It splits the
authentication token at the last `+`:

```text
Sup3rS3cre7+123456
^^^^^^^^^^^ ^^^^^^
password    token
```

The password part is stored back in `PAM_AUTHTOK`; the token part is stored
in the PAM environment variable `PAM_SPLIT_TOKEN`. Subsequent PAM modules
can read the token with `pam_getenv()`. `pam_exec.so` exports the PAM
environment to the command it runs.

This makes it possible to combine a password and an OTP in one credential,
for example for Apache basic auth with `mod_authnz_pam`, or for SSH where
the password is followed by an OTP.

## Security model

This module only splits the credential. It does **not** authenticate anyone;
it returns `PAM_SUCCESS` when splitting succeeds. You must combine it with:

- a module that verifies the password part (for example `pam_unix.so` with
  `try_first_pass`), and
- a module that verifies the token part (for example `pam_exec.so`).

Do not use this module alone or as `sufficient`. Use `required` (or
equivalent stack controls) so that a failure in this module fails the
authentication.

An empty password component (`+123456`) is rejected. A missing `+` and an
empty token (`password+`) are also rejected.

The token is placed in the PAM environment and is therefore visible to
subsequent PAM modules and to applications that call `pam_getenvlist()`.
Some applications (for example sshd) export the PAM environment to the
session environment. Treat the token as sensitive: do not log it, clear it
when it is no longer needed, and never pass it to a shell unquoted.

## Options

- `query_missing_token`: if `PAM_AUTHTOK` is not set or is empty, prompt for
  `Password+Token: `. Use this when the module is first in the authentication
  stack, which is the normal case. Applications cannot set `PAM_AUTHTOK`
  themselves; only PAM modules can.
- `forward_pass`: accepted for backwards compatibility and has no effect.
  The module always forwards the split password in `PAM_AUTHTOK`.

Unknown options are rejected with `PAM_SYSTEM_ERR`.

## PAM stack examples

SSH (`/etc/pam.d/sshd`):

```pam
auth    required    pam_split_token.so query_missing_token
auth    required    pam_exec.so /usr/local/libexec/check_otp
auth    required    pam_unix.so try_first_pass
```

Apache (`/etc/pam.d/apache`):

```pam
auth    required    pam_split_token.so query_missing_token
auth    required    pam_exec.so /usr/local/libexec/check_otp
auth    required    pam_unix.so try_first_pass
```

`try_first_pass` is important: without it, `pam_unix.so` prompts for a
password again and uses the full `password+token` string instead of the
split password. If you include a distribution file such as `common-auth`,
make sure the password modules in it use `try_first_pass`/`use_first_pass`
or are otherwise configured not to prompt again.

## OTP check example

```sh
#!/bin/sh
# Example only. Use a real TOTP/HOTP validator with replay protection and
# constant-time comparison in production.
if [ "$PAM_SPLIT_TOKEN" = "123456" ]; then
    exit 0
fi
exit 1
```

Do not print or log `PAM_SPLIT_TOKEN`.

## Retries

Linux-PAM clears `PAM_AUTHTOK` after `pam_authenticate()` returns. With
`query_missing_token`, a new authentication attempt on the same PAM handle
prompts again and works normally. Without `query_missing_token`, every
attempt must be preceded by a module that sets `PAM_AUTHTOK`; otherwise the
module fails because `PAM_AUTHTOK` is empty.

## Building

Requires Linux-PAM development headers (`libpam0g-dev` on Debian/Ubuntu).

```sh
make
```

Install the resulting `pam_split_token.so` in the PAM module directory
(for example `/lib/x86_64-linux-gnu/security/`) with root ownership and
permissions that prevent non-root users from modifying it.

## Testing

```sh
make test
make test-asan
```

The tests build the module, helper PAM modules and a harness in a temporary
directory and run real PAM transactions through `pam_start_confdir()`. They
cover the prompt and pre-set `PAM_AUTHTOK` paths, the historical
use-after-free regression, boundary lengths, malformed credentials, stale
`PAM_SPLIT_TOKEN` handling, `forward_pass`, retries, `pam_setcred` and
repeated transactions.

Requirements: Linux-PAM development headers (`libpam0g-dev` on
Debian/Ubuntu) and a Linux-PAM with `pam_start_confdir()` (1.5 or newer).
If PAM is installed in a non-standard location, set `PAM_CFLAGS` and
`PAM_LIBS` when invoking the test script.

`make test-asan` builds the module and test helpers with
AddressSanitizer/LeakSanitizer and fails on memory-safety errors or leaks.

## License

MIT
