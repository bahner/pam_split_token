#include <security/pam_modules.h>

static int already_set;

/*
 * Test helper: set PAM_AUTHTOK only on the first call. This emulates a
 * preceding module that supplies credentials once, so that retry behaviour
 * can be tested after libpam has sanitized PAM_AUTHTOK.
 */
PAM_EXTERN int
pam_sm_authenticate(pam_handle_t *pamh, int flags, int argc, const char **argv)
{
    (void)flags;
    (void)argc;
    (void)argv;

    if (already_set)
        return PAM_SUCCESS;

    already_set = 1;
    return pam_set_item(pamh, PAM_AUTHTOK, "correcthorse+654321");
}

PAM_EXTERN int
pam_sm_setcred(pam_handle_t *pamh, int flags, int argc, const char **argv)
{
    (void)pamh;
    (void)flags;
    (void)argc;
    (void)argv;
    return PAM_SUCCESS;
}
