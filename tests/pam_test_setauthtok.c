#include <security/pam_modules.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/*
 * Test helper: emulate a preceding module that sets PAM_AUTHTOK and/or
 * manipulates PAM_SPLIT_TOKEN.
 *
 * PAM_TEST_AUTHTOK       value to store in PAM_AUTHTOK (empty string is valid)
 * PAM_TEST_STALE_TOKEN   value to store in PAM_SPLIT_TOKEN before the module runs
 * PAM_TEST_CLEAR_AUTHTOK if set, clear PAM_AUTHTOK instead
 */
PAM_EXTERN int
pam_sm_authenticate(pam_handle_t *pamh, int flags, int argc, const char **argv)
{
    const char *authtok = getenv("PAM_TEST_AUTHTOK");
    const char *stale = getenv("PAM_TEST_STALE_TOKEN");
    int ret;

    (void)flags;

    if (authtok == NULL && argc >= 1)
        authtok = argv[0];

    if (stale != NULL) {
        size_t len = strlen("PAM_SPLIT_TOKEN=") + strlen(stale) + 1;
        char *entry = malloc(len);

        if (entry == NULL)
            return PAM_BUF_ERR;
        snprintf(entry, len, "PAM_SPLIT_TOKEN=%s", stale);
        ret = pam_putenv(pamh, entry);
        free(entry);
        if (ret != PAM_SUCCESS)
            return ret;
    }

    if (getenv("PAM_TEST_CLEAR_AUTHTOK") != NULL)
        return pam_set_item(pamh, PAM_AUTHTOK, NULL);

    if (authtok == NULL)
        return PAM_SUCCESS;

    return pam_set_item(pamh, PAM_AUTHTOK, authtok);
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
