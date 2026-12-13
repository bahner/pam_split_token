#include <security/pam_modules.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MARKER "PAM_TEST_AUTHTOK_SEEN"

/*
 * Test helper: copy the current PAM_AUTHTOK into the PAM environment so the
 * test harness can verify the exact value after pam_authenticate().
 */
PAM_EXTERN int
pam_sm_authenticate(pam_handle_t *pamh, int flags, int argc, const char **argv)
{
    const void *item = NULL;
    int ret;

    (void)flags;
    (void)argc;
    (void)argv;

    ret = pam_get_item(pamh, PAM_AUTHTOK, &item);
    if (ret != PAM_SUCCESS)
        return PAM_SYSTEM_ERR;

    if (item == NULL) {
        if (pam_getenv(pamh, MARKER) != NULL)
            return pam_putenv(pamh, MARKER);
        return PAM_SUCCESS;
    }

    {
        const char *value = item;
        size_t len = strlen(MARKER "=") + strlen(value) + 1;
        char *entry = malloc(len);

        if (entry == NULL)
            return PAM_BUF_ERR;
        snprintf(entry, len, MARKER "=%s", value);
        ret = pam_putenv(pamh, entry);
        free(entry);
        return ret;
    }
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
