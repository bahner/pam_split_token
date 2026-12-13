#include <security/pam_modules.h>
#include <stdlib.h>
#include <string.h>

/*
 * Test helper: verify that PAM_AUTHTOK matches PAM_TEST_EXPECTED_AUTHTOK.
 * The special value "<unset>" requires PAM_AUTHTOK to be NULL.
 */
PAM_EXTERN int
pam_sm_authenticate(pam_handle_t *pamh, int flags, int argc, const char **argv)
{
    const void *item = NULL;
    const char *expected = getenv("PAM_TEST_EXPECTED_AUTHTOK");

    (void)flags;
    (void)argc;
    (void)argv;

    if (expected == NULL)
        return PAM_SYSTEM_ERR;
    if (pam_get_item(pamh, PAM_AUTHTOK, &item) != PAM_SUCCESS)
        return PAM_SYSTEM_ERR;

    if (strcmp(expected, "<unset>") == 0)
        return item == NULL ? PAM_SUCCESS : PAM_AUTH_ERR;

    return item != NULL && strcmp((const char *)item, expected) == 0
               ? PAM_SUCCESS
               : PAM_AUTH_ERR;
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
