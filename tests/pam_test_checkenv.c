#include <security/pam_modules.h>
#include <stdlib.h>
#include <string.h>

/*
 * Test helper: verify that PAM_SPLIT_TOKEN matches
 * PAM_TEST_EXPECTED_TOKEN. The special value "<unset>" requires it to be
 * absent.
 */
PAM_EXTERN int
pam_sm_authenticate(pam_handle_t *pamh, int flags, int argc, const char **argv)
{
    const char *expected = getenv("PAM_TEST_EXPECTED_TOKEN");
    const char *actual = pam_getenv(pamh, "PAM_SPLIT_TOKEN");

    (void)flags;
    (void)argc;
    (void)argv;

    if (expected == NULL)
        return PAM_SYSTEM_ERR;

    if (strcmp(expected, "<unset>") == 0)
        return actual == NULL ? PAM_SUCCESS : PAM_AUTH_ERR;

    return actual != NULL && strcmp(actual, expected) == 0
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
