#include <security/pam_modules.h>
#include <security/pam_ext.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <syslog.h>

#define TOKEN_ENV_NAME   "PAM_SPLIT_TOKEN"
#define TOKEN_ENV_PREFIX TOKEN_ENV_NAME "="

/*
 * Overwrite memory in a way the compiler is not allowed to optimize away.
 */
static void
secure_zero(void *ptr, size_t len)
{
    volatile unsigned char *p = (volatile unsigned char *)ptr;

    while (len > 0) {
        *p++ = 0;
        len--;
    }
}

/*
 * Helper function to check if a specific argument is provided in pam.conf.
 */
static int
has_argument(int argc, const char **argv, const char *arg)
{
    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], arg) == 0)
            return 1;
    }
    return 0;
}

/*
 * Reject unknown arguments instead of silently ignoring them.
 */
static int
validate_arguments(pam_handle_t *pamh, int argc, const char **argv)
{
    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "query_missing_token") != 0 &&
            strcmp(argv[i], "forward_pass") != 0) {
            pam_syslog(pamh, LOG_ERR, "Unknown module argument: %s", argv[i]);
            return -1;
        }
    }
    return 0;
}

/*
 * PAM authentication function.
 *
 * Splits PAM_AUTHTOK at the last '+' into a password and a token. The
 * password is stored back in PAM_AUTHTOK; the token is stored in the
 * PAM_SPLIT_TOKEN environment variable.
 */
PAM_EXTERN int
pam_sm_authenticate(pam_handle_t *pamh, int flags, int argc, const char **argv)
{
    const void *item = NULL;
    const char *authtok = NULL;
    const char *plus_pos = NULL;
    char *prompted = NULL;
    char *password = NULL;
    char *token = NULL;
    char *token_env = NULL;
    size_t password_len = 0;
    size_t token_env_size = 0;
    int query_missing_token;
    int ret = PAM_AUTH_ERR;
    int pam_ret;

    /*
     * Empty password components are rejected unconditionally below. This is
     * stricter than PAM_DISALLOW_NULL_AUTHTOK, which applications such as
     * mod_authnz_pam set.
     */
    (void)flags;

    /*
     * Do not let a token from an earlier module or authentication attempt
     * survive. Do this before validating arguments so that a configuration
     * error cannot leave a stale token behind.
     */
    if (pam_getenv(pamh, TOKEN_ENV_NAME) != NULL) {
        pam_ret = pam_putenv(pamh, TOKEN_ENV_NAME);
        if (pam_ret != PAM_SUCCESS) {
            pam_syslog(pamh, LOG_ERR, "Failed to clear stale %s: %s",
                       TOKEN_ENV_NAME, pam_strerror(pamh, pam_ret));
            return PAM_SYSTEM_ERR;
        }
    }

    if (validate_arguments(pamh, argc, argv) != 0)
        return PAM_SYSTEM_ERR;

    query_missing_token = has_argument(argc, argv, "query_missing_token");

    pam_ret = pam_get_item(pamh, PAM_AUTHTOK, &item);
    if (pam_ret != PAM_SUCCESS) {
        pam_syslog(pamh, LOG_ERR, "Failed to get PAM_AUTHTOK: %s",
                   pam_strerror(pamh, pam_ret));
        return PAM_SYSTEM_ERR;
    }
    authtok = (const char *)item;

    if (authtok == NULL || authtok[0] == '\0') {
        if (!query_missing_token) {
            pam_syslog(pamh, LOG_NOTICE,
                       "PAM_AUTHTOK is empty and query_missing_token is not set.");
            return PAM_AUTH_ERR;
        }

        pam_ret = pam_prompt(pamh, PAM_PROMPT_ECHO_OFF, &prompted,
                             "Password+Token: ");
        if (pam_ret != PAM_SUCCESS || prompted == NULL) {
            pam_syslog(pamh, LOG_ERR,
                       "Failed to prompt for Password+Token.");
            if (prompted != NULL) {
                secure_zero(prompted, strlen(prompted));
                free(prompted);
            }
            return PAM_AUTH_ERR;
        }
        authtok = prompted;
    }

    if (strlen(authtok) > PAM_MAX_RESP_SIZE) {
        pam_syslog(pamh, LOG_NOTICE, "PAM_AUTHTOK is too long.");
        goto cleanup;
    }

    plus_pos = strrchr(authtok, '+');
    if (plus_pos == NULL) {
        pam_syslog(pamh, LOG_NOTICE, "No '+' found in PAM_AUTHTOK.");
        goto cleanup;
    }

    password_len = (size_t)(plus_pos - authtok);
    if (password_len == 0) {
        pam_syslog(pamh, LOG_NOTICE, "The password component is empty.");
        goto cleanup;
    }
    if (plus_pos[1] == '\0') {
        pam_syslog(pamh, LOG_NOTICE, "No token found after the last '+'.");
        goto cleanup;
    }

    password = strndup(authtok, password_len);
    /*
     * Copy the token before pam_set_item(). Linux-PAM overwrites and frees
     * the old PAM_AUTHTOK buffer, so a pointer into it would dangle.
     */
    token = strdup(plus_pos + 1);
    if (password == NULL || token == NULL) {
        pam_syslog(pamh, LOG_ERR,
                   "Failed to allocate memory for credentials.");
        ret = PAM_BUF_ERR;
        goto cleanup;
    }

    pam_ret = pam_set_item(pamh, PAM_AUTHTOK, password);
    if (pam_ret != PAM_SUCCESS) {
        pam_syslog(pamh, LOG_ERR, "Failed to set PAM_AUTHTOK: %s",
                   pam_strerror(pamh, pam_ret));
        ret = PAM_SYSTEM_ERR;
        goto cleanup;
    }

    token_env_size = strlen(TOKEN_ENV_PREFIX) + strlen(token) + 1;
    token_env = malloc(token_env_size);
    if (token_env == NULL) {
        pam_syslog(pamh, LOG_ERR, "Failed to allocate memory for %s.",
                   TOKEN_ENV_NAME);
        ret = PAM_BUF_ERR;
        goto cleanup;
    }
    snprintf(token_env, token_env_size, TOKEN_ENV_PREFIX "%s", token);

    pam_ret = pam_putenv(pamh, token_env);
    if (pam_ret != PAM_SUCCESS) {
        pam_syslog(pamh, LOG_ERR, "Failed to set %s: %s",
                   TOKEN_ENV_NAME, pam_strerror(pamh, pam_ret));
        ret = PAM_SYSTEM_ERR;
        goto cleanup;
    }

    pam_syslog(pamh, LOG_INFO,
               "PAM_AUTHTOK split and %s set successfully.", TOKEN_ENV_NAME);
    ret = PAM_SUCCESS;

cleanup:
    if (prompted != NULL) {
        secure_zero(prompted, strlen(prompted));
        free(prompted);
    }
    if (password != NULL) {
        secure_zero(password, password_len);
        free(password);
    }
    if (token != NULL) {
        secure_zero(token, strlen(token));
        free(token);
    }
    if (token_env != NULL) {
        secure_zero(token_env, token_env_size);
        free(token_env);
    }
    return ret;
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
