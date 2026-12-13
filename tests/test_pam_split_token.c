#include <security/pam_appl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char *conversation_response = "unused";
static int conversation_fail;
static int conversation_null;

static int
conversation(int num_msg, const struct pam_message **msg,
             struct pam_response **resp, void *appdata_ptr)
{
    struct pam_response *replies;

    (void)msg;
    (void)appdata_ptr;

    if (conversation_fail)
        return PAM_CONV_ERR;

    if (conversation_null) {
        *resp = NULL;
        return PAM_SUCCESS;
    }

    if (num_msg <= 0)
        return PAM_CONV_ERR;

    replies = calloc((size_t)num_msg, sizeof(*replies));
    if (replies == NULL)
        return PAM_BUF_ERR;

    for (int i = 0; i < num_msg; i++) {
        replies[i].resp = strdup(conversation_response);
        if (replies[i].resp == NULL) {
            for (int j = 0; j < i; j++)
                free(replies[j].resp);
            free(replies);
            return PAM_BUF_ERR;
        }
    }

    *resp = replies;
    return PAM_SUCCESS;
}

struct test_config {
    int expect_rc;
    const char *expect_token;
    const char *expect_authtok;
    int expect_rc2;
    const char *expect_token2;
    const char *expect_authtok2;
    int run_twice;
    int run_setcred;
    int expect_setcred_rc;
    int repeat;
};

static const char *
get_env(const char *name, const char *fallback)
{
    const char *value = getenv(name);

    return value != NULL ? value : fallback;
}

static int
matches(const char *actual, const char *expected)
{
    if (strcmp(expected, "<unset>") == 0)
        return actual == NULL;

    return actual != NULL && strcmp(actual, expected) == 0;
}

static void
print_value(const char *label, const char *value)
{
    if (value == NULL) {
        printf(" %s=<unset>", label);
        return;
    }

    {
        size_t len = strlen(value);

        printf(" %s=\"%.*s%s\" (len=%zu)", label,
               (int)(len > 80 ? 80 : len), value,
               len > 80 ? "..." : "", len);
    }
}

static int
check_values(const char *phase, int rc, int expected_rc,
             const char *token, const char *expected_token,
             const char *authtok, const char *expected_authtok)
{
    int failed = 0;

    if (rc != expected_rc) {
        printf("%s: rc=%d expected=%d\n", phase, rc, expected_rc);
        failed = 1;
    }
    if (!matches(token, expected_token)) {
        printf("%s: PAM_SPLIT_TOKEN mismatch:", phase);
        print_value("actual", token);
        print_value("expected", expected_token);
        printf("\n");
        failed = 1;
    }
    if (!matches(authtok, expected_authtok)) {
        printf("%s: PAM_AUTHTOK seen mismatch:", phase);
        print_value("actual", authtok);
        print_value("expected", expected_authtok);
        printf("\n");
        failed = 1;
    }

    return failed;
}

static int
run_iteration(const struct test_config *cfg, const char *confdir,
              const char *service)
{
    struct pam_conv conv = { conversation, NULL };
    pam_handle_t *pamh = NULL;
    int flags = getenv("TEST_DISALLOW_NULL") != NULL
                    ? PAM_DISALLOW_NULL_AUTHTOK
                    : 0;
    int failures = 0;
    int rc;

    rc = pam_start_confdir(service, "testuser", &conv, confdir, &pamh);
    if (rc != PAM_SUCCESS) {
        printf("pam_start_confdir failed: %d\n", rc);
        return 1;
    }

    rc = pam_authenticate(pamh, flags);
    failures += check_values("auth", rc, cfg->expect_rc,
                             pam_getenv(pamh, "PAM_SPLIT_TOKEN"),
                             cfg->expect_token,
                             pam_getenv(pamh, "PAM_TEST_AUTHTOK_SEEN"),
                             cfg->expect_authtok);

    if (cfg->run_twice) {
        rc = pam_authenticate(pamh, flags);
        failures += check_values("auth2", rc, cfg->expect_rc2,
                                 pam_getenv(pamh, "PAM_SPLIT_TOKEN"),
                                 cfg->expect_token2,
                                 pam_getenv(pamh, "PAM_TEST_AUTHTOK_SEEN"),
                                 cfg->expect_authtok2);
    }

    if (cfg->run_setcred) {
        int setcred_rc = pam_setcred(pamh, 0);

        if (setcred_rc != cfg->expect_setcred_rc) {
            printf("setcred: rc=%d expected=%d\n", setcred_rc,
                   cfg->expect_setcred_rc);
            failures++;
        }
    }

    pam_end(pamh, rc);
    return failures;
}

int
main(int argc, char **argv)
{
    struct test_config cfg;
    const char *confdir;
    const char *service;
    int total_failures = 0;

    if (argc != 3) {
        fprintf(stderr, "usage: %s CONF_DIR SERVICE\n", argv[0]);
        return 2;
    }
    confdir = argv[1];
    service = argv[2];

    conversation_response = get_env("TEST_CONV_RESPONSE", "unused");
    conversation_fail = getenv("TEST_CONV_FAIL") != NULL;
    conversation_null = getenv("TEST_CONV_NULL") != NULL;

    cfg.expect_rc = atoi(get_env("TEST_EXPECT_RC", "0"));
    cfg.expect_token = get_env("TEST_EXPECT_TOKEN", "<unset>");
    cfg.expect_authtok = get_env("TEST_EXPECT_AUTHTOK", "<unset>");
    cfg.expect_rc2 = atoi(get_env("TEST_EXPECT_RC2", "0"));
    cfg.expect_token2 = get_env("TEST_EXPECT_TOKEN2", "<unset>");
    cfg.expect_authtok2 = get_env("TEST_EXPECT_AUTHTOK2", "<unset>");
    cfg.run_twice = getenv("TEST_RUN_TWICE") != NULL;
    cfg.run_setcred = getenv("TEST_RUN_SETCRED") != NULL;
    cfg.expect_setcred_rc = atoi(get_env("TEST_EXPECT_SETCRED_RC", "0"));
    cfg.repeat = atoi(get_env("TEST_REPEAT", "1"));
    if (cfg.repeat < 1)
        cfg.repeat = 1;

    for (int i = 0; i < cfg.repeat; i++) {
        int failures = run_iteration(&cfg, confdir, service);

        if (failures != 0) {
            printf("iteration %d/%d failed\n", i + 1, cfg.repeat);
            total_failures += failures;
            break;
        }
    }

    if (total_failures != 0) {
        printf("%s: %d failure(s)\n", service, total_failures);
        return 1;
    }

    printf("%s: %d iteration(s) passed\n", service, cfg.repeat);
    return 0;
}
