#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>
#include <openssl/crypto.h>

#include <nxe_jwx.h>
#include <nxe_phase.h>

#include "ngx_auth_jwt_claims.h"
#include "ngx_auth_jwt_field.h"
#include "ngx_auth_jwt_operator.h"


/*
 * Lightweight collection of nxe-jwx keysets.
 *
 * nxe-jwx exposes a single keyset (`nxe_jwx_jwks_t *`) per parse call,
 * but this module merges keys from many sources (auth_jwt_key_file,
 * auth_jwt_key_request, and the var-driven loc conf).  The keystore
 * keeps them as an ordered list; signature verification iterates the
 * list and accepts the first keyset that returns NGX_OK.
 */
typedef struct {
    ngx_array_t *sig;           /* of nxe_jwx_jwks_t * (verification keys) */
    ngx_array_t *enc;           /* of nxe_jwx_jwks_t * (decryption keys) */
} ngx_http_auth_jwt_keystore_t;


static ngx_http_auth_jwt_keystore_t *ngx_http_auth_jwt_keystore_create(
    ngx_pool_t *pool);
static ngx_int_t ngx_http_auth_jwt_keystore_add(
    ngx_http_auth_jwt_keystore_t *ks, nxe_jwx_jwks_t *sig,
    nxe_jwx_jwks_t *enc);
static ngx_int_t ngx_http_auth_jwt_keystore_append(
    ngx_http_auth_jwt_keystore_t *dst,
    const ngx_http_auth_jwt_keystore_t *src);
static void ngx_http_auth_jwt_keystore_remove(
    ngx_http_auth_jwt_keystore_t *ks, nxe_jwx_jwks_t *sig,
    nxe_jwx_jwks_t *enc);
static ngx_uint_t ngx_http_auth_jwt_keystore_count_sig(
    const ngx_http_auth_jwt_keystore_t *ks);
static ngx_uint_t ngx_http_auth_jwt_keystore_count_enc(
    const ngx_http_auth_jwt_keystore_t *ks);
static ngx_int_t ngx_http_auth_jwt_keystore_verify(
    ngx_http_auth_jwt_keystore_t *ks, nxe_jwx_token_t *token,
    ngx_pool_t *pool, const ngx_str_t *kid, ngx_log_t *log);

static ngx_int_t ngx_http_auth_jwt_decode_token(ngx_http_request_t *r,
    u_char *token, size_t token_len,
    nxe_jwx_token_t **out_jwx, ngx_auth_jwt_t **out_jwt);
static ngx_auth_jwt_t *ngx_http_auth_jwt_create_jwt(ngx_pool_t *pool,
    nxe_jwx_token_t *jwx);
static int ngx_http_auth_jwt_key_import_string(ngx_pool_t *pool,
    ngx_http_auth_jwt_keystore_t **keystore, const char *input,
    const size_t len, const int is_jwks, const ngx_uint_t need);

/* exact and prefix comparison of an ngx_str_t with a string literal */
#define ngx_http_auth_jwt_str_eq(s, lit)                                   \
        ((s)->len == sizeof(lit) - 1                                           \
         && ngx_strncmp((s)->data, lit, sizeof(lit) - 1) == 0)
#define ngx_http_auth_jwt_str_prefix(s, lit)                               \
        ((s)->len >= sizeof(lit) - 1                                           \
         && ngx_strncmp((s)->data, lit, sizeof(lit) - 1) == 0)

#define NGX_HTTP_AUTH_JWT_CLAIM_VAR_PREFIX "jwt_claim_"
#define NGX_HTTP_AUTH_JWT_HEADER_VAR_PREFIX "jwt_header_"

#define NGX_HTTP_AUTH_JWT_WWW_AUTH_DEFAULT 0
#define NGX_HTTP_AUTH_JWT_WWW_AUTH_OFF     1
#define NGX_HTTP_AUTH_JWT_WWW_AUTH_CUSTOM  2

static ngx_int_t ngx_http_auth_jwt_variable_claim(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_auth_jwt_variable_header(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_auth_jwt_variable_payload(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_auth_jwt_variable_claims(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_auth_jwt_variable_nowtime(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);

static char *ngx_http_auth_jwt_conf_set_token_variable(ngx_conf_t *cf,
    ngx_command_t *cmd, void *conf);
static char *ngx_http_auth_jwt_conf_set_claim(ngx_conf_t *cf,
    ngx_command_t *cmd, void *conf);
static char *ngx_http_auth_jwt_conf_set_header(ngx_conf_t *cf,
    ngx_command_t *cmd, void *conf);
static char *ngx_http_auth_jwt_conf_set_key_file(ngx_conf_t *cf,
    ngx_command_t *cmd, void *conf);
static char *ngx_http_auth_jwt_conf_set_key_cache(ngx_conf_t *cf,
    ngx_command_t *cmd, void *conf);
static char *ngx_http_auth_jwt_conf_set_key_request(ngx_conf_t *cf,
    ngx_command_t *cmd, void *conf);
static char *ngx_http_auth_jwt_conf_set_revocation(ngx_conf_t *cf,
    ngx_command_t *cmd, void *conf);
static char * ngx_http_auth_jwt_conf_set_requirement(ngx_conf_t *cf,
    ngx_command_t *cmd, void *conf);
static char *ngx_http_auth_jwt_conf_set_require_variable(ngx_conf_t *cf,
    ngx_command_t *cmd, void *conf);
static char *ngx_http_auth_jwt_conf_set_allow_nested(ngx_conf_t *cf,
    ngx_command_t *cmd, void *conf);
static char *ngx_http_auth_jwt_conf_set_www_authenticate(ngx_conf_t *cf,
    ngx_command_t *cmd, void *conf);

static ngx_int_t ngx_http_auth_jwt_pre_conf(ngx_conf_t *cf);
static ngx_int_t ngx_http_auth_jwt_post_conf(ngx_conf_t *cf);
static void *ngx_http_auth_jwt_create_loc_conf(ngx_conf_t *cf);
static char *ngx_http_auth_jwt_merge_loc_conf(ngx_conf_t *cf, void *parent,
    void *child);
static ngx_int_t ngx_http_auth_jwt_merge_revocation(ngx_array_t **child,
    ngx_array_t *parent);

static void ngx_http_auth_jwt_revocation_file_cleanup(void *data);

static ngx_int_t ngx_http_auth_jwt_preaccess_handler(ngx_http_request_t *r);
static ngx_int_t ngx_http_auth_jwt_access_handler(ngx_http_request_t *r);
static ngx_int_t ngx_http_auth_jwt_handler(ngx_http_request_t *r,
    ngx_int_t phase);

static void ngx_http_auth_jwt_cleanup(void *data);

typedef struct {
    time_t           mtime;
    off_t            size;
    ngx_file_uniq_t  uniq;
} ngx_http_auth_jwt_revocation_sig_t;

typedef struct ngx_http_auth_jwt_revocation_file_s
    ngx_http_auth_jwt_revocation_file_t;

/* One revocation list file, shared per path and private to each worker */
struct ngx_http_auth_jwt_revocation_file_s {
    char                                *path;
    nxe_json_t                          *tree;
    ngx_msec_t                           interval;    /* 0: load time only */
    ngx_msec_t                           last_check;
    ngx_http_auth_jwt_revocation_sig_t   sig;
    ngx_http_auth_jwt_revocation_sig_t   failed_sig;
    unsigned                             has_failed:1;
    unsigned                             stat_failed:1;
    unsigned                             load_failed:1;
    ngx_http_auth_jwt_revocation_file_t *next;
};

/* Registry used only while parsing a configuration; reset in pre_conf */
static ngx_http_auth_jwt_revocation_file_t *ngx_http_auth_jwt_revocation_files;

typedef struct {
    ngx_http_complex_value_t  value;
    ngx_int_t                 error;
} ngx_http_auth_jwt_require_variable_t;

typedef struct {
    ngx_int_t    token_variable;
    ngx_array_t *set_vars;
    time_t       leeway;
    ngx_int_t    phase;
    ngx_int_t    type;
    ngx_flag_t   enabled;
    ngx_str_t    realm;
    struct {
        ngx_array_t *subs;          /* array of revocation_file_t * */
        ngx_array_t *kids;          /* array of revocation_file_t * */
    } revocation;
    struct {
        ngx_array_t                  *files;
        ngx_array_t                  *requests;
        ngx_http_auth_jwt_keystore_t *vars;
    } key;
    struct {
        ngx_msec_t  time;
        ngx_flag_t  refresh_on_miss;
    } key_cache;
    struct {
        ngx_flag_t  exp;
        ngx_flag_t  sig;
        struct {
            ngx_array_t *claims;
            ngx_array_t *headers;
        } requirement;
        struct {
            ngx_array_t *values;
        } variable;
    } validate;
    struct {
        char *delimiter;
        char *quote;
    } nested;
    struct {
        ngx_int_t                 mode;
        ngx_http_complex_value_t *value;
    } www_authenticate;
} ngx_http_auth_jwt_loc_conf_t;

typedef struct {
    ngx_int_t   index;
    ngx_flag_t  jwks;
} ngx_http_auth_jwt_key_file_t;

typedef struct {
    ngx_flag_t                    use_bearer;
    ngx_uint_t                    done;
    ngx_uint_t                    subrequest;
    ngx_flag_t                    verified;
    struct {
        ngx_flag_t  sig;
        ngx_flag_t  exp;
    } validate;
    u_char                       *token;
    size_t                        token_len;
    nxe_jwx_token_t              *jwx_token;
    ngx_auth_jwt_t               *jwt;
    ngx_http_auth_jwt_keystore_t *keys;
    /* encrypted: plaintext, nested: inner JWS */
    ngx_str_t                     payload;
    ngx_http_auth_jwt_loc_conf_t *conf;     /* location it was created under */
    ngx_int_t                     status;
    ngx_flag_t                    reject_request;
    ngx_flag_t                    refreshed;
    ngx_array_t                  *gens;   /* of ngx_http_auth_jwt_key_gen_t * */
} ngx_http_auth_jwt_ctx_t;

typedef struct {
    ngx_http_complex_value_t     *value;
    char                         *name;
    char                         *operator;
    ngx_auth_jwt_field_segment_t *segments;
    size_t                        nsegments;
#if (NGX_PCRE)
    ngx_regex_t                  *regex;
#endif
} ngx_http_auth_jwt_requirement_t;

/*
 * One parsed key set held by the worker-local key cache.  The generation
 * owns its pool; requests that still reference its keys pin it with `refs`
 * so a replacement never frees keys that an in-flight request will verify
 * against.
 */
typedef struct {
    ngx_pool_t     *pool;
    nxe_jwx_jwks_t *sig;
    nxe_jwx_jwks_t *enc;
    ngx_uint_t      refs;
    ngx_flag_t      retired;
} ngx_http_auth_jwt_key_gen_t;

/*
 * Per auth_jwt_key_request cache slot.  Allocated at configuration time and
 * duplicated into each worker by fork, so the state is worker-local.
 */
typedef struct {
    ngx_http_auth_jwt_key_gen_t *gen;
    uint64_t                     stored;
    uint64_t                     fetched;
    ngx_uint_t                   issued;
    ngx_uint_t                   committed;
} ngx_http_auth_jwt_key_cache_t;

typedef struct {
    ngx_int_t                      index;
    ngx_str_t                      url;
    ngx_flag_t                     jwks;
    ngx_http_auth_jwt_key_cache_t *cache;
    ngx_msec_t                     ttl;
    ngx_uint_t                     seq;
    ngx_flag_t                     handled;
    void                          *owner;
    ngx_http_auth_jwt_ctx_t       *ctx;
} ngx_http_auth_jwt_key_request_t;

typedef const char *(*auth_jwt_get)(ngx_auth_jwt_t *jwt, const char *key,
    const char *delim, const char *quote);
typedef char *(*auth_jwt_get_json)(ngx_auth_jwt_t *jwt, const char *key,
    const char *delim, const char *quote, ngx_pool_t *pool);

#define NGX_HTTP_AUTH_JWT_TYPE_SIGNED     0
#define NGX_HTTP_AUTH_JWT_TYPE_ENCRYPTED  1
#define NGX_HTTP_AUTH_JWT_TYPE_NESTED     2

#define NGX_HTTP_AUTH_JWT_KEY_SIG         0x01
#define NGX_HTTP_AUTH_JWT_KEY_ENC         0x02
#define NGX_HTTP_AUTH_JWT_KEY_ANY                                          \
        (NGX_HTTP_AUTH_JWT_KEY_SIG | NGX_HTTP_AUTH_JWT_KEY_ENC)

static ngx_conf_enum_t ngx_http_auth_jwt_types[] = {
    { ngx_string("signed"), NGX_HTTP_AUTH_JWT_TYPE_SIGNED },
    { ngx_string("encrypted"), NGX_HTTP_AUTH_JWT_TYPE_ENCRYPTED },
    { ngx_string("nested"), NGX_HTTP_AUTH_JWT_TYPE_NESTED },
    { ngx_null_string, 0 }
};

static ngx_conf_enum_t ngx_http_auth_jwt_phases[] = {
    { ngx_string("PREACCESS"), NGX_HTTP_PREACCESS_PHASE },
    { ngx_string("ACCESS"), NGX_HTTP_ACCESS_PHASE },
    { ngx_null_string, 0 }
};

static char *ngx_http_auth_jwt_require_operators[] = {
    NGX_AUTH_JWT_OPERATOR_EQ,
    NGX_AUTH_JWT_OPERATOR_NE,
    NGX_AUTH_JWT_OPERATOR_GT,
    NGX_AUTH_JWT_OPERATOR_GE,
    NGX_AUTH_JWT_OPERATOR_LT,
    NGX_AUTH_JWT_OPERATOR_LE,
    NGX_AUTH_JWT_OPERATOR_ANY,
    NGX_AUTH_JWT_OPERATOR_INTERSECT,
    NGX_AUTH_JWT_OPERATOR_NINTERSECT,
    NGX_AUTH_JWT_OPERATOR_IN,
    NGX_AUTH_JWT_OPERATOR_NIN,
#if (NGX_PCRE)
    NGX_AUTH_JWT_OPERATOR_MATCH,
#endif
    NULL,
};

static ngx_http_variable_t ngx_http_auth_jwt_vars[] = {
    { ngx_string(NGX_HTTP_AUTH_JWT_HEADER_VAR_PREFIX),
      NULL,
      ngx_http_auth_jwt_variable_header,
      0,
      NGX_HTTP_VAR_NOCACHEABLE | NGX_HTTP_VAR_PREFIX,
      0 },
    { ngx_string(NGX_HTTP_AUTH_JWT_CLAIM_VAR_PREFIX),
      NULL,
      ngx_http_auth_jwt_variable_claim,
      0,
      NGX_HTTP_VAR_NOCACHEABLE | NGX_HTTP_VAR_PREFIX,
      0 },
    { ngx_string("jwt_claims"),
      NULL,
      ngx_http_auth_jwt_variable_claims,
      0,
      NGX_HTTP_VAR_NOCACHEABLE,
      0 },
    { ngx_string("jwt_payload"),
      NULL,
      ngx_http_auth_jwt_variable_payload,
      0,
      NGX_HTTP_VAR_NOCACHEABLE,
      0 },
    { ngx_string("jwt_nowtime"),
      NULL,
      ngx_http_auth_jwt_variable_nowtime,
      0,
      NGX_HTTP_VAR_NOCACHEABLE,
      0 },
    ngx_http_null_variable
};

static ngx_command_t ngx_http_auth_jwt_commands[] = {
    { ngx_string("auth_jwt"),
      NGX_HTTP_MAIN_CONF | NGX_HTTP_SRV_CONF | NGX_HTTP_LOC_CONF |
      NGX_HTTP_LMT_CONF
      | NGX_CONF_TAKE12,
      ngx_http_auth_jwt_conf_set_token_variable,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },
    { ngx_string("auth_jwt_revocation_list_sub"),
      NGX_HTTP_MAIN_CONF | NGX_HTTP_SRV_CONF | NGX_HTTP_LOC_CONF |
      NGX_HTTP_LMT_CONF
      | NGX_CONF_TAKE12,
      ngx_http_auth_jwt_conf_set_revocation,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_auth_jwt_loc_conf_t, revocation.subs),
      NULL },
    { ngx_string("auth_jwt_revocation_list_kid"),
      NGX_HTTP_MAIN_CONF | NGX_HTTP_SRV_CONF | NGX_HTTP_LOC_CONF |
      NGX_HTTP_LMT_CONF
      | NGX_CONF_TAKE12,
      ngx_http_auth_jwt_conf_set_revocation,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_auth_jwt_loc_conf_t, revocation.kids),
      NULL },
    { ngx_string("auth_jwt_require_claim"),
      NGX_HTTP_MAIN_CONF | NGX_HTTP_SRV_CONF | NGX_HTTP_LOC_CONF |
      NGX_HTTP_LMT_CONF
      | NGX_CONF_TAKE3,
      ngx_http_auth_jwt_conf_set_requirement,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_auth_jwt_loc_conf_t, validate.requirement.claims),
      NULL },
    { ngx_string("auth_jwt_require_header"),
      NGX_HTTP_MAIN_CONF | NGX_HTTP_SRV_CONF | NGX_HTTP_LOC_CONF |
      NGX_HTTP_LMT_CONF
      | NGX_CONF_TAKE3,
      ngx_http_auth_jwt_conf_set_requirement,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_auth_jwt_loc_conf_t, validate.requirement.headers),
      NULL },
    { ngx_string("auth_jwt_require"),
      NGX_HTTP_MAIN_CONF | NGX_HTTP_SRV_CONF | NGX_HTTP_LOC_CONF |
      NGX_HTTP_LMT_CONF
      | NGX_CONF_1MORE,
      ngx_http_auth_jwt_conf_set_require_variable,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },
    { ngx_string("auth_jwt_claim_set"),
      NGX_HTTP_MAIN_CONF | NGX_CONF_TAKE2,
      ngx_http_auth_jwt_conf_set_claim,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },
    { ngx_string("auth_jwt_header_set"),
      NGX_HTTP_MAIN_CONF | NGX_CONF_TAKE2,
      ngx_http_auth_jwt_conf_set_header,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },
    { ngx_string("auth_jwt_key_file"),
      NGX_HTTP_MAIN_CONF | NGX_HTTP_SRV_CONF | NGX_HTTP_LOC_CONF |
      NGX_HTTP_LMT_CONF
      | NGX_CONF_TAKE12,
      ngx_http_auth_jwt_conf_set_key_file,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },
    { ngx_string("auth_jwt_key_request"),
      NGX_HTTP_MAIN_CONF | NGX_HTTP_SRV_CONF | NGX_HTTP_LOC_CONF |
      NGX_HTTP_LMT_CONF
      | NGX_CONF_TAKE12,
      ngx_http_auth_jwt_conf_set_key_request,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },
    { ngx_string("auth_jwt_key_cache"),
      NGX_HTTP_MAIN_CONF | NGX_HTTP_SRV_CONF | NGX_HTTP_LOC_CONF
      | NGX_CONF_TAKE12,
      ngx_http_auth_jwt_conf_set_key_cache,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },
    { ngx_string("auth_jwt_leeway"),
      NGX_HTTP_MAIN_CONF | NGX_HTTP_SRV_CONF | NGX_HTTP_LOC_CONF |
      NGX_CONF_TAKE1,
      ngx_conf_set_sec_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_auth_jwt_loc_conf_t, leeway),
      NULL },
    { ngx_string("auth_jwt_phase"),
      NGX_HTTP_MAIN_CONF | NGX_HTTP_SRV_CONF | NGX_HTTP_LOC_CONF |
      NGX_CONF_TAKE1,
      ngx_conf_set_enum_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_auth_jwt_loc_conf_t, phase),
      &ngx_http_auth_jwt_phases },
    { ngx_string("auth_jwt_type"),
      NGX_HTTP_MAIN_CONF | NGX_HTTP_SRV_CONF | NGX_HTTP_LOC_CONF |
      NGX_HTTP_LMT_CONF
      | NGX_CONF_TAKE1,
      ngx_conf_set_enum_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_auth_jwt_loc_conf_t, type),
      &ngx_http_auth_jwt_types },
    { ngx_string("auth_jwt_validate_exp"),
      NGX_HTTP_MAIN_CONF | NGX_HTTP_SRV_CONF | NGX_HTTP_LOC_CONF |
      NGX_HTTP_LMT_CONF
      | NGX_CONF_TAKE1,
      ngx_conf_set_flag_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_auth_jwt_loc_conf_t, validate.exp),
      NULL },
    { ngx_string("auth_jwt_validate_sig"),
      NGX_HTTP_MAIN_CONF | NGX_HTTP_SRV_CONF | NGX_HTTP_LOC_CONF |
      NGX_HTTP_LMT_CONF
      | NGX_CONF_TAKE1,
      ngx_conf_set_flag_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_auth_jwt_loc_conf_t, validate.sig),
      NULL },
    { ngx_string("auth_jwt_allow_nested"),
      NGX_HTTP_MAIN_CONF | NGX_HTTP_SRV_CONF | NGX_HTTP_LOC_CONF
      | NGX_CONF_NOARGS | NGX_CONF_TAKE1 | NGX_CONF_TAKE2,
      ngx_http_auth_jwt_conf_set_allow_nested,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },
    { ngx_string("auth_jwt_www_authenticate"),
      NGX_HTTP_MAIN_CONF | NGX_HTTP_SRV_CONF | NGX_HTTP_LOC_CONF |
      NGX_HTTP_LMT_CONF
      | NGX_CONF_TAKE1,
      ngx_http_auth_jwt_conf_set_www_authenticate,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },
    ngx_null_command
};

static ngx_http_module_t ngx_http_auth_jwt_module_ctx = {
    ngx_http_auth_jwt_pre_conf,      /* preconfiguration */
    ngx_http_auth_jwt_post_conf,     /* postconfiguration */
    NULL,                            /* create main configuration */
    NULL,                            /* init main configuration */
    NULL,                            /* create server configuration */
    NULL,                            /* merge server configuration */
    ngx_http_auth_jwt_create_loc_conf, /* create location configuration */
    ngx_http_auth_jwt_merge_loc_conf /* merge location configuration */
};

ngx_module_t ngx_http_auth_jwt_module = {
    NGX_MODULE_V1,
    &ngx_http_auth_jwt_module_ctx, /* module context */
    ngx_http_auth_jwt_commands,   /* module directives */
    NGX_HTTP_MODULE,              /* module type */
    NULL,                         /* init master */
    NULL,                         /* init module */
    NULL,                         /* init process */
    NULL,                         /* init thread */
    NULL,                         /* exit thread */
    NULL,                         /* exit process */
    NULL,                         /* exit master */
    NGX_MODULE_V1_PADDING
};

static u_char *
ngx_http_auth_jwt_strdup(ngx_pool_t *pool, u_char *data, size_t len)
{
    u_char *dst;

    dst = ngx_pnalloc(pool, len + 1);
    if (dst == NULL) {
        return NULL;
    }

    ngx_memcpy(dst, data, len);
    dst[len] = '\0';

    return dst;
}

/* values read from an encrypted or nested token are kept out of the log */
static ngx_flag_t
ngx_http_auth_jwt_is_confidential(const ngx_http_auth_jwt_loc_conf_t *cf)
{
    return cf->type != NGX_HTTP_AUTH_JWT_TYPE_SIGNED;
}

static ngx_uint_t
ngx_http_auth_jwt_key_need(ngx_int_t type)
{
    switch (type) {
    case NGX_HTTP_AUTH_JWT_TYPE_SIGNED:
        return NGX_HTTP_AUTH_JWT_KEY_SIG;
    case NGX_HTTP_AUTH_JWT_TYPE_ENCRYPTED:
        return NGX_HTTP_AUTH_JWT_KEY_ENC;
    default:
        return NGX_HTTP_AUTH_JWT_KEY_ANY;
    }
}

/* no JWS algorithm name starts with "A" */
static ngx_flag_t
ngx_http_auth_jwt_alg_is_jwe(const ngx_str_t *alg)
{
    return ngx_http_auth_jwt_str_prefix(alg, "A")
           || ngx_http_auth_jwt_str_prefix(alg, "RSA-OAEP")
           || ngx_http_auth_jwt_str_eq(alg, "dir");
}

/* a JWE algorithm that no key is loaded for, in either direction */
static ngx_flag_t
ngx_http_auth_jwt_alg_is_unsupported_jwe(const ngx_str_t *alg)
{
    return ngx_http_auth_jwt_str_eq(alg, "RSA1_5")
           || ngx_http_auth_jwt_str_prefix(alg, "ECDH-ES")
           || ngx_http_auth_jwt_str_prefix(alg, "PBES2");
}

/* whether a JWK is limited to decryption by "use", "alg" or "key_ops" */
static ngx_flag_t
ngx_http_auth_jwt_jwk_is_enc_only(nxe_json_t *jwk)
{
    size_t i, n;
    ngx_str_t use, alg, op;
    nxe_json_t *ops;

    if (jwk == NULL || nxe_json_type(jwk) != NXE_JSON_OBJECT) {
        return 0;
    }

    if (nxe_json_object_get(jwk, "use") != NULL) {
        return nxe_json_string(nxe_json_object_get(jwk, "use"), &use) == NGX_OK
               && ngx_http_auth_jwt_str_eq(&use, "enc");
    }

    if (nxe_json_string(nxe_json_object_get(jwk, "alg"), &alg) == NGX_OK
        && (ngx_http_auth_jwt_alg_is_jwe(&alg)
            || ngx_http_auth_jwt_alg_is_unsupported_jwe(&alg)))
    {
        return 1;
    }

    ops = nxe_json_object_get(jwk, "key_ops");
    if (ops == NULL) {
        return 0;
    }

    n = nxe_json_array_size(ops);
    for (i = 0; i < n; i++) {
        if (nxe_json_string(nxe_json_array_get(ops, i), &op) == NGX_OK
            && ngx_http_auth_jwt_str_eq(&op, "verify"))
        {
            return 0;
        }
    }

    return 1;
}

/* whether a JWK holds secret material that is meant for decryption */
static ngx_flag_t
ngx_http_auth_jwt_jwk_wants_enc(nxe_json_t *jwk)
{
    ngx_str_t use, alg;

    if (nxe_json_string(nxe_json_object_get(jwk, "use"), &use) == NGX_OK) {
        /* a public key published for encryption cannot decrypt */
        return ngx_http_auth_jwt_str_eq(&use, "enc")
               && (nxe_json_object_get(jwk, "d") != NULL
                   || nxe_json_object_get(jwk, "k") != NULL);
    }

    if (nxe_json_string(nxe_json_object_get(jwk, "alg"), &alg) == NGX_OK
        && !ngx_http_auth_jwt_alg_is_jwe(&alg))
    {
        return 0;
    }

    /* a private key without "use" */
    return nxe_json_object_get(jwk, "d") != NULL;
}

/*
 * The library's reason for skipping an oct key does not name the key and can
 * be muted.  Only use="enc" is reported: without "use" the key may be an
 * HMAC verification key, which needs no "alg".
 */
static void
ngx_http_auth_jwt_jwk_warn_no_alg(nxe_json_t *jwk, ngx_log_t *log)
{
    ngx_str_t kty, use, kid;

    if (nxe_json_object_get(jwk, "alg") != NULL
        || nxe_json_string(nxe_json_object_get(jwk, "kty"), &kty) != NGX_OK
        || nxe_json_string(nxe_json_object_get(jwk, "use"), &use) != NGX_OK
        || !ngx_http_auth_jwt_str_eq(&kty, "oct")
        || !ngx_http_auth_jwt_str_eq(&use, "enc"))
    {
        return;
    }

    if (nxe_json_string(nxe_json_object_get(jwk, "kid"), &kid) != NGX_OK) {
        ngx_str_null(&kid);
    }

    ngx_log_error(NGX_LOG_WARN, log, 0,
                  "auth_jwt: oct key (kid \"%V\") without \"alg\""
                  " cannot be used for decryption", &kid);
}

/* what the module needs to know about a JWKS beyond what the parsers tell */
typedef struct {
    nxe_json_t *keys;           /* of the parsed document, owned by `json` */
    nxe_json_t *json;
    ngx_flag_t  wants_enc;      /* some key is secret material to decrypt */
    ngx_flag_t  enc_only;       /* no key is expected to verify */
} ngx_http_auth_jwt_jwks_scan_t;

/* an unreadable document leaves every member zero */
static void
ngx_http_auth_jwt_jwks_scan(const ngx_str_t *buf,
    ngx_http_auth_jwt_jwks_scan_t *scan)
{
    size_t i, n;
    ngx_str_t doc;
    nxe_json_t *jwk;

    ngx_memzero(scan, sizeof(*scan));

    doc = *buf;

    scan->json = nxe_json_parse(&doc, NULL);
    if (scan->json == NULL) {
        return;
    }

    scan->keys = nxe_json_object_get(scan->json, "keys");
    n = nxe_json_array_size(scan->keys);
    scan->enc_only = n > 0;

    for (i = 0; i < n; i++) {
        jwk = nxe_json_array_get(scan->keys, i);

        scan->wants_enc |= ngx_http_auth_jwt_jwk_wants_enc(jwk);
        scan->enc_only &= ngx_http_auth_jwt_jwk_is_enc_only(jwk);
    }
}

static void
ngx_http_auth_jwt_jwks_warn_no_alg(const ngx_http_auth_jwt_jwks_scan_t *scan,
    ngx_log_t *log)
{
    size_t i, n;

    if (log == NULL || scan->json == NULL) {
        return;
    }

    n = nxe_json_array_size(scan->keys);

    for (i = 0; i < n; i++) {
        ngx_http_auth_jwt_jwk_warn_no_alg(nxe_json_array_get(scan->keys, i),
                                          log);
    }
}

/*
 * Run a JWKS parser, keeping the rejection reasons of an expected failure out
 * of the error log unless debugging.
 */
static nxe_jwx_jwks_t *
ngx_http_auth_jwt_key_parse_jwks(
    nxe_jwx_jwks_t *(*parse)(const ngx_str_t *, ngx_pool_t *),
    const ngx_str_t *buf, ngx_pool_t *pool, const ngx_flag_t expected)
{
    ngx_log_t quiet, *orig = pool->log;
    nxe_jwx_jwks_t *jwks;

    if (expected && orig != NULL) {
        quiet = *orig;
        if (quiet.log_level < NGX_LOG_DEBUG) {
            quiet.log_level = 0;
        }
        pool->log = &quiet;
    }

    jwks = parse(buf, pool);
    pool->log = orig;

    return jwks;
}

/*
 * Parse one key document into the keysets selected by `need`: the
 * verification keyset and, for JWKS, the decryption keyset.  While loading
 * the configuration both are needed because the order of auth_jwt_type and
 * the key directives is free.  Returns 0 when at least one of them is usable.
 */
static int
ngx_http_auth_jwt_key_parse(ngx_pool_t *pool, const ngx_str_t *buf,
    const int is_jwks, const ngx_uint_t need, nxe_jwx_jwks_t **sig,
    nxe_jwx_jwks_t **enc)
{
    ngx_http_auth_jwt_jwks_scan_t scan;

    *sig = NULL;
    *enc = NULL;

    if (!is_jwks) {
        if (need & NGX_HTTP_AUTH_JWT_KEY_SIG) {
            *sig = nxe_jwx_jwks_parse_keyval(buf, pool);
        }
        return *sig == NULL;
    }

    ngx_memzero(&scan, sizeof(scan));

    if (need & NGX_HTTP_AUTH_JWT_KEY_ENC) {
        ngx_http_auth_jwt_jwks_scan(buf, &scan);

        /* a verification-only document has nothing to decrypt with */
        *enc = ngx_http_auth_jwt_key_parse_jwks(
            nxe_jwx_jwks_parse_enc, buf, pool,
            (need & NGX_HTTP_AUTH_JWT_KEY_SIG) && !scan.wants_enc);

        ngx_http_auth_jwt_jwks_warn_no_alg(&scan, pool->log);
    }

    if (need & NGX_HTTP_AUTH_JWT_KEY_SIG) {
        /* a decryption-only document has nothing to verify with.  Without
         * a usable decryption key, this parser is left to report the reason */
        *sig = ngx_http_auth_jwt_key_parse_jwks(
            nxe_jwx_jwks_parse, buf, pool, *enc != NULL && scan.enc_only);
    }

    if (scan.json != NULL) {
        nxe_json_free(scan.json);
    }

    return *sig == NULL && *enc == NULL;
}

static int
ngx_http_auth_jwt_key_import_file(ngx_pool_t *pool,
    ngx_http_auth_jwt_keystore_t **keystore,
    const char *path, const int is_jwks, const ngx_uint_t need)
{
    ngx_str_t contents;
    ngx_file_info_t fi;
    ngx_fd_t fd;
    ssize_t n;
    int rc = 1;

    if (path == NULL) {
        return 1;
    }

    fd = ngx_open_file(path, NGX_FILE_RDONLY, NGX_FILE_OPEN, 0);
    if (fd == NGX_INVALID_FILE) {
        return 1;
    }

    if (ngx_fd_info(fd, &fi) == NGX_FILE_ERROR) {
        ngx_close_file(fd);
        return 1;
    }

    if (ngx_file_size(&fi) <= 0
        || (size_t) ngx_file_size(&fi) > NXE_JWX_MAX_JWKS_SIZE)
    {
        ngx_close_file(fd);
        return 1;
    }

    contents.len = (size_t) ngx_file_size(&fi);
    contents.data = ngx_pnalloc(pool, contents.len);
    if (contents.data == NULL) {
        ngx_close_file(fd);
        return 1;
    }

    n = ngx_read_fd(fd, contents.data, contents.len);
    ngx_close_file(fd);

    if (n >= 0 && (size_t) n == contents.len) {
        rc = ngx_http_auth_jwt_key_import_string(pool, keystore,
                                                 (char *) contents.data,
                                                 contents.len, is_jwks, need);
    }

    /* the file may hold private or shared keys, and the parsed keys do not
     * refer to this buffer */
    OPENSSL_cleanse(contents.data, contents.len);

    return rc;
}

/*
 * Free the tree a revocation file entry currently holds.  Registered as a
 * per-entry pool cleanup so the tree is released exactly once when the
 * configuration pool is destroyed, regardless of how many loc_conf arrays
 * share the entry and how many times the tree was swapped at runtime.
 */
static void
ngx_http_auth_jwt_revocation_file_cleanup(void *data)
{
    ngx_http_auth_jwt_revocation_file_t *e = data;

    nxe_json_free(e->tree);
    e->tree = NULL;
}

static ngx_inline ngx_uint_t
ngx_http_auth_jwt_revocation_sig_equal(
    const ngx_http_auth_jwt_revocation_sig_t *a,
    const ngx_http_auth_jwt_revocation_sig_t *b)
{
    return a->mtime == b->mtime && a->size == b->size && a->uniq == b->uniq;
}

/*
 * Read and parse a revocation list file into an object tree.
 *
 * The signature is taken from the opened descriptor so it describes the
 * bytes actually read, even if the file is replaced during the load.
 * `pool` only holds the read buffer (and is the logging context of the
 * parser); the returned tree is malloc-backed and owned by the caller.
 *
 * Returns NGX_DECLINED when the content is unusable (empty, oversized,
 * malformed, not an object) and NGX_ERROR for I/O or resource failures
 * that may succeed on a later attempt.
 */
static ngx_int_t
ngx_http_auth_jwt_revocation_load(ngx_pool_t *pool, const char *path,
    nxe_json_t **tree, ngx_http_auth_jwt_revocation_sig_t *sig)
{
    ngx_str_t contents;
    ngx_file_info_t fi;
    ngx_fd_t fd;
    ssize_t n;
    nxe_json_t *parsed;

    if (path == NULL) {
        return NGX_ERROR;
    }

    /* O_NONBLOCK: opening a FIFO with no writer would block the worker */
    fd = ngx_open_file(path, NGX_FILE_RDONLY | NGX_FILE_NONBLOCK,
                       NGX_FILE_OPEN, 0);
    if (fd == NGX_INVALID_FILE) {
        return NGX_ERROR;
    }

    if (ngx_fd_info(fd, &fi) == NGX_FILE_ERROR) {
        ngx_close_file(fd);
        return NGX_ERROR;
    }

    /* set before any content rejection so the caller can cache it */
    sig->mtime = ngx_file_mtime(&fi);
    sig->size = ngx_file_size(&fi);
    sig->uniq = ngx_file_uniq(&fi);

    if (!ngx_is_file(&fi)
        || ngx_file_size(&fi) <= 0
        || (size_t) ngx_file_size(&fi) > NXE_JSON_MAX_SIZE)
    {
        ngx_close_file(fd);
        return NGX_DECLINED;
    }

    contents.len = (size_t) ngx_file_size(&fi);
    contents.data = ngx_pnalloc(pool, contents.len);
    if (contents.data == NULL) {
        ngx_close_file(fd);
        return NGX_ERROR;
    }

    n = ngx_read_fd(fd, contents.data, contents.len);
    ngx_close_file(fd);

    if (n < 0 || (size_t) n != contents.len) {
        return NGX_ERROR;
    }

    parsed = nxe_json_parse(&contents, pool);
    if (parsed == NULL) {
        return NGX_DECLINED;
    }

    if (!nxe_json_is_object(parsed)) {
        nxe_json_free(parsed);
        return NGX_DECLINED;
    }

    *tree = parsed;

    return NGX_OK;
}

/*
 * Reload a revocation list when its file changed.
 *
 * Called before every lookup; the common case is a single unsigned
 * comparison against the event loop's cached clock.  stat() runs at most
 * once per `interval` per worker, and the file is re-read only when its
 * signature changed.
 *
 * Any failure keeps the previous tree: dropping it would silently
 * re-admit revoked tokens.  A content failure remembers the failing
 * signature so a bad file is neither re-parsed nor re-logged until it
 * changes again.  An I/O or resource failure (e.g. EMFILE) remembers
 * nothing, because the unchanged file would otherwise never be retried
 * once the condition clears; it is retried every interval.
 */
static void
ngx_http_auth_jwt_revocation_refresh(
    ngx_http_auth_jwt_revocation_file_t *e, ngx_log_t *log)
{
    ngx_file_info_t fi;
    ngx_http_auth_jwt_revocation_sig_t sig, loaded;
    nxe_json_t *tree;
    ngx_pool_t *pool;
    ngx_int_t rc;

    if (e->interval == 0
        || (ngx_msec_t) (ngx_current_msec - e->last_check) < e->interval)
    {
        return;
    }

    e->last_check = ngx_current_msec;

    if (ngx_file_info(e->path, &fi) == NGX_FILE_ERROR) {
        if (!e->stat_failed) {
            e->stat_failed = 1;
            ngx_log_error(NGX_LOG_ERR, log, ngx_errno,
                          "auth_jwt: revocation list \"%s\" is not"
                          " accessible, keeping previous list", e->path);
        }
        return;
    }

    if (!ngx_is_file(&fi)) {
        if (!e->stat_failed) {
            e->stat_failed = 1;
            ngx_log_error(NGX_LOG_ERR, log, 0,
                          "auth_jwt: revocation list \"%s\" is not a regular"
                          " file, keeping previous list", e->path);
        }
        return;
    }

    e->stat_failed = 0;

    sig.mtime = ngx_file_mtime(&fi);
    sig.size = ngx_file_size(&fi);
    sig.uniq = ngx_file_uniq(&fi);

    if (ngx_http_auth_jwt_revocation_sig_equal(&sig, &e->sig)) {
        return;
    }

    if (e->has_failed
        && ngx_http_auth_jwt_revocation_sig_equal(&sig, &e->failed_sig))
    {
        return;
    }

    pool = ngx_create_pool(NGX_DEFAULT_POOL_SIZE, log);
    if (pool == NULL) {
        return;
    }

    rc = ngx_http_auth_jwt_revocation_load(pool, e->path, &tree, &loaded);

    ngx_destroy_pool(pool);

    if (rc == NGX_DECLINED) {
        e->failed_sig = loaded;
        e->has_failed = 1;
        e->load_failed = 0;
        ngx_log_error(NGX_LOG_ERR, log, 0,
                      "auth_jwt: failed to reload revocation list \"%s\","
                      " keeping previous list", e->path);
        return;
    }

    if (rc != NGX_OK) {
        if (!e->load_failed) {
            e->load_failed = 1;
            ngx_log_error(NGX_LOG_ERR, log, ngx_errno,
                          "auth_jwt: failed to read revocation list \"%s\","
                          " keeping previous list and retrying", e->path);
        }
        return;
    }

    nxe_json_free(e->tree);
    e->tree = tree;
    e->sig = loaded;
    e->has_failed = 0;
    e->load_failed = 0;

    ngx_log_error(NGX_LOG_NOTICE, log, 0,
                  "auth_jwt: reloaded revocation list \"%s\"", e->path);
}

/*
 * Find or create the entry for `path`.  Entries are shared per path so the
 * same file referenced from several blocks is stat()ed and parsed once.
 *
 * An entry follows file changes when any directive naming it set a
 * `reload=` interval; the shortest interval wins.
 */
static ngx_http_auth_jwt_revocation_file_t *
ngx_http_auth_jwt_revocation_file_get(ngx_conf_t *cf, const char *path,
    ngx_msec_t interval)
{
    ngx_http_auth_jwt_revocation_file_t *e;
    ngx_pool_cleanup_t *cln;
    nxe_json_t *tree;
    ngx_http_auth_jwt_revocation_sig_t sig;
    ngx_pool_t *tmp;
    ngx_int_t rc;

    for (e = ngx_http_auth_jwt_revocation_files; e != NULL; e = e->next) {
        if (ngx_strcmp(e->path, path) == 0) {
            if (interval != 0
                && (e->interval == 0 || interval < e->interval))
            {
                e->interval = interval;
            }
            return e;
        }
    }

    tmp = ngx_create_pool(NGX_DEFAULT_POOL_SIZE, cf->log);
    if (tmp == NULL) {
        return NULL;
    }

    rc = ngx_http_auth_jwt_revocation_load(tmp, path, &tree, &sig);

    ngx_destroy_pool(tmp);

    if (rc != NGX_OK) {
        return NULL;
    }

    e = ngx_pcalloc(cf->pool, sizeof(ngx_http_auth_jwt_revocation_file_t));
    if (e == NULL) {
        nxe_json_free(tree);
        return NULL;
    }

    e->path = (char *) ngx_http_auth_jwt_strdup(cf->pool,
                                                (u_char *) path,
                                                ngx_strlen(path));
    if (e->path == NULL) {
        nxe_json_free(tree);
        return NULL;
    }

    /* nxe_json trees are malloc-based; tie their lifetime to the config
     * pool so they are freed on reload (no manual per-conf cleanup). */
    cln = ngx_pool_cleanup_add(cf->pool, 0);
    if (cln == NULL) {
        nxe_json_free(tree);
        return NULL;
    }

    e->tree = tree;
    e->sig = sig;
    e->interval = interval;
    e->last_check = ngx_current_msec;

    cln->handler = ngx_http_auth_jwt_revocation_file_cleanup;
    cln->data = e;

    e->next = ngx_http_auth_jwt_revocation_files;
    ngx_http_auth_jwt_revocation_files = e;

    return e;
}

/*
 * Load a revocation list file and add its entry to *list (an array of
 * ngx_http_auth_jwt_revocation_file_t *).  The directive may be repeated,
 * accumulating one entry per file; lookups walk every entry's keys as a
 * union.
 *
 * Entries are stored newest-file-first within a block: on a duplicate key
 * across repeated directives the validator's first-match then resolves to
 * the latest file (last-file-wins).  Merge still appends parent entries
 * after the child's, so child blocks keep precedence over parent blocks.
 *
 * Returns 0 on success, non-zero on failure.
 */
static int
ngx_http_auth_jwt_fill_revocation_list_by_file(ngx_conf_t *cf,
    ngx_array_t **list, const char *path, ngx_msec_t interval)
{
    ngx_http_auth_jwt_revocation_file_t *e, **slot;

    if (path == NULL) {
        return 1;
    }

    e = ngx_http_auth_jwt_revocation_file_get(cf, path, interval);
    if (e == NULL) {
        return 1;
    }

    if (*list == NULL) {
        *list = ngx_array_create(cf->pool, 1,
                                 sizeof(ngx_http_auth_jwt_revocation_file_t *));
        if (*list == NULL) {
            return 1;
        }
    }

    slot = ngx_array_push(*list);
    if (slot == NULL) {
        return 1;
    }

    if ((*list)->nelts > 1) {
        ngx_http_auth_jwt_revocation_file_t **elts = (*list)->elts;

        ngx_memmove(&elts[1], &elts[0],
                    ((*list)->nelts - 1) * sizeof(*elts));
        elts[0] = e;
    } else {
        *slot = e;
    }

    return 0;
}

static int
ngx_http_auth_jwt_key_import_string(ngx_pool_t *pool,
    ngx_http_auth_jwt_keystore_t **keystore,
    const char *input, const size_t len,
    const int is_jwks, const ngx_uint_t need)
{
    ngx_str_t buf;
    nxe_jwx_jwks_t *sig, *enc;

    if (input == NULL) {
        return 1;
    }

    buf.data = (u_char *) input;
    buf.len = (len > 0) ? len : ngx_strlen(input);

    if (ngx_http_auth_jwt_key_parse(pool, &buf, is_jwks, need, &sig,
                                    &enc) != 0)
    {
        return 1;
    }

    if (*keystore == NULL) {
        *keystore = ngx_http_auth_jwt_keystore_create(pool);
        if (*keystore == NULL) {
            return 1;
        }
    }

    if (ngx_http_auth_jwt_keystore_add(*keystore, sig, enc) != NGX_OK) {
        return 1;
    }

    return 0;
}

static ngx_http_auth_jwt_ctx_t *
ngx_http_auth_jwt_get_module_ctx(ngx_http_request_t *r)
{
    ngx_pool_cleanup_t *cln;
    ngx_http_auth_jwt_ctx_t *ctx;

    ctx = ngx_http_get_module_ctx(r, ngx_http_auth_jwt_module);

    if (ctx == NULL && (r->internal || r->filter_finalize)) {
        /*
         * if module context was reset, the original address
         * can still be found in the cleanup handler
         */
        for (cln = r->pool->cleanup; cln; cln = cln->next) {
            if (cln->handler == ngx_http_auth_jwt_cleanup) {
                ctx = cln->data;
                break;
            }
        }
    }

    return ctx;
}

typedef enum {
    NGX_HTTP_AUTH_JWT_VARIABLE_HEADER = 0,
    NGX_HTTP_AUTH_JWT_VARIABLE_CLAIM,
    NGX_HTTP_AUTH_JWT_VARIABLE_CLAIMS
} ngx_http_auth_jwt_variable_find_t;

/*
 * Copy, turning CR/LF into spaces: a value from a token must not be able to
 * split a header it is copied into.  dst may be src.
 */
static void
ngx_http_auth_jwt_blank_crlf(u_char *dst, const u_char *src, size_t len)
{
    size_t i;

    for (i = 0; i < len; i++) {
        dst[i] = (src[i] == CR || src[i] == LF) ? ' ' : src[i];
    }
}

static ngx_int_t
ngx_http_auth_jwt_variable_find(ngx_http_request_t *r,
    ngx_http_variable_value_t *v,
    const ngx_str_t *name,
    const ngx_http_auth_jwt_variable_find_t use)
{
    char *str = NULL, *prefix = NULL;
    const char *value;
    size_t len, prefix_len;
    u_char *data, *key = NULL, *var;
    ngx_http_auth_jwt_ctx_t *ctx;
    ngx_http_auth_jwt_loc_conf_t *cf;
    auth_jwt_get jwt_get;
    auth_jwt_get_json jwt_get_json;

    ctx = ngx_http_auth_jwt_get_module_ctx(r);
    if (!ctx || !ctx->jwt) {
        v->not_found = 1;
        return NGX_OK;
    }

    cf = ngx_http_get_module_loc_conf(r, ngx_http_auth_jwt_module);
    if (!cf) {
        v->not_found = 1;
        return NGX_OK;
    }

    if (use == NGX_HTTP_AUTH_JWT_VARIABLE_HEADER) {
        prefix = NGX_HTTP_AUTH_JWT_HEADER_VAR_PREFIX;
        jwt_get = ngx_auth_jwt_claims_get_header;
        jwt_get_json = ngx_auth_jwt_claims_get_headers_json;
    } else {
        if (!ctx->verified) {
            v->not_found = 1;
            return NGX_OK;
        }

        if (use == NGX_HTTP_AUTH_JWT_VARIABLE_CLAIM) {
            prefix = NGX_HTTP_AUTH_JWT_CLAIM_VAR_PREFIX;
        }
        jwt_get = ngx_auth_jwt_claims_get_grant;
        jwt_get_json = ngx_auth_jwt_claims_get_grants_json;
    }

    if (prefix) {
        prefix_len = strlen(prefix);

        if (name->len <= prefix_len) {
            v->not_found = 1;
            return NGX_OK;
        }

        len = name->len - prefix_len;
        var = name->data + prefix_len;

        key = ngx_pcalloc(r->pool, len + 1);
        if (key == NULL) {
            return NGX_ERROR;
        }

        ngx_memcpy(key, var, len);
    }

    value = (*jwt_get)(ctx->jwt, (char *) key,
                       cf->nested.delimiter, cf->nested.quote);
    if (value == NULL) {
        size_t i, t;

        str = (*jwt_get_json)(ctx->jwt, (char *) key,
                              cf->nested.delimiter, cf->nested.quote,
                              r->pool);
        if (str == NULL) {
            v->not_found = 1;
            return NGX_OK;
        }

        if (use == NGX_HTTP_AUTH_JWT_VARIABLE_CLAIM) {
            len = strlen(str);

            for (i = t = 0; i < len; i++) {
                switch (str[i]) {
                case '[':
                case ']':
                case '"':
                    break;
                default:
                    str[t++] = str[i];
                }
            }
            str[t] = '\0';
        }

        value = str;
    }

    len = strlen(value);
    data = ngx_pcalloc(r->pool, len + 1);
    if (data == NULL) {
        return NGX_ERROR;
    }
    ngx_http_auth_jwt_blank_crlf(data, (const u_char *) value, len);

    v->data = data;
    v->len = len;
    v->valid = 1;
    v->no_cacheable = 0;
    v->not_found = 0;

    return NGX_OK;
}

static ngx_int_t
ngx_http_auth_jwt_variable_header(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    return ngx_http_auth_jwt_variable_find(r, v, (ngx_str_t *) data,
                                           NGX_HTTP_AUTH_JWT_VARIABLE_HEADER);
}

static ngx_int_t
ngx_http_auth_jwt_variable_claim(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    return ngx_http_auth_jwt_variable_find(r, v, (ngx_str_t *) data,
                                           NGX_HTTP_AUTH_JWT_VARIABLE_CLAIM);
}

static ngx_int_t
ngx_http_auth_jwt_variable_claims(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    return ngx_http_auth_jwt_variable_find(r, v, (ngx_str_t *) data,
                                           NGX_HTTP_AUTH_JWT_VARIABLE_CLAIMS);
}

static ngx_int_t
ngx_http_auth_jwt_variable_payload(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    ngx_http_auth_jwt_ctx_t *ctx;

    ctx = ngx_http_auth_jwt_get_module_ctx(r);
    if (ctx == NULL || !ctx->verified || ctx->payload.len == 0) {
        v->not_found = 1;
        return NGX_OK;
    }

    v->data = ctx->payload.data;
    v->len = ctx->payload.len;
    v->valid = 1;
    v->no_cacheable = 0;
    v->not_found = 0;

    return NGX_OK;
}

static ngx_int_t
ngx_http_auth_jwt_variable_nowtime(ngx_http_request_t *r,
    ngx_http_variable_value_t *v,
    uintptr_t data)
{
    time_t now;

    v->data = ngx_pnalloc(r->pool, sizeof("4294967295") - 1);
    if (v->data == NULL) {
        return NGX_ERROR;
    }

    now = ngx_time();

    v->len = ngx_sprintf(v->data, "%ui", now) - v->data;

    v->valid = 1;
    v->no_cacheable = 0;
    v->not_found = 0;

    return NGX_OK;
}

static char *
ngx_http_auth_jwt_conf_set_token_variable(ngx_conf_t *cf,
    ngx_command_t *cmd, void *conf)
{
    ngx_http_auth_jwt_loc_conf_t *lcf;
    ngx_str_t *value;

    lcf = conf;
    value = cf->args->elts;

    if (ngx_strcmp(value[1].data, "off") == 0) {
        lcf->enabled = 0;
        return NGX_CONF_OK;
    }

    lcf->enabled = 1;

    lcf->realm.data = value[1].data;
    lcf->realm.len = value[1].len;

    if (cf->args->nelts > 2) {
        /* check argument starts with "token=" */
        const char *starts_with = "token=";
        const size_t starts_with_len = sizeof("token=") - 1;
        if (value[2].len <= starts_with_len
            || ngx_strncmp(value[2].data, starts_with, starts_with_len) != 0)
        {
            return "no token specified";
        }

        value[2].data = value[2].data + starts_with_len;
        value[2].len = value[2].len - starts_with_len;

        if (value[2].data[0] != '$') {
            return "token is not a variable specified";
        }

        value[2].data++;
        value[2].len--;

        lcf->token_variable = ngx_http_get_variable_index(cf, &value[2]);
        if (lcf->token_variable == NGX_ERROR) {
            return "no token variables";
        }
    }

    return NGX_CONF_OK;
}

static char *
ngx_http_auth_jwt_conf_set_variable(ngx_conf_t *cf,
    ngx_command_t *cmd, void *conf,
    const char *prefix,
    ngx_http_get_variable_pt get_handler)
{
    ngx_http_auth_jwt_loc_conf_t *lcf;
    ngx_str_t *str, *value;
    ngx_http_variable_t *var;
    size_t prefix_len = strlen(prefix);

    lcf = conf;
    value = cf->args->elts;

    if (value[1].data[0] != '$') {
        return "not a variable specified";
    }

    value[1].data++;
    value[1].len--;

    if (lcf->set_vars == NGX_CONF_UNSET_PTR) {
        lcf->set_vars = ngx_array_create(cf->pool, 4, sizeof(ngx_str_t));
        if (lcf->set_vars == NULL) {
            return "failed to allocate";
        }
    }

    str = ngx_array_push(lcf->set_vars);
    if (str == NULL) {
        return "failed to allocate iteam";
    }

    str->len = value[2].len + prefix_len;
    str->data = ngx_pnalloc(cf->pool, str->len);
    if (str->data == NULL) {
        return "failed to allocate variable";
    }

    ngx_memcpy(str->data, prefix, prefix_len);
    ngx_memcpy(str->data + prefix_len, value[2].data, value[2].len);

    var = ngx_http_add_variable(cf, &value[1], NGX_HTTP_VAR_CHANGEABLE);
    if (var == NULL) {
        return "failed to add variable";
    }

    var->get_handler = get_handler;
    var->data = (uintptr_t) str;

    return NGX_CONF_OK;
}

static char *
ngx_http_auth_jwt_conf_set_claim(ngx_conf_t *cf,
    ngx_command_t *cmd, void *conf)
{
    return
        ngx_http_auth_jwt_conf_set_variable(cf, cmd, conf,
                                            NGX_HTTP_AUTH_JWT_CLAIM_VAR_PREFIX,
                                            ngx_http_auth_jwt_variable_claim);
}

static char *
ngx_http_auth_jwt_conf_set_header(ngx_conf_t *cf,
    ngx_command_t *cmd, void *conf)
{
    return
        ngx_http_auth_jwt_conf_set_variable(cf, cmd, conf,
                                            NGX_HTTP_AUTH_JWT_HEADER_VAR_PREFIX,
                                            ngx_http_auth_jwt_variable_header);
}

static char *
ngx_http_auth_jwt_conf_set_revocation(ngx_conf_t *cf,
    ngx_command_t *cmd, void *conf)
{
    char *file;
    ngx_str_t *value, s;
    ngx_array_t **revocation;
    ngx_msec_t interval = 0;
    char *p = conf;

    revocation = (ngx_array_t **) (p + cmd->offset);

    value = cf->args->elts;

    if (value[1].len == 0) {
        return "is empty";
    }

    if (cf->args->nelts == 3) {
        if (ngx_strncmp(value[2].data, "reload=", 7) != 0) {
            ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                               "invalid parameter \"%V\"", &value[2]);
            return NGX_CONF_ERROR;
        }

        s.data = value[2].data + 7;
        s.len = value[2].len - 7;

        interval = (s.len == 0) ? (ngx_msec_t) NGX_ERROR
                                : (ngx_msec_t) ngx_parse_time(&s, 0);

        if (interval == (ngx_msec_t) NGX_ERROR || interval < 1000) {
            ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                               "invalid reload interval \"%V\""
                               " (minimum is 1s)", &value[2]);
            return NGX_CONF_ERROR;
        }
    }

    if (ngx_conf_full_name(cf->cycle, &value[1], 1) != NGX_OK) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "\"%V\" directive failed to get full name: \"%V\"",
                           &cmd->name, &value[1]);
        return NGX_CONF_ERROR;
    }

    file = (char *) ngx_http_auth_jwt_strdup(cf->pool,
                                             value[1].data, value[1].len);
    if (file == NULL) {
        return "failed to allocate file";
    }

    if (ngx_http_auth_jwt_fill_revocation_list_by_file(cf, revocation, file,
                                                       interval)
        != 0)
    {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "\"%V\" directive failed to load file: \"%s\"",
                           &cmd->name,file);
        return NGX_CONF_ERROR;
    }

    return NGX_CONF_OK;
}

static char *
ngx_http_auth_jwt_conf_set_key_file(ngx_conf_t *cf,
    ngx_command_t *cmd, void *conf)
{
    char *file;
    ngx_flag_t jwks = 1;
    ngx_http_auth_jwt_loc_conf_t *lcf;
    ngx_str_t *value;

    lcf = conf;
    value = cf->args->elts;

    if (value[1].len == 0) {
        return "is empty";
    }

    if (cf->args->nelts > 2 && value[2].len > 0) {
        if (ngx_strncmp("keyval", value[2].data, value[2].len) == 0) {
            jwks = 0;
        } else if (ngx_strncmp("jwks", value[2].data, value[2].len) != 0) {
            return "format is incorrect";
        }
    }

    if (value[1].data[0] == '$') {
        ngx_str_t var;
        ngx_http_auth_jwt_key_file_t *key_file;

        if (lcf->key.files == NULL) {
            lcf->key.files = ngx_array_create(cf->pool, 1, sizeof(*key_file));
            if (lcf->key.files == NULL) {
                return "failed to allocate";
            }
        }

        key_file = ngx_array_push(lcf->key.files);
        if (key_file == NULL) {
            return "failed to allocate item";
        }

        var.len = value[1].len - 1;
        var.data = value[1].data + 1;

        key_file->index = ngx_http_get_variable_index(cf, &var);
        if (key_file->index == NGX_ERROR) {
            return "no variables";
        }

        key_file->jwks = jwks;

        return NGX_CONF_OK;
    }

    if (ngx_conf_full_name(cf->cycle, &value[1], 1) != NGX_OK) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "\"%V\" directive failed to get full name: \"%V\"",
                           &cmd->name, &value[1]);
        return NGX_CONF_ERROR;
    }

    file = (char *) ngx_http_auth_jwt_strdup(cf->pool,
                                             value[1].data, value[1].len);
    if (file == NULL) {
        return "failed to allocate file";
    }

    if (ngx_http_auth_jwt_key_import_file(cf->pool, &lcf->key.vars, file,
                                          jwks,
                                          NGX_HTTP_AUTH_JWT_KEY_SIG
                                          | NGX_HTTP_AUTH_JWT_KEY_ENC) != 0)
    {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "\"%V\" directive failed to load %s file: \"%s\"",
                           &cmd->name, (jwks ? "jwks" : "key"), file);
        return NGX_CONF_ERROR;
    }

    return NGX_CONF_OK;
}

static char *
ngx_http_auth_jwt_conf_set_requirement(ngx_conf_t *cf,
    ngx_command_t *cmd, void *conf)
{
    ngx_str_t *value;
    ngx_array_t **requirements;
    ngx_http_auth_jwt_requirement_t *requirement;
    char *p = conf;

    requirements = (ngx_array_t **) (p + cmd->offset);

    value = cf->args->elts;

    if (cf->args->nelts != 4) {
        return "invalid params count in require";
    }

    if (*requirements == NULL) {
        *requirements = ngx_array_create(cf->pool, 4, sizeof(*requirement));
        if (*requirements == NULL) {
            return "failed to allocate memory for require";
        }
    }

    requirement = ngx_array_push(*requirements);
    if (requirement == NULL) {
        return "failed to allocate item for require";
    }

    if (value[1].len != 0) {
        requirement->name = (char *) ngx_http_auth_jwt_strdup(cf->pool,
                                                              value[1].data,
                                                              value[1].len);
        if (requirement->name == NULL) {
            return "failed to allocate item for require name";
        }
        requirement->segments = NULL;
        requirement->nsegments = 0;

        if (ngx_auth_jwt_field_is_jq_path((char *) value[1].data,
                                          value[1].len))
        {
            if (ngx_auth_jwt_field_parse(cf->pool,
                                         (char *) value[1].data, value[1].len,
                                         &requirement->segments,
                                         &requirement->nsegments) != NGX_OK)
            {
                return "invalid JQ-like field path syntax";
            }

            if (requirement->nsegments == 1
                && requirement->segments[0].type == NGX_AUTH_JWT_FIELD_KEY)
            {
                requirement->name = requirement->segments[0].u.key.name;
            }
        }
    } else {
        return "first argument should not be empty";
    }
    if (value[2].len != 0) {
        ngx_flag_t invalid_operator = 1;
        u_char *op_name = value[2].data;
        size_t op_len = value[2].len;

        /* skip '!' negate prefix for validation */
        if (op_len > 1 && op_name[0] == '!') {
            op_name++;
            op_len--;
        }

        for (int i = 0; ngx_http_auth_jwt_require_operators[i] != NULL; i++) {
            if (ngx_strlen(ngx_http_auth_jwt_require_operators[i]) == op_len
                && ngx_strncmp(ngx_http_auth_jwt_require_operators[i],
                               (char *) op_name, op_len) == 0)
            {
                invalid_operator = 0;
                break;
            }
        }
        if (invalid_operator == 1) {
            return
                "second argument should be one of available require operators";
        }
        requirement->operator = (char *) ngx_http_auth_jwt_strdup(cf->pool,
                                                                  value[2].data,
                                                                  value[2].len);
    } else {
        return "second argument should not be empty";
    }

    if (value[3].len != 0) {
        ngx_http_compile_complex_value_t ccv;

        requirement->value = ngx_palloc(cf->pool,
                                        sizeof(ngx_http_complex_value_t));
        if (requirement->value == NULL) {
            return "failed to allocate value variables";
        }

        ngx_memzero(&ccv, sizeof(ngx_http_compile_complex_value_t));

        ccv.cf = cf;
        ccv.value = &value[3];
        ccv.complex_value = requirement->value;

        if (ngx_http_compile_complex_value(&ccv) != NGX_OK) {
            return "no value variables";
        }
    } else {
        return "third argument should be variable";
    }

#if (NGX_PCRE)
    requirement->regex = NULL;

    /* precompile regex for match operator with static value */
    if (ngx_strcmp(requirement->operator,
                   NGX_AUTH_JWT_OPERATOR_MATCH) == 0
        || ngx_strcmp(requirement->operator, "!" NGX_AUTH_JWT_OPERATOR_MATCH)
        == 0)
    {
        if (requirement->value->lengths == NULL) {
            ngx_str_t pattern;
            nxe_json_t *pattern_json = NULL;
            ngx_regex_compile_t rgc;
            u_char errstr[NGX_MAX_CONF_ERRSTR];

            /* static value: decode JSON exactly like the request-time path */
            pattern = value[3];

            if (pattern.len > 5
                && ngx_strncmp(pattern.data, "json=", 5) == 0)
            {
                ngx_str_t encoded;

                encoded.data = pattern.data + 5;
                encoded.len = pattern.len - 5;

                pattern_json = nxe_json_parse(&encoded, cf->pool);

                if (pattern_json == NULL
                    || nxe_json_string(pattern_json, &pattern) != NGX_OK)
                {
                    nxe_json_free(pattern_json);
                    return "match operator requires a JSON string pattern";
                }
            }

            if (pattern.len > NGX_AUTH_JWT_MAX_REGEX_SIZE) {
                nxe_json_free(pattern_json);
                return "regex pattern too large";
            }

            ngx_memzero(&rgc, sizeof(ngx_regex_compile_t));
            rgc.pattern = pattern;
            rgc.pool = cf->pool;
            rgc.err.data = errstr;
            rgc.err.len = NGX_MAX_CONF_ERRSTR;

            if (ngx_regex_compile(&rgc) != NGX_OK) {
                nxe_json_free(pattern_json);
                ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                                   "regex compile failed: %V", &rgc.err);
                return NGX_CONF_ERROR;
            }

            nxe_json_free(pattern_json);
            requirement->regex = rgc.regex;
        }
    }
#endif

    return NGX_CONF_OK;
}

static char *
ngx_http_auth_jwt_conf_set_require_variable(ngx_conf_t *cf,
    ngx_command_t *cmd, void *conf)
{
    ngx_http_auth_jwt_loc_conf_t *lcf;
    ngx_str_t *value;
    ngx_uint_t i, n;
    ngx_int_t error_code = NGX_HTTP_UNAUTHORIZED;
    const char *error_with = "error=";
    const size_t error_with_len = sizeof("error=") - 1;

    lcf = conf;
    value = cf->args->elts;
    n = cf->args->nelts - 1;

    if (lcf->validate.variable.values == NULL) {
        lcf->validate.variable.values =
            ngx_array_create(cf->pool, 4,
                             sizeof(ngx_http_auth_jwt_require_variable_t));
        if (lcf->validate.variable.values == NULL) {
            return "failed to allocate memory for require";
        }
    }

    if (value[n].len >= error_with_len
        && ngx_strncmp(value[n].data, error_with, error_with_len) == 0)
    {
        value[n].data += error_with_len;
        value[n].len -= error_with_len;

        error_code = ngx_atoi(value[n].data, value[n].len);
        if (error_code < 400
            || error_code > 599
            || error_code == 444
            || error_code == 499)
        {
            ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                               "\"%V\" directive error code must be 400-599 "
                               "(excluding 444 and 499): \"%V\"",
                               &cmd->name, &value[n]);
            return NGX_CONF_ERROR;
        }

        --n;
        if (n == 0) {
            return "at least one variable must be specified";
        }
    }

    for (i = 1; i <= n; i++) {
        ngx_http_auth_jwt_require_variable_t *var;
        ngx_http_compile_complex_value_t ccv;

        if (value[i].data[0] != '$') {
            return "not a variable specified";
        }

        var = ngx_array_push(lcf->validate.variable.values);
        if (var == NULL) {
            return "failed to allocate item for require";
        }

        ngx_memzero(var, sizeof(ngx_http_auth_jwt_require_variable_t));
        var->error = error_code;

        ngx_memzero(&ccv, sizeof(ngx_http_compile_complex_value_t));

        ccv.cf = cf;
        ccv.value = &value[i];
        ccv.complex_value = &var->value;

        if (ngx_http_compile_complex_value(&ccv) != NGX_OK) {
            return "no value variables";
        }
    }

    return NGX_CONF_OK;
}

/*
 * Retire the current generation when the configuration pool is destroyed.
 * With master_process off the process survives a reload, so the generation
 * pool would otherwise never be freed.  A generation still pinned by a
 * request is freed by key_gen_release.
 */
static void
ngx_http_auth_jwt_key_cache_cleanup(void *data)
{
    ngx_http_auth_jwt_key_cache_t *cache = data;
    ngx_http_auth_jwt_key_gen_t *gen = cache->gen;

    if (gen == NULL) {
        return;
    }

    cache->gen = NULL;
    gen->retired = 1;

    if (gen->refs == 0) {
        ngx_destroy_pool(gen->pool);
    }
}

static ngx_http_auth_jwt_key_cache_t *
ngx_http_auth_jwt_key_cache_create(ngx_conf_t *cf)
{
    ngx_http_auth_jwt_key_cache_t *cache;
    ngx_pool_cleanup_t *cln;

    cache = ngx_pcalloc(cf->pool, sizeof(ngx_http_auth_jwt_key_cache_t));
    if (cache == NULL) {
        return NULL;
    }

    cln = ngx_pool_cleanup_add(cf->pool, 0);
    if (cln == NULL) {
        return NULL;
    }

    cln->handler = ngx_http_auth_jwt_key_cache_cleanup;
    cln->data = cache;

    return cache;
}

static char *
ngx_http_auth_jwt_conf_set_key_request(ngx_conf_t *cf,
    ngx_command_t *cmd, void *conf)
{
    ngx_flag_t jwks = 1;
    ngx_http_auth_jwt_loc_conf_t *lcf;
    ngx_str_t *value;
    ngx_http_auth_jwt_key_request_t *key_request;

    lcf = conf;
    value = cf->args->elts;

    if (value[1].len == 0) {
        return "is empty";
    }

    if (cf->args->nelts > 2 && value[2].len > 0) {
        if (ngx_strncmp("keyval", value[2].data, value[2].len) == 0) {
            jwks = 0;
        } else if (ngx_strncmp("jwks", value[2].data, value[2].len) != 0) {
            return "format is incorrect";
        }
    }

    if (lcf->key.requests == NULL) {
        lcf->key.requests = ngx_array_create(cf->pool, 1, sizeof(*key_request));
        if (lcf->key.requests == NULL) {
            return "failed to allocate";
        }
    }

    key_request = ngx_array_push(lcf->key.requests);
    if (key_request == NULL) {
        return "failed to allocate item";
    }

    key_request->cache = NULL;
    key_request->ttl = 0;
    key_request->seq = 0;
    key_request->owner = ngx_http_conf_get_module_srv_conf(cf,
                                                           ngx_http_core_module);
    key_request->ctx = NULL;

    if (value[1].data[0] == '$') {
        ngx_str_t var;

        var.len = value[1].len - 1;
        var.data = value[1].data + 1;

        key_request->index = ngx_http_get_variable_index(cf, &var);
        if (key_request->index == NGX_ERROR) {
            return "no variables";
        }

        ngx_str_null(&key_request->url);
    } else {
        key_request->index = -1;
        key_request->url = value[1];

        /* keys obtained from variables are never cached */
        key_request->cache = ngx_http_auth_jwt_key_cache_create(cf);
        if (key_request->cache == NULL) {
            return "failed to allocate cache";
        }
    }

    key_request->jwks = jwks;

    return NGX_CONF_OK;
}

static char *
ngx_http_auth_jwt_conf_set_key_cache(ngx_conf_t *cf,
    ngx_command_t *cmd, void *conf)
{
    ngx_http_auth_jwt_loc_conf_t *lcf = conf;
    ngx_int_t time;
    ngx_str_t *value;

    if (lcf->key_cache.time != NGX_CONF_UNSET_MSEC) {
        return "is duplicate";
    }

    value = cf->args->elts;

    time = ngx_parse_time(&value[1], 0);
    if (time == NGX_ERROR) {
        return "invalid time value";
    }

    lcf->key_cache.time = (ngx_msec_t) time;
    lcf->key_cache.refresh_on_miss = 0;

    if (cf->args->nelts > 2) {
        if (value[2].len != sizeof("refresh_on_miss") - 1
            || ngx_strncmp(value[2].data, "refresh_on_miss", value[2].len) != 0)
        {
            return "invalid parameter";
        }

        lcf->key_cache.refresh_on_miss = 1;
    }

    return NGX_CONF_OK;
}

static char *
ngx_http_auth_jwt_conf_set_allow_nested(ngx_conf_t *cf,
    ngx_command_t *cmd, void *conf)
{
    ngx_uint_t i;
    ngx_http_auth_jwt_loc_conf_t *lcf;
    ngx_str_t *value;

    lcf = conf;
    value = cf->args->elts;

    for (i = 1; i < cf->args->nelts; i++) {
        if (ngx_strncmp(value[i].data, "delimiter=", 10) == 0
            && value[i].len > 10)
        {
            value[i].data += 10;
            value[i].len -= 10;
            lcf->nested.delimiter = (char *) ngx_http_auth_jwt_strdup(cf->pool,
                                                                      value[i].
                                                                      data,
                                                                      value[i].
                                                                      len);
            continue;
        }

        if (ngx_strncmp(value[i].data, "quote=", 6) == 0 && value[i].len > 6) {
            value[i].data += 6;
            value[i].len -= 6;
            lcf->nested.quote = (char *) ngx_http_auth_jwt_strdup(cf->pool,
                                                                  value[i].data,
                                                                  value[i].len);
            continue;
        }

        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "\"%V\" invalid parameter \"%V\"",
                           &cmd->name, &value[i]);
        return NGX_CONF_ERROR;
    }

    if (lcf->nested.delimiter == NULL) {
        lcf->nested.delimiter = (char *) ngx_http_auth_jwt_strdup(cf->pool,
                                                                  (u_char *) ".",
                                                                  1);
    }

    if (lcf->nested.quote == NULL) {
        lcf->nested.quote = (char *) ngx_http_auth_jwt_strdup(cf->pool,
                                                              (u_char *) "\"",
                                                              1);
    }

    return NGX_CONF_OK;
}


static char *
ngx_http_auth_jwt_conf_set_www_authenticate(ngx_conf_t *cf,
    ngx_command_t *cmd, void *conf)
{
    ngx_http_auth_jwt_loc_conf_t *lcf = conf;
    ngx_str_t *value;
    ngx_http_compile_complex_value_t ccv;

    if (lcf->www_authenticate.mode != NGX_CONF_UNSET) {
        return "is duplicate";
    }

    value = cf->args->elts;

    if (ngx_strcmp(value[1].data, "on") == 0) {
        lcf->www_authenticate.mode = NGX_HTTP_AUTH_JWT_WWW_AUTH_DEFAULT;
        return NGX_CONF_OK;
    }

    if (ngx_strcmp(value[1].data, "off") == 0) {
        lcf->www_authenticate.mode = NGX_HTTP_AUTH_JWT_WWW_AUTH_OFF;
        return NGX_CONF_OK;
    }

    lcf->www_authenticate.value = ngx_palloc(cf->pool,
                                             sizeof(ngx_http_complex_value_t));
    if (lcf->www_authenticate.value == NULL) {
        return NGX_CONF_ERROR;
    }

    ngx_memzero(&ccv, sizeof(ngx_http_compile_complex_value_t));
    ccv.cf = cf;
    ccv.value = &value[1];
    ccv.complex_value = lcf->www_authenticate.value;

    if (ngx_http_compile_complex_value(&ccv) != NGX_OK) {
        return NGX_CONF_ERROR;
    }

    lcf->www_authenticate.mode = NGX_HTTP_AUTH_JWT_WWW_AUTH_CUSTOM;

    return NGX_CONF_OK;
}

static ngx_int_t
ngx_http_auth_jwt_pre_conf(ngx_conf_t *cf)
{
    ngx_http_variable_t *var, *v;

    ngx_http_auth_jwt_revocation_files = NULL;

    for (v = ngx_http_auth_jwt_vars; v->name.len; v++) {
        var = ngx_http_add_variable(cf, &v->name, v->flags);
        if (var == NULL) {
            return NGX_ERROR;
        }

        var->get_handler = v->get_handler;
        var->data = v->data;
    }

    return NGX_OK;
}

static ngx_int_t
ngx_http_auth_jwt_post_conf(ngx_conf_t *cf)
{
    if (nxe_phase_add_handler(cf, NGX_HTTP_PREACCESS_PHASE,
                              NXE_PHASE_PRIO_JWT,
                              ngx_http_auth_jwt_preaccess_handler,
                              "auth_jwt") != NGX_OK)
    {
        return NGX_ERROR;
    }

    if (nxe_phase_add_handler(cf, NGX_HTTP_ACCESS_PHASE,
                              NXE_PHASE_PRIO_JWT,
                              ngx_http_auth_jwt_access_handler,
                              "auth_jwt") != NGX_OK)
    {
        return NGX_ERROR;
    }

    return NGX_OK;
}

static void *
ngx_http_auth_jwt_create_loc_conf(ngx_conf_t *cf)
{
    ngx_http_auth_jwt_loc_conf_t *conf;

    conf = ngx_pcalloc(cf->pool, sizeof(ngx_http_auth_jwt_loc_conf_t));
    if (conf == NULL) {
        return NGX_CONF_ERROR;
    }

    conf->token_variable = NGX_CONF_UNSET;
    conf->set_vars = NGX_CONF_UNSET_PTR;
    conf->leeway = NGX_CONF_UNSET;
    conf->phase = NGX_CONF_UNSET;
    conf->type = NGX_CONF_UNSET;
    conf->key.files = NULL;
    conf->key.requests = NULL;
    conf->key.vars = NULL;
    conf->key_cache.time = NGX_CONF_UNSET_MSEC;
    conf->key_cache.refresh_on_miss = NGX_CONF_UNSET;
    conf->revocation.subs = NULL;
    conf->revocation.kids = NULL;
    conf->validate.requirement.claims = NULL;
    conf->validate.requirement.headers = NULL;
    conf->validate.variable.values = NULL;
    conf->validate.exp = NGX_CONF_UNSET;
    conf->validate.sig = NGX_CONF_UNSET;
    conf->nested.delimiter = NULL;
    conf->nested.quote = NULL;

    conf->www_authenticate.mode = NGX_CONF_UNSET;
    conf->www_authenticate.value = NULL;

    conf->enabled = NGX_CONF_UNSET;

    return conf;
}

/*
 * An entry inherited across a server boundary gets its own cache slot: the
 * same URL can resolve to a different endpoint in each server, and keys
 * fetched through one server must not be trusted by another.  Locations of
 * one server (including the implicit ones created by "if") share the slot.
 */
static ngx_int_t
ngx_http_auth_jwt_key_request_inherit(ngx_conf_t *cf,
    ngx_http_auth_jwt_key_request_t *dst,
    const ngx_http_auth_jwt_key_request_t *src)
{
    void *owner = ngx_http_conf_get_module_srv_conf(cf, ngx_http_core_module);

    *dst = *src;

    if (src->cache != NULL && src->owner != owner) {
        dst->owner = owner;
        dst->cache = ngx_http_auth_jwt_key_cache_create(cf);
        if (dst->cache == NULL) {
            return NGX_ERROR;
        }
    }

    return NGX_OK;
}

static char *
ngx_http_auth_jwt_merge_loc_conf(ngx_conf_t *cf, void *parent, void *child)
{
    ngx_http_auth_jwt_loc_conf_t *prev = parent;
    ngx_http_auth_jwt_loc_conf_t *conf = child;

    ngx_conf_merge_value(conf->token_variable,
                         prev->token_variable, NGX_CONF_UNSET);
    ngx_conf_merge_ptr_value(conf->set_vars, prev->set_vars, NULL);

    if (conf->key.files == NULL || conf->key.files->nelts == 0) {
        conf->key.files = prev->key.files;
    } else if (prev->key.files && prev->key.files->nelts) {
        ngx_uint_t i, len, n;
        ngx_http_auth_jwt_key_file_t *key_file, *var;

        len = conf->key.files->nelts;
        n = prev->key.files->nelts;

        ngx_array_push_n(conf->key.files, n);

        key_file = conf->key.files->elts;
        var = prev->key.files->elts;

        for (i = 0; i < len; i++) {
            key_file[n + i] = key_file[i];
        }
        for (i = 0; i < n; i++) {
            key_file[i] = var[i];
        }
    }

    if (conf->validate.requirement.claims == NULL
        || conf->validate.requirement.claims->nelts == 0)
    {
        conf->validate.requirement.claims = prev->validate.requirement.claims;
    } else if (prev->validate.requirement.claims
               && prev->validate.requirement.claims->nelts)
    {
        ngx_uint_t i, len, n;
        ngx_http_auth_jwt_requirement_t *requirement, *var;

        len = conf->validate.requirement.claims->nelts;
        n = prev->validate.requirement.claims->nelts;

        ngx_array_push_n(conf->validate.requirement.claims, n);

        requirement = conf->validate.requirement.claims->elts;
        var = prev->validate.requirement.claims->elts;

        for (i = 0; i < len; i++) {
            requirement[n + i] = requirement[i];
        }
        for (i = 0; i < n; i++) {
            requirement[i] = var[i];
        }
    }

    if (conf->validate.requirement.headers == NULL
        || conf->validate.requirement.headers->nelts == 0)
    {
        conf->validate.requirement.headers = prev->validate.requirement.headers;
    } else if (prev->validate.requirement.headers
               && prev->validate.requirement.headers->nelts)
    {
        ngx_uint_t i, len, n;
        ngx_http_auth_jwt_requirement_t *requirement, *var;

        len = conf->validate.requirement.headers->nelts;
        n = prev->validate.requirement.headers->nelts;

        ngx_array_push_n(conf->validate.requirement.headers, n);

        requirement = conf->validate.requirement.headers->elts;
        var = prev->validate.requirement.headers->elts;

        for (i = 0; i < len; i++) {
            requirement[n + i] = requirement[i];
        }
        for (i = 0; i < n; i++) {
            requirement[i] = var[i];
        }
    }

    if (conf->validate.variable.values == NULL
        || conf->validate.variable.values->nelts == 0)
    {
        conf->validate.variable.values = prev->validate.variable.values;
    } else if (prev->validate.variable.values
               && prev->validate.variable.values->nelts)
    {
        ngx_uint_t i, len, n;
        ngx_http_auth_jwt_require_variable_t *value, *var;

        len = conf->validate.variable.values->nelts;
        n = prev->validate.variable.values->nelts;

        ngx_array_push_n(conf->validate.variable.values, n);

        value = conf->validate.variable.values->elts;
        var = prev->validate.variable.values->elts;

        for (i = 0; i < len; i++) {
            value[n + i] = value[i];
        }
        for (i = 0; i < n; i++) {
            value[i] = var[i];
        }
    }

    if (prev->key.requests && prev->key.requests->nelts) {
        ngx_uint_t i, len, n;
        ngx_http_auth_jwt_key_request_t *key_request, *var;

        n = prev->key.requests->nelts;

        if (conf->key.requests == NULL || conf->key.requests->nelts == 0) {
            conf->key.requests = ngx_array_create(cf->pool, n,
                                                  sizeof(*key_request));
            if (conf->key.requests == NULL) {
                return NGX_CONF_ERROR;
            }
            len = 0;
        } else {
            len = conf->key.requests->nelts;
        }

        if (ngx_array_push_n(conf->key.requests, n) == NULL) {
            return NGX_CONF_ERROR;
        }

        key_request = conf->key.requests->elts;
        var = prev->key.requests->elts;

        for (i = 0; i < len; i++) {
            key_request[n + i] = key_request[i];
        }
        for (i = 0; i < n; i++) {
            if (ngx_http_auth_jwt_key_request_inherit(cf, &key_request[i],
                                                      &var[i]) != NGX_OK)
            {
                return NGX_CONF_ERROR;
            }
        }
    }

    ngx_conf_merge_msec_value(conf->key_cache.time, prev->key_cache.time, 0);
    ngx_conf_merge_value(conf->key_cache.refresh_on_miss,
                         prev->key_cache.refresh_on_miss, 0);

    ngx_conf_merge_sec_value(conf->leeway, prev->leeway, 0);

    ngx_conf_merge_value(conf->phase, prev->phase, NGX_HTTP_ACCESS_PHASE);
    ngx_conf_merge_value(conf->type, prev->type, NGX_HTTP_AUTH_JWT_TYPE_SIGNED);

    ngx_conf_merge_value(conf->validate.exp, prev->validate.exp, 1);
    ngx_conf_merge_value(conf->validate.sig, prev->validate.sig, 1);

    ngx_conf_merge_value(conf->enabled, prev->enabled, 0);
    ngx_conf_merge_str_value(conf->realm, prev->realm, "");

    if (conf->enabled == 1 && !conf->validate.sig
        && conf->type == NGX_HTTP_AUTH_JWT_TYPE_NESTED)
    {
        ngx_conf_log_error(NGX_LOG_WARN, cf, 0,
                           "auth_jwt: \"auth_jwt_validate_sig off\" with"
                           " \"auth_jwt_type nested\" does not verify the"
                           " signature of the inner token: anyone holding the"
                           " public encryption key can forge tokens");
    }

    if (ngx_http_auth_jwt_merge_revocation(&conf->revocation.subs,
                                           prev->revocation.subs) != NGX_OK
        || ngx_http_auth_jwt_merge_revocation(&conf->revocation.kids,
                                              prev->revocation.kids) != NGX_OK)
    {
        return NGX_CONF_ERROR;
    }

    if (prev->key.vars) {
        if (conf->key.vars == NULL) {
            conf->key.vars = ngx_http_auth_jwt_keystore_create(cf->pool);
            if (conf->key.vars == NULL) {
                ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                                   "auth_jwt: failed to allocate keystore");
                return NGX_CONF_ERROR;
            }
        }
        if (ngx_http_auth_jwt_keystore_append(conf->key.vars,
                                              prev->key.vars) != NGX_OK)
        {
            ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                               "auth_jwt: failed to inherit keystore");
            return NGX_CONF_ERROR;
        }
    }

    if (conf->nested.delimiter == NULL) {
        if (prev->nested.delimiter) {
            conf->nested.delimiter =
                (char *) ngx_http_auth_jwt_strdup(cf->pool,
                                                  (u_char *) prev->nested.
                                                  delimiter,
                                                  strlen(
                                                      prev->nested.delimiter));
        }
    }
    if (conf->nested.quote == NULL) {
        if (prev->nested.quote) {
            conf->nested.quote =
                (char *) ngx_http_auth_jwt_strdup(cf->pool,
                                                  (u_char *) prev->nested.quote,
                                                  strlen(prev->nested.quote));
        }
    }

    if (conf->www_authenticate.mode == NGX_CONF_UNSET) {
        if (prev->www_authenticate.mode != NGX_CONF_UNSET) {
            conf->www_authenticate.mode = prev->www_authenticate.mode;
            conf->www_authenticate.value = prev->www_authenticate.value;
        } else {
            conf->www_authenticate.mode = NGX_HTTP_AUTH_JWT_WWW_AUTH_DEFAULT;
        }
    }

    return NGX_CONF_OK;
}

/*
 * Merge a parent revocation list into the child.
 *
 * Each list is an array of nxe_json object trees; membership is a union,
 * so the child's effective list is its own trees followed by the parent's.
 * Iterating child-first preserves the child's value for a key present in
 * both blocks (matching the old json_object_update_missing semantics).
 *
 * Tree ownership stays with the parse-time pool cleanup registered in
 * ngx_http_auth_jwt_fill_revocation_list_by_file(), so sharing the parent
 * array pointer (when the child has none) or appending parent tree
 * pointers never causes a double free on reload.
 */
static ngx_int_t
ngx_http_auth_jwt_merge_revocation(ngx_array_t **child, ngx_array_t *parent)
{
    ngx_http_auth_jwt_revocation_file_t **src, **slot;
    ngx_uint_t i;

    if (parent == NULL) {
        return NGX_OK;
    }

    if (*child == NULL) {
        *child = parent;
        return NGX_OK;
    }

    src = parent->elts;

    for (i = 0; i < parent->nelts; i++) {
        slot = ngx_array_push(*child);
        if (slot == NULL) {
            return NGX_ERROR;
        }
        *slot = src[i];
    }

    return NGX_OK;
}

/*
 * Sentinel cleanup handler for the per-request module context.
 *
 * This function intentionally does no work: ctx->jwt holds borrowed
 * references to nxe_json trees owned by ctx->jwx_token, and
 * ctx->jwx_token / ctx->keys are themselves owned by the request pool,
 * so everything is released automatically when the pool is destroyed.
 *
 * It must remain registered, however, because ngx_http_auth_jwt_get_
 * module_ctx() locates the module context after a context reset by
 * scanning the pool's cleanup chain for a cln->handler whose address
 * matches this function.  Removing the registration would break that
 * lookup for internal redirects and filter_finalize re-entries.
 */
static void
ngx_http_auth_jwt_cleanup(void *data)
{
    (void) data;
}

static ngx_int_t
ngx_http_auth_jwt_set_bearer_header(ngx_http_request_t *r,
    ngx_http_auth_jwt_loc_conf_t *cf, ngx_int_t error)
{
    size_t len;
    u_char *bearer, *p;
    ngx_str_t custom;

    if (cf->www_authenticate.mode == NGX_HTTP_AUTH_JWT_WWW_AUTH_OFF) {
        return NGX_OK;
    }

    if (cf->www_authenticate.mode == NGX_HTTP_AUTH_JWT_WWW_AUTH_CUSTOM) {
        if (ngx_http_complex_value(r, cf->www_authenticate.value, &custom)
            != NGX_OK)
        {
            return NGX_ERROR;
        }

        if (custom.len == 0) {
            return NGX_OK;
        }

        r->headers_out.www_authenticate =
            ngx_list_push(&r->headers_out.headers);
        if (r->headers_out.www_authenticate == NULL) {
            return NGX_ERROR;
        }

        r->headers_out.www_authenticate->hash = 1;
        r->headers_out.www_authenticate->next = NULL;
        ngx_str_set(&r->headers_out.www_authenticate->key, "WWW-Authenticate");
        r->headers_out.www_authenticate->value = custom;

        return NGX_OK;
    }

    r->headers_out.www_authenticate = ngx_list_push(&r->headers_out.headers);
    if (r->headers_out.www_authenticate == NULL) {
        return NGX_ERROR;
    }

    len = sizeof("Bearer realm=\"\"") - 1 + cf->realm.len;
    if (error) {
        len += sizeof(", error=\"invalid_token\"") - 1;
    }

    bearer = ngx_pnalloc(r->pool, len);
    if (bearer == NULL) {
        r->headers_out.www_authenticate->hash = 0;
        r->headers_out.www_authenticate = NULL;
        return NGX_ERROR;
    }

    p = ngx_cpymem(bearer, "Bearer realm=\"", sizeof("Bearer realm=\"") - 1);
    p = ngx_cpymem(p, cf->realm.data, cf->realm.len);
    if (error) {
        p = ngx_cpymem(p, "\", error=\"invalid_token\"",
                       sizeof("\", error=\"invalid_token\"") - 1);
    } else {
        *p = '"';
    }

    r->headers_out.www_authenticate->hash = 1;
    r->headers_out.www_authenticate->next = NULL;
    ngx_str_set(&r->headers_out.www_authenticate->key, "WWW-Authenticate");
    r->headers_out.www_authenticate->value.data = bearer;
    r->headers_out.www_authenticate->value.len = len;

    return NGX_OK;
}

static ngx_int_t
ngx_http_auth_jwt_response(ngx_http_request_t *r,
    ngx_http_auth_jwt_loc_conf_t *cf,
    ngx_http_auth_jwt_ctx_t *ctx,
    ngx_int_t use_error, ngx_int_t code)
{
    if (ctx->use_bearer) {
        if (ngx_http_auth_jwt_set_bearer_header(r, cf,
                                                use_error) != NGX_OK)
        {
            ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                          "auth_jwt: failed to set Bearer header");
            return NGX_HTTP_INTERNAL_SERVER_ERROR;
        }
    }
    return code;
}

#define ngx_http_auth_jwt_http_ok() ngx_http_auth_jwt_response(r, cf, ctx, 0, \
                                                               phase == \
                                                               NGX_HTTP_PREACCESS_PHASE \
                                                               ? NGX_DECLINED : \
                                                               NGX_OK)
#define ngx_http_auth_jwt_http_error_without_token() ngx_http_auth_jwt_response( \
            r, cf, ctx, 0, \
            ctx->status != 0 ? ctx->status : NGX_HTTP_UNAUTHORIZED)
#define ngx_http_auth_jwt_http_error() ngx_http_auth_jwt_response(r, cf, ctx, 1, \
                                                                  ctx->status != \
                                                                  0 ? \
                                                                  ctx->status : \
                                                                  NGX_HTTP_UNAUTHORIZED)

#define NGX_HTTP_AUTH_JWT_KEY_REFRESH_INTERVAL  1000  /* msec */

static void
ngx_http_auth_jwt_key_gen_release(void *data)
{
    ngx_http_auth_jwt_key_gen_t *gen = data;

    gen->refs--;

    if (gen->retired && gen->refs == 0) {
        ngx_destroy_pool(gen->pool);
    }
}

/*
 * Pin a cached generation to the request and add its keys to the request
 * keystore.  The pin is dropped when the request pool is destroyed.
 */
static ngx_int_t
ngx_http_auth_jwt_key_gen_use(ngx_http_request_t *r,
    ngx_http_auth_jwt_ctx_t *ctx, ngx_http_auth_jwt_key_gen_t *gen)
{
    ngx_pool_cleanup_t *cln;
    ngx_http_auth_jwt_key_gen_t **slot;

    if (ctx->keys == NULL) {
        ctx->keys = ngx_http_auth_jwt_keystore_create(r->pool);
        if (ctx->keys == NULL) {
            return NGX_ERROR;
        }
    }

    cln = ngx_pool_cleanup_add(r->pool, 0);
    if (cln == NULL) {
        return NGX_ERROR;
    }

    if (ctx->gens == NULL) {
        ctx->gens = ngx_array_create(r->pool, 2,
                                     sizeof(ngx_http_auth_jwt_key_gen_t *));
        if (ctx->gens == NULL) {
            return NGX_ERROR;
        }
    }

    slot = ngx_array_push(ctx->gens);
    if (slot == NULL) {
        return NGX_ERROR;
    }

    *slot = gen;

    /* the pin must exist before the keys become reachable from the keystore */
    if (ngx_http_auth_jwt_keystore_add(ctx->keys, gen->sig, gen->enc)
        != NGX_OK)
    {
        ctx->gens->nelts--;
        return NGX_ERROR;
    }

    gen->refs++;
    cln->handler = ngx_http_auth_jwt_key_gen_release;
    cln->data = gen;

    return NGX_OK;
}

/*
 * Decryption keys belong to this recipient, so a loaded key from any source
 * makes a refetch before decryption unnecessary; a key that then fails to
 * decrypt is handled by refetching afterwards.  For verification keys only the
 * cached generations tell whether the issuer has published it: a same-kid key
 * from an uncached source must not suppress the refresh.
 */
static ngx_flag_t
ngx_http_auth_jwt_has_kid(const ngx_http_auth_jwt_ctx_t *ctx,
    const ngx_str_t *kid, ngx_flag_t enc)
{
    ngx_uint_t i;
    nxe_jwx_jwks_t **jwks;
    ngx_http_auth_jwt_key_gen_t **gens;

    if (enc) {
        if (ctx->keys == NULL || ctx->keys->enc == NULL) {
            return 0;
        }

        jwks = ctx->keys->enc->elts;

        for (i = 0; i < ctx->keys->enc->nelts; i++) {
            if (nxe_jwx_jwks_has_kid(jwks[i], kid)) {
                return 1;
            }
        }

        return 0;
    }

    if (ctx->gens == NULL) {
        return 0;
    }

    gens = ctx->gens->elts;

    for (i = 0; i < ctx->gens->nelts; i++) {
        if (nxe_jwx_jwks_has_kid(gens[i]->sig, kid)) {
            return 1;
        }
    }

    return 0;
}

/*
 * Monotonic milliseconds in 64 bits: immune to wall-clock steps, and a 32-bit
 * ngx_msec_t would wrap after about 49.7 days, making an untouched entry look
 * fresh again.  CLOCK_BOOTTIME also counts time spent in system suspend, so a
 * cache entry cannot outlive its TTL across a suspend/resume.  The wall-clock
 * fallback is only for platforms without a monotonic clock.
 */
static uint64_t
ngx_http_auth_jwt_now_ms(void)
{
#if (NGX_HAVE_CLOCK_MONOTONIC)
    struct timespec ts;

#if defined(CLOCK_BOOTTIME)
    if (clock_gettime(CLOCK_BOOTTIME, &ts) == 0) {
        return (uint64_t) ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
    }
#endif

    if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
        return (uint64_t) ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
    }
#endif
    {
        ngx_time_t *tp = ngx_timeofday();

        return (uint64_t) tp->sec * 1000 + tp->msec;
    }
}

static ngx_flag_t
ngx_http_auth_jwt_key_cache_fresh(const ngx_http_auth_jwt_key_cache_t *cache,
    ngx_msec_t ttl)
{
    uint64_t now = ngx_http_auth_jwt_now_ms();

    /* the slot is shared by every location of a server, so the age is
     * checked against the duration of the requesting location.  A backwards
     * jump (now < stored) is only possible on the wall-clock fallback and is
     * treated as expired */
    return cache->gen != NULL && now >= cache->stored
           && now - cache->stored < ttl;
}

static ngx_flag_t
ngx_http_auth_jwt_key_cache_refresh_due(
    const ngx_http_auth_jwt_key_cache_t *cache)
{
    uint64_t now = ngx_http_auth_jwt_now_ms();

    return now < cache->fetched
           || now - cache->fetched >= NGX_HTTP_AUTH_JWT_KEY_REFRESH_INTERVAL;
}

/*
 * Parse a subrequest response into a new generation and make it current.
 * The generation uses its own pool: the request pool is gone long before the
 * cache entry expires, and ngx_cycle->log outlives every connection.
 */
static ngx_http_auth_jwt_key_gen_t *
ngx_http_auth_jwt_key_cache_store(ngx_http_auth_jwt_key_request_t *kr,
    ngx_log_t *log, const u_char *data, size_t len)
{
    ngx_http_auth_jwt_key_cache_t *cache = kr->cache;
    ngx_http_auth_jwt_key_gen_t *gen, *old;
    ngx_pool_t *pool;
    ngx_str_t buf;
    nxe_jwx_jwks_t *sig, *enc;
    ngx_uint_t need;
    ngx_flag_t usable;

    pool = ngx_create_pool(NGX_DEFAULT_POOL_SIZE, ngx_cycle->log);
    if (pool == NULL) {
        return NULL;
    }

    buf.data = (u_char *) data;
    buf.len = len;

    /* parse diagnostics go to the request log; the pool log is restored
     * because the pool outlives the connection */
    pool->log = log;
    /* the slot is shared by locations of every type, so keep both keysets */
    (void) ngx_http_auth_jwt_key_parse(pool, &buf, kr->jwks,
                                       NGX_HTTP_AUTH_JWT_KEY_ANY,
                                       &sig, &enc);
    pool->log = ngx_cycle->log;

    need = ngx_http_auth_jwt_key_need(kr->ctx->conf->type);

    /* a response without a needed kind of key is a failed fetch, and so is
     * one lacking a kind the unexpired cache holds, even if this location
     * does not use it: locations of other types share the slot.  Expired keys
     * are not worth keeping */
    usable = ((need & NGX_HTTP_AUTH_JWT_KEY_SIG) && sig != NULL)
             || ((need & NGX_HTTP_AUTH_JWT_KEY_ENC) && enc != NULL);

    if (usable && ngx_http_auth_jwt_key_cache_fresh(cache, kr->ttl)) {
        usable = (cache->gen->sig == NULL || sig != NULL)
                 && (cache->gen->enc == NULL || enc != NULL);
    }

    gen = usable
          ? ngx_pcalloc(pool, sizeof(ngx_http_auth_jwt_key_gen_t)) : NULL;
    if (gen == NULL) {
        ngx_destroy_pool(pool);
        return NULL;
    }

    gen->pool = pool;
    gen->sig = sig;
    gen->enc = enc;

    /* a response overtaken by a newer fetch serves only its own request */
    if (kr->seq < cache->committed) {
        gen->retired = 1;
        return gen;
    }

    old = cache->gen;
    cache->gen = gen;
    cache->committed = kr->seq;
    cache->stored = ngx_http_auth_jwt_now_ms();

    if (old != NULL) {
        old->retired = 1;
        if (old->refs == 0) {
            ngx_destroy_pool(old->pool);
        }
    }

    return gen;
}

static ngx_int_t
ngx_http_auth_jwt_key_request_handler(ngx_http_request_t *r,
    void *data, ngx_int_t rc)
{
    ngx_http_auth_jwt_key_request_t *key_request = data;
    ngx_buf_t *b = NULL;

    /* nginx calls this handler before special-response handling of a bare
     * HTTP error, then again once the error page or an error_page redirect
     * has finished, so only the terminal call is processed */
    if (rc >= NGX_HTTP_SPECIAL_RESPONSE
        && rc != NGX_HTTP_REQUEST_TIME_OUT
        && rc != NGX_HTTP_CLIENT_CLOSED_REQUEST
        && !r->connection->error)
    {
        return rc;
    }

    /* ngx_http_finalize_request calls this handler before it checks
     * r->buffered, so a threaded file read (aio threads) reaches here with
     * NGX_AGAIN and no body yet; ngx_http_writer finalizes again once the
     * body has been delivered */
    if (!r->connection->error
        && (rc == NGX_AGAIN || r->buffered || r->postponed))
    {
        return rc;
    }

    /* a subrequest that finished while another one owned the connection is
     * finalized again by ngx_http_request_finalizer, which would republish
     * the keys and restart the cache TTL */
    if (key_request->handled) {
        return rc;
    }
    key_request->handled = 1;

    if (r->out) {
        b = r->out->buf;
    }

    if (r->headers_out.content_encoding
        && r->headers_out.content_encoding->value.len > 0)
    {
        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                      "auth_jwt: %s subrequest returned compressed response"
                      " (Content-Encoding: %V), rejecting",
                      (key_request->jwks ? "JWKS" : "key"),
                      &r->headers_out.content_encoding->value);
        key_request->ctx->reject_request = 1;
        key_request->ctx->status = NGX_HTTP_UNAUTHORIZED;
        key_request->ctx->done++;
        return rc;
    }

    if (key_request->ttl > 0) {
        ngx_http_auth_jwt_key_gen_t *gen = NULL;

        /* an error page must not replace working keys for the whole TTL */
        if (r->headers_out.status == NGX_HTTP_OK
            && b != NULL && b->last > b->pos)
        {
            gen = ngx_http_auth_jwt_key_cache_store(key_request,
                                                    r->connection->log,
                                                    b->pos, b->last - b->pos);
        }

        if (gen == NULL) {
            ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                          "auth_jwt: failed to load %s: \"%V\"",
                          (key_request->jwks ? "jwks" : "key"), &r->uri);

            /* a failed refresh keeps serving the entry that has not expired */
            if (ngx_http_auth_jwt_key_cache_fresh(key_request->cache,
                                                  key_request->ttl))
            {
                gen = key_request->cache->gen;
            }
        }

        if (gen != NULL
            && ngx_http_auth_jwt_key_gen_use(r, key_request->ctx, gen)
            != NGX_OK)
        {
            ngx_log_error(NGX_LOG_CRIT, r->connection->log, 0,
                          "auth_jwt: failed to use cached keys");

            if (gen->retired && gen->refs == 0) {
                ngx_destroy_pool(gen->pool);
            }
        }
    } else {
        size_t len = 0;
        ngx_uint_t need;

        need = ngx_http_auth_jwt_key_need(key_request->ctx->conf->type);

        if (b != NULL) {
            len = b->last - b->pos;
        }

        if (b == NULL
            || ngx_http_auth_jwt_key_import_string(r->pool,
                                                   &key_request->ctx->keys,
                                                   (char *) b->pos, len,
                                                   key_request->jwks,
                                                   need) != 0)
        {
            ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                          "auth_jwt: failed to load %s: \"%V\"",
                          (key_request->jwks ? "jwks" : "key"), &r->uri);
        }
    }

    key_request->ctx->done++;

    return rc;
}

/*
 * The kinds of key the location needs that neither the static keys in ctx->keys
 * nor any unexpired cache entry of its key requests supplies.
 */
static ngx_uint_t
ngx_http_auth_jwt_missing_key_kinds(const ngx_http_auth_jwt_loc_conf_t *cf,
    const ngx_http_auth_jwt_ctx_t *ctx)
{
    ngx_http_auth_jwt_key_request_t *key_request;
    ngx_uint_t i, missing;

    missing = ngx_http_auth_jwt_key_need(cf->type);

    if (!cf->validate.sig
        || ngx_http_auth_jwt_keystore_count_sig(ctx->keys) > 0)
    {
        missing &= ~NGX_HTTP_AUTH_JWT_KEY_SIG;
    }
    if (ngx_http_auth_jwt_keystore_count_enc(ctx->keys) > 0) {
        missing &= ~NGX_HTTP_AUTH_JWT_KEY_ENC;
    }

    if (cf->key_cache.time <= 0) {
        return missing;
    }

    key_request = cf->key.requests->elts;

    for (i = 0; i < cf->key.requests->nelts; i++) {
        const ngx_http_auth_jwt_key_cache_t *cache = key_request[i].cache;

        if (cache == NULL
            || !ngx_http_auth_jwt_key_cache_fresh(cache, cf->key_cache.time))
        {
            continue;
        }

        if (cache->gen->sig != NULL) {
            missing &= ~NGX_HTTP_AUTH_JWT_KEY_SIG;
        }
        if (cache->gen->enc != NULL) {
            missing &= ~NGX_HTTP_AUTH_JWT_KEY_ENC;
        }
    }

    return missing;
}

static ngx_int_t
ngx_http_auth_jwt_load_keys(ngx_http_request_t *r,
    ngx_http_auth_jwt_loc_conf_t *cf,
    ngx_http_auth_jwt_ctx_t *ctx, ngx_flag_t refresh)
{
    ngx_uint_t issued = 0;
    ngx_uint_t missing;

    if (!cf || !ctx) {
        return NGX_DECLINED;
    }
    /* do not run if neither verifying a signature nor decrypting */
    if (!cf->validate.sig && cf->type == NGX_HTTP_AUTH_JWT_TYPE_SIGNED) {
        ngx_log_debug(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                      "auth_jwt: ignore load keys");
        return NGX_DECLINED;
    }

    if (refresh) {
        /* only the cached generations are replaced: static sources stay as
         * loaded, and the old generations are dropped so rotated-out keys are
         * not kept */
        if (ctx->gens != NULL) {
            ngx_uint_t g;
            ngx_http_auth_jwt_key_gen_t **gens = ctx->gens->elts;

            for (g = 0; g < ctx->gens->nelts; g++) {
                ngx_http_auth_jwt_keystore_remove(ctx->keys, gens[g]->sig,
                                                  gens[g]->enc);
            }
            ctx->gens->nelts = 0;
        }
    } else {
        ctx->keys = NULL;
    }

    if (!refresh && cf->key.vars) {
        ctx->keys = ngx_http_auth_jwt_keystore_create(r->pool);
        if (ctx->keys == NULL) {
            ngx_log_error(NGX_LOG_CRIT, r->connection->log, 0,
                          "auth_jwt: failed to allocate keystore");
            return NGX_ERROR;
        }
        if (ngx_http_auth_jwt_keystore_append(ctx->keys,
                                              cf->key.vars) != NGX_OK)
        {
            ngx_log_error(NGX_LOG_CRIT, r->connection->log, 0,
                          "auth_jwt: failed to inherit keystore");
            return NGX_ERROR;
        }
    }

    if (!refresh && cf->key.files != NULL) {
        ngx_uint_t i, need;
        ngx_http_auth_jwt_key_file_t *key_file;

        key_file = cf->key.files->elts;

        for (i = 0; i < cf->key.files->nelts; i++) {
            char *file;
            ngx_http_variable_value_t *v;

            v = ngx_http_get_indexed_variable(r, key_file[i].index);
            if (v == NULL || v->not_found) {
                ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                              "auth_jwt: key_file variable specified was not provided");
                continue;
            }

            file = (char *) ngx_http_auth_jwt_strdup(r->pool, v->data, v->len);
            if (file == NULL) {
                ngx_log_error(NGX_LOG_CRIT, r->connection->log, 0,
                              "auth_jwt: failed to allocate key file");
                continue;
            }

            need = ngx_http_auth_jwt_key_need(cf->type);

            if (ngx_http_auth_jwt_key_import_file(r->pool, &ctx->keys, file,
                                                  key_file[i].jwks, need) != 0)
            {
                ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                              "auth_jwt: failed to load %s file: \"%s\"",
                              (key_file[i].jwks ? "jwks" : "key"), file);
            }
        }
    }

    if (cf->key.requests != NULL) {
        ngx_int_t flags = 0;
        ngx_http_post_subrequest_t *ps;
        ngx_http_request_t *sr;
        ngx_uint_t i, yields;
        ngx_flag_t refetch;
        ngx_http_auth_jwt_key_request_t *key_request, *kr;

        flags = NGX_HTTP_SUBREQUEST_WAITED | NGX_HTTP_SUBREQUEST_IN_MEMORY;

        key_request = cf->key.requests->elts;

        /* must precede the loop, while ctx->keys holds only static keys */
        missing = ngx_http_auth_jwt_missing_key_kinds(cf, ctx);

        for (i = 0; i < cf->key.requests->nelts; i++) {
            ngx_str_t url;
            ngx_http_auth_jwt_key_cache_t *cache = NULL;

            if (cf->key_cache.time > 0) {
                cache = key_request[i].cache;
            }

            if (refresh && cache == NULL) {
                continue;
            }

            /* the refresh interval is per entry: an entry fetched within it
             * is not fetched again, even when expired */
            if (refresh
                && !ngx_http_auth_jwt_key_cache_refresh_due(cache))
            {
                if (ngx_http_auth_jwt_key_cache_fresh(cache,
                                                      cf->key_cache.time)
                    && ngx_http_auth_jwt_key_gen_use(r, ctx, cache->gen)
                    != NGX_OK)
                {
                    ngx_log_error(NGX_LOG_CRIT, r->connection->log, 0,
                                  "auth_jwt: failed to use cached keys");
                }
                continue;
            }

            if (!refresh && cache != NULL
                && ngx_http_auth_jwt_key_cache_fresh(cache, cf->key_cache.time))
            {
                /* a location of another type may have cached a partial
                 * response, so an entry that could supply a missing kind is
                 * fetched again, no more often than the refresh interval.
                 * A keyval source never yields decryption keys */
                yields = key_request[i].jwks ? NGX_HTTP_AUTH_JWT_KEY_ANY
                         : NGX_HTTP_AUTH_JWT_KEY_SIG;
                refetch = (missing & yields)
                          && ngx_http_auth_jwt_key_cache_refresh_due(cache);

                if (!refetch) {
                    if (ngx_http_auth_jwt_key_gen_use(r, ctx, cache->gen)
                        != NGX_OK)
                    {
                        ngx_log_error(NGX_LOG_CRIT, r->connection->log, 0,
                                      "auth_jwt: failed to use cached keys");
                    }
                    continue;
                }
            }

            ps = ngx_palloc(r->pool, sizeof(ngx_http_post_subrequest_t));
            kr = ngx_palloc(r->pool, sizeof(ngx_http_auth_jwt_key_request_t));
            if (ps == NULL || kr == NULL) {
                ngx_log_error(NGX_LOG_CRIT, r->connection->log, 0,
                              "auth_jwt: failed to allocate subrequest");
                continue;
            }

            /*
             * key_request[] lives in the shared location configuration,
             * so the per-request context must be kept in a request-scoped copy.
             */
            *kr = key_request[i];
            kr->handled = 0;
            kr->ctx = ctx;
            kr->ttl = cache != NULL ? cf->key_cache.time : 0;
            kr->seq = cache != NULL ? ++cache->issued : 0;

            ps->handler = ngx_http_auth_jwt_key_request_handler;
            ps->data = kr;

            if (key_request[i].index >= 0) {
                ngx_http_variable_value_t *v;

                v = ngx_http_get_indexed_variable(r, key_request[i].index);
                if (v == NULL || v->not_found) {
                    ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                                  "auth_jwt: key_request variable specified "
                                  "was not provided");
                    continue;
                }

                url.len = v->len;
                url.data = v->data;
            } else {
                url = key_request[i].url;
            }

            if (ngx_http_subrequest(r, &url, NULL, &sr, ps, flags) != NGX_OK) {
                ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                              "auth_jwt: failed to subrequest: \"%V\"", &url);
                continue;
            }
            if (cache != NULL) {
                cache->fetched = ngx_http_auth_jwt_now_ms();
            }

            ctx->subrequest++;
            issued++;
        }

        if (issued > 0) {
            return NGX_AGAIN;
        }
    }

    return NGX_OK;
}

static time_t
ngx_http_auth_jwt_get_grant_time(ngx_http_request_t *r, ngx_auth_jwt_t *jwt,
    char *claim, char *delimiter, char *quote)
{
    time_t val;

    val = (time_t) ngx_auth_jwt_claims_get_grant_int(jwt, claim, delimiter,
                                                     quote);
    if (val == -1) {
        char *var;

        /* The integer getter failed, so the claim is a non-integer number
         * such as 1700000000.5 or a string.  Re-read the serialized value and
         * cut it at the decimal point to keep the integer part. */
        var = ngx_auth_jwt_claims_get_grants_json(jwt, claim, delimiter, quote,
                                                  r->pool);
        if (var) {
            size_t n;
            u_char *p;

            p = (u_char *) ngx_strchr(var, '.');
            if (p) {
                n = p - (u_char *) var;
            } else {
                n = strlen(var);
            }

            val = ngx_atotm((u_char *) var, n);
        }
    }

    if (val == -1) {
        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                      "auth_jwt: rejected due to %s claim could not be obtained",
                      claim);
    }

    return val;
}

static ngx_int_t
ngx_http_auth_jwt_validate_variable(ngx_http_request_t *r,
    ngx_http_auth_jwt_loc_conf_t *cf,
    ngx_http_auth_jwt_ctx_t *ctx)
{
    ngx_uint_t i;
    ngx_http_auth_jwt_require_variable_t *var;

    if (!cf->validate.variable.values) {
        return NGX_OK;
    }

    var = cf->validate.variable.values->elts;

    for (i = 0; i < cf->validate.variable.values->nelts; i++) {
        ngx_str_t value = ngx_null_string;

        if (ngx_http_complex_value(r, &var[i].value, &value) != NGX_OK) {
            ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                          "auth_jwt: variable specified was not provided: %V",
                          &(var[i].value.value));
            return NGX_ERROR;
        }

        if (!value.data || value.len == 0
            || ngx_strncmp("0", value.data, value.len) == 0)
        {
            ngx_log_error(NGX_LOG_INFO, r->connection->log, 0,
                          "auth_jwt: rejected due to %V variable invalid",
                          &(var[i].value.value));
            ctx->status = var[i].error;
            return NGX_ERROR;
        }
    }

    return NGX_OK;
}

static ngx_int_t
ngx_http_auth_jwt_validate_requirement(ngx_http_request_t *r,
    ngx_http_auth_jwt_loc_conf_t *cf,
    ngx_http_auth_jwt_ctx_t *ctx,
    ngx_array_t *requirements,
    const ngx_str_t **algorithm,
    const auth_jwt_get_json jwt_get_json)
{
    ngx_flag_t hidden;
    ngx_uint_t i;
    ngx_http_auth_jwt_requirement_t *requirement;
    const char *requirement_type;

    if (requirements == NULL) {
        return NGX_OK;
    }

    if (jwt_get_json == ngx_auth_jwt_claims_get_grants_json) {
        requirement_type = "claim";
    } else {
        requirement_type = "header";
    }

    requirement = requirements->elts;

    for (i = 0; i < requirements->nelts; i++) {
        char *jwt_value = NULL;
        nxe_json_t *jwt_value_json = NULL, *expected_json = NULL;
        ngx_str_t value = ngx_null_string;
        ngx_flag_t json = 0;

        if (ngx_http_complex_value(r, requirement[i].value, &value) != NGX_OK
            || !value.data || value.len == 0)
        {
            ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                          "auth_jwt: require variable specified was not provided"
                          ": %V", &(requirement[i].value->value));
            return NGX_ERROR;
        }
        if (requirement[i].value->value.len != 0
            && requirement[i].value->value.data[0] == '$')
        {
            json = 1;
        } else if (value.len > 5 && ngx_strncmp(value.data, "json=", 5) == 0) {
            json = 1;
            value.data += 5;
            value.len -= 5;
        }

        if (value.len > NGX_AUTH_JWT_MAX_EXPECTED_SIZE) {
            ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                          "auth_jwt: %s requirement value too large"
                          ": %s (%uz bytes)",
                          requirement_type, requirement[i].name, value.len);
            return NGX_ERROR;
        }

        if (requirement[i].segments != NULL) {
            nxe_json_t *root, *resolved;
            ngx_str_t *serialized;

            root = (jwt_get_json == ngx_auth_jwt_claims_get_grants_json)
                   ? ctx->jwt->payload : ctx->jwt->headers;
            resolved = ngx_auth_jwt_field_resolve(root,
                                                  requirement[i].segments,
                                                  requirement[i].nsegments);
            if (resolved == NULL) {
                ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                              "auth_jwt: rejected due to missing %s: %s",
                              requirement_type, requirement[i].name);
                return NGX_ERROR;
            }

            /* resolved is a borrowed reference owned by ctx->jwt, so make
             * an independent owned handle for comparison.  Serialize it to
             * a canonical string and re-parse with nxe_json_parse_untrusted
             * to separate ownership while applying the DoS protections.
             * The buffer is owned by r->pool and is nul-terminated. */
            serialized = nxe_json_stringify_compact_sorted(resolved, r->pool);
            if (serialized == NULL) {
                ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                              "auth_jwt: failed to serialize jwt %s: %s",
                              requirement_type, requirement[i].name);
                return NGX_ERROR;
            }
            jwt_value = (char *) serialized->data;
            jwt_value_json = nxe_json_parse_untrusted(serialized, r->pool);
            if (jwt_value_json == NULL) {
                ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                              "auth_jwt: failed to json load jwt %s: %s",
                              requirement_type, requirement[i].name);
                return NGX_ERROR;
            }
        } else {
            ngx_str_t jwt_value_str;

            jwt_value = jwt_get_json(ctx->jwt, requirement[i].name,
                                     cf->nested.delimiter, cf->nested.quote,
                                     r->pool);
            if (jwt_value == NULL) {
                ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                              "auth_jwt: rejected due to missing %s: %s",
                              requirement_type, requirement[i].name);
                return NGX_ERROR;
            }
            jwt_value_str.data = (u_char *) jwt_value;
            jwt_value_str.len = ngx_strlen(jwt_value);
            jwt_value_json = nxe_json_parse_untrusted(&jwt_value_str, r->pool);
            if (jwt_value_json == NULL) {
                ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                              "auth_jwt: failed to json load jwt %s: %s",
                              requirement_type, requirement[i].name);
                return NGX_ERROR;
            }
        }

        /* a variable operand may carry claim values */
        hidden = ngx_http_auth_jwt_is_confidential(cf)
                 && requirement[i].value->lengths != NULL;

        if (!json) {
            expected_json = nxe_json_from_string(&value);
        } else {
            /* parse errors quote the input */
            expected_json = nxe_json_parse_untrusted(
                &value, hidden ? NULL : r->pool);
        }
        if (expected_json == NULL) {
            ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                          "auth_jwt: failed to json load %s requirement: %s",
                          requirement_type, requirement[i].name);
            nxe_json_free(jwt_value_json);
            return NGX_ERROR;
        }

        if (jwt_get_json == ngx_auth_jwt_claims_get_grants_json) {
            // NOTE: only claim requirement
            if (ngx_strcmp("nbf", requirement[i].name) == 0) {
                if (nxe_json_is_integer(expected_json)
                    || nxe_json_is_real(expected_json))
                {
                    time_t val = ngx_atotm(value.data, value.len);
                    nxe_json_free(expected_json);
                    expected_json = nxe_json_from_integer(val + cf->leeway);
                    if (expected_json == NULL) {
                        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                                      "auth_jwt: failed to json reload"
                                      " jwt %s requirement: %s",
                                      requirement_type, requirement[i].name);
                        nxe_json_free(jwt_value_json);
                        return NGX_ERROR;
                    }
                }
            } else if (ngx_strcmp("exp", requirement[i].name) == 0) {
                if (nxe_json_is_integer(expected_json)
                    || nxe_json_is_real(expected_json))
                {
                    time_t val = ngx_atotm(value.data, value.len);
                    nxe_json_free(expected_json);
                    expected_json = nxe_json_from_integer(val - cf->leeway);
                    if (expected_json == NULL) {
                        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                                      "auth_jwt: failed to json reload"
                                      " jwt %s requirement: %s",
                                      requirement_type, requirement[i].name);
                        nxe_json_free(jwt_value_json);
                        return NGX_ERROR;
                    }

                    // NOTE: do not verify exp if exp requirements are met
                    //       (request-scoped: never mutate shared loc_conf)
                    ctx->validate.exp = 0;
                }
            }
        }

        {
#if (NGX_PCRE)
            ngx_regex_t *regex = requirement[i].regex;
#else
            void *regex = NULL;
#endif
            if (ngx_auth_jwt_operator_validate(
                    requirement[i].operator, jwt_value_json,
                    expected_json, regex,
                    hidden, r->pool, r->connection->log) != NGX_OK)
            {
                if (hidden) {
                    ngx_str_set(&value, "(hidden)");
                }

                ngx_log_error(NGX_LOG_INFO, r->connection->log, 0,
                              "auth_jwt: rejected due to %s %s requirement"
                              ": \"%s\" is not \"%s\" \"%V\"",
                              requirement[i].name, requirement_type,
                              ngx_http_auth_jwt_is_confidential(cf)
                              ? "(hidden)" : jwt_value,
                              requirement[i].operator, &value);
                nxe_json_free(jwt_value_json);
                nxe_json_free(expected_json);
                return NGX_ERROR;
            }
        }

        nxe_json_free(jwt_value_json);
        nxe_json_free(expected_json);

        if (jwt_get_json == ngx_auth_jwt_claims_get_headers_json) {
            // NOTE: only header requirement
            if (ngx_strcmp("alg", requirement[i].name) == 0) {
                ngx_flag_t none;

                none = *algorithm != NULL
                       && ngx_http_auth_jwt_str_eq(*algorithm, "none");

                // NOTE: allow NONE algorithm when passing alg requirements,
                // but only for signed: anyone holding the public encryption
                // key can wrap an unsigned inner token
                if (none && cf->type == NGX_HTTP_AUTH_JWT_TYPE_SIGNED) {
                    // NOTE: request-scoped: never mutate shared loc_conf
                    ctx->validate.sig = 0;
                }

                // NOTE: do not verify algorithm if alg requirements are met.
                // A none that stays set is rejected by the caller
                if (!none || cf->type == NGX_HTTP_AUTH_JWT_TYPE_SIGNED) {
                    *algorithm = NULL;
                }
            }
        }
    }

    return NGX_OK;
}

/*
 * With `jwx` the plaintext must be a claims set, which is parsed into it.
 * NGX_DECLINED means that no key decrypts the token, so that newer keys may
 * help.  NGX_ABORT means that it was decrypted but the plaintext is refused,
 * which no key changes.  NGX_ERROR is an internal failure.
 */
static ngx_int_t
ngx_http_auth_jwt_keystore_decrypt(ngx_http_auth_jwt_keystore_t *ks,
    const ngx_str_t *token, ngx_pool_t *pool, nxe_jwx_token_t **jwx,
    ngx_str_t *plain)
{
    ngx_uint_t i;
    ngx_int_t rc;
    nxe_jwx_jwks_t **slot;

    if (ks == NULL || ks->enc == NULL) {
        return NGX_DECLINED;
    }

    slot = ks->enc->elts;

    for (i = 0; i < ks->enc->nelts; i++) {
        if (jwx != NULL) {
            rc = nxe_jwx_jwe_decode(token, slot[i], pool, jwx, plain);
        } else {
            rc = nxe_jwx_jwe_decrypt(token, slot[i], pool, plain);
        }

        if (rc != NGX_DECLINED) {
            return rc;
        }
    }

    return NGX_DECLINED;
}

/*
 * Borrow the parsed header / payload trees from nxe_jwx_token.  The token
 * (and its JSON trees) live until the request pool is destroyed, so no
 * separate cleanup hook is needed.
 */
static ngx_auth_jwt_t *
ngx_http_auth_jwt_create_jwt(ngx_pool_t *pool, nxe_jwx_token_t *jwx)
{
    ngx_auth_jwt_t *jwt;

    jwt = ngx_pcalloc(pool, sizeof(ngx_auth_jwt_t));
    if (jwt == NULL) {
        return NULL;
    }

    jwt->headers = nxe_jwx_token_header(jwx);
    if (jwt->headers == NULL || !nxe_json_is_object(jwt->headers)) {
        return NULL;
    }

    jwt->payload = nxe_jwx_token_payload(jwx);
    if (jwt->payload == NULL || !nxe_json_is_object(jwt->payload)) {
        return NULL;
    }

    return jwt;
}

/* NGX_DECLINED: no loaded key decrypts the token */
static ngx_int_t
ngx_http_auth_jwt_open_encrypted(ngx_http_request_t *r,
    ngx_http_auth_jwt_ctx_t *ctx, const ngx_str_t *token)
{
    ngx_str_t plain;
    ngx_int_t rc;

    rc = ngx_http_auth_jwt_keystore_decrypt(ctx->keys, token, r->pool,
                                            &ctx->jwx_token, &plain);
    if (rc == NGX_ABORT) {
        ngx_log_error(NGX_LOG_INFO, r->connection->log, 0,
                      "auth_jwt: rejected due to the decrypted payload is not"
                      " a claims set");
        return NGX_ERROR;
    }
    if (rc != NGX_OK) {
        return rc;
    }

    ctx->jwt = ngx_http_auth_jwt_create_jwt(r->pool, ctx->jwx_token);
    if (ctx->jwt == NULL) {
        return NGX_ERROR;
    }

    /* raw CR/LF can only be JSON whitespace here, and would otherwise reach
     * headers through $jwt_payload */
    ngx_http_auth_jwt_blank_crlf(plain.data, plain.data, plain.len);
    ctx->payload = plain;

    return NGX_OK;
}

/* whether only characters of a compact serialized JWS or JWE appear */
static ngx_flag_t
ngx_http_auth_jwt_is_compact_text(const ngx_str_t *text)
{
    size_t i;
    u_char c;

    for (i = 0; i < text->len; i++) {
        c = text->data[i];

        if (!(c >= 'A' && c <= 'Z') && !(c >= 'a' && c <= 'z')
            && !(c >= '0' && c <= '9')
            && c != '-' && c != '_' && c != '.')
        {
            return 0;
        }
    }

    return 1;
}

static ngx_int_t
ngx_http_auth_jwt_open_nested(ngx_http_request_t *r,
    ngx_http_auth_jwt_ctx_t *ctx, const ngx_str_t *token)
{
    ngx_str_t plain;
    ngx_int_t rc;

    rc = ngx_http_auth_jwt_keystore_decrypt(ctx->keys, token, r->pool,
                                            NULL, &plain);
    if (rc != NGX_OK) {
        return rc;
    }

    /* base64url decoding stops at '=', so trailing bytes would still verify
     * and reach headers through $jwt_payload */
    if (!ngx_http_auth_jwt_is_compact_text(&plain)
        || ngx_http_auth_jwt_decode_token(r, plain.data, plain.len,
                                          &ctx->jwx_token, &ctx->jwt)
        != NGX_OK)
    {
        ngx_log_error(NGX_LOG_INFO, r->connection->log, 0,
                      "auth_jwt: rejected due to the nested payload is not"
                      " a JWT");
        return NGX_ERROR;
    }

    ctx->payload = plain;

    return NGX_OK;
}

/*
 * Turn the presented token into ctx->jwx_token / ctx->jwt.  A signed token
 * is parsed before the keys are loaded; an encrypted or nested one needs
 * the decryption keys first.  NGX_DECLINED means that no loaded key decrypts
 * it, which the caller logs once it gives up.
 */
static ngx_int_t
ngx_http_auth_jwt_open_token(ngx_http_request_t *r,
    ngx_http_auth_jwt_loc_conf_t *cf, ngx_http_auth_jwt_ctx_t *ctx)
{
    ngx_str_t token;

    /* a signed token still unparsed here already failed to parse, and must
     * not fall through to decryption */
    if (cf->type == NGX_HTTP_AUTH_JWT_TYPE_SIGNED) {
        ngx_log_error(NGX_LOG_INFO, r->connection->log, 0,
                      "auth_jwt: failed to parse jwt token");
        return NGX_ERROR;
    }

    token.data = ctx->token;
    token.len = ctx->token_len;

    if (ngx_http_auth_jwt_keystore_count_enc(ctx->keys) == 0) {
        ngx_log_error(NGX_LOG_INFO, r->connection->log, 0,
                      "auth_jwt: rejected due to without decryption key");
        return NGX_ERROR;
    }

    return cf->type == NGX_HTTP_AUTH_JWT_TYPE_ENCRYPTED
           ? ngx_http_auth_jwt_open_encrypted(r, ctx, &token)
           : ngx_http_auth_jwt_open_nested(r, ctx, &token);
}

/*
 * Read the kid of a JWE protected header before decryption.  Rejecting the
 * token is left to the decryption, so anything unreadable is only DECLINED.
 */
static ngx_int_t
ngx_http_auth_jwt_jwe_kid(ngx_http_request_t *r,
    const ngx_http_auth_jwt_ctx_t *ctx, ngx_str_t *kid)
{
    ngx_str_t encoded, header;
    nxe_json_t *json;
    ngx_int_t rc;
    u_char *dot;

    if (ctx->token_len > NXE_JWX_MAX_JWT_SIZE) {
        return NGX_DECLINED;
    }

    dot = ngx_strlchr(ctx->token, ctx->token + ctx->token_len, '.');
    if (dot == NULL) {
        return NGX_DECLINED;
    }

    encoded.data = ctx->token;
    encoded.len = dot - ctx->token;
    if (encoded.len == 0 || encoded.len > NXE_JWX_MAX_JWT_HEADER) {
        return NGX_DECLINED;
    }

    header.data = ngx_pnalloc(r->pool,
                              ngx_base64_decoded_length(encoded.len));
    if (header.data == NULL
        || ngx_decode_base64url(&header, &encoded) != NGX_OK)
    {
        return NGX_DECLINED;
    }

    /* without a pool the parser does not log the input */
    json = nxe_json_parse_untrusted(&header, NULL);
    if (json == NULL) {
        return NGX_DECLINED;
    }

    rc = nxe_json_object_get_string(json, "kid", kid, r->pool);
    nxe_json_free(json);

    return (rc == NGX_OK && kid->len > 0) ? NGX_OK : NGX_DECLINED;
}

/*
 * The issuer may have rotated keys: fetch them again, once per request, when
 * no cached verification (enc = 0) or loaded decryption (enc = 1) key has the
 * kid, or regardless of that with `force`.
 * NGX_OK means that the request can go on with the keys it now holds.
 */
static ngx_int_t
ngx_http_auth_jwt_refresh_on_miss(ngx_http_request_t *r,
    ngx_http_auth_jwt_loc_conf_t *cf, ngx_http_auth_jwt_ctx_t *ctx,
    const ngx_str_t *kid, ngx_flag_t enc, ngx_flag_t force)
{
    ngx_http_auth_jwt_key_request_t *kr;
    ngx_uint_t i;
    ngx_flag_t due = 0;
    ngx_int_t rc;

    if (!cf->key_cache.refresh_on_miss || cf->key_cache.time <= 0
        || ctx->refreshed || kid == NULL || kid->len == 0
        || (!force && ngx_http_auth_jwt_has_kid(ctx, kid, enc)))
    {
        return NGX_OK;
    }

    if (cf->key.requests != NULL) {
        kr = cf->key.requests->elts;
        for (i = 0; i < cf->key.requests->nelts; i++) {
            /* a keyval source never yields decryption keys */
            if (kr[i].cache != NULL && (!enc || kr[i].jwks)
                && ngx_http_auth_jwt_key_cache_refresh_due(kr[i].cache))
            {
                due = 1;
            }
        }
    }

    if (!due) {
        return NGX_OK;
    }

    ctx->refreshed = 1;

    rc = ngx_http_auth_jwt_load_keys(r, cf, ctx, 1);

    return (rc == NGX_AGAIN || rc == NGX_ERROR) ? rc : NGX_OK;
}

static ngx_int_t
ngx_http_auth_jwt_validate(ngx_http_request_t *r,
    ngx_http_auth_jwt_loc_conf_t *cf,
    ngx_http_auth_jwt_ctx_t *ctx)
{
    const ngx_str_t *algorithm;
    const ngx_str_t *kid = NULL;
    ngx_str_t jwe_kid;
    ngx_int_t rc;

    if (!cf || !ctx) {
        ngx_log_error(NGX_LOG_INFO, r->connection->log, 0,
                      "auth_jwt: rejected due to missing required arguments");
        return NGX_ERROR;
    }

    /* decryption keys rotate too, and are needed before the token opens */
    if (ctx->jwt == NULL && cf->type != NGX_HTTP_AUTH_JWT_TYPE_SIGNED
        && cf->key_cache.refresh_on_miss && cf->key_cache.time > 0
        && !ctx->refreshed
        && ngx_http_auth_jwt_jwe_kid(r, ctx, &jwe_kid) == NGX_OK)
    {
        rc = ngx_http_auth_jwt_refresh_on_miss(r, cf, ctx, &jwe_kid, 1, 0);
        if (rc != NGX_OK) {
            return rc;
        }
    }

    if (ctx->jwt == NULL) {
        rc = ngx_http_auth_jwt_open_token(r, cf, ctx);

        /* a key with the same kid that cannot decrypt the token must not
         * hide the key the issuer has published since */
        if (rc == NGX_DECLINED && !ctx->refreshed
            && ngx_http_auth_jwt_jwe_kid(r, ctx, &jwe_kid) == NGX_OK)
        {
            rc = ngx_http_auth_jwt_refresh_on_miss(r, cf, ctx, &jwe_kid, 1, 1);
            if (rc != NGX_OK) {
                return rc;
            }

            rc = ctx->refreshed
                 ? ngx_http_auth_jwt_open_token(r, cf, ctx) : NGX_DECLINED;
        }

        if (rc != NGX_OK) {
            if (rc == NGX_DECLINED) {
                ngx_log_error(NGX_LOG_INFO, r->connection->log, 0,
                              "auth_jwt: rejected due to failed to decrypt"
                              " jwe token");
            }
            return NGX_ERROR;
        }
    }

    /*
     * The requirement checks below may relax the sig / exp verification, so
     * the flags are copied to the request: writing back into the shared
     * loc_conf would carry over to every later request on this worker.
     * An encrypted token has no signature to verify.  The JWE authentication
     * tag only protects integrity and does not authenticate the issuer.
     */
    ctx->validate.sig = cf->validate.sig
                        && cf->type != NGX_HTTP_AUTH_JWT_TYPE_ENCRYPTED;
    ctx->validate.exp = cf->validate.exp;

    /* nxe_jwx_token_alg / _kid return ngx_str_t whose data is not
     * documented as NUL-terminated; keep the values as ngx_str_t * and
     * compare with length-aware helpers. */
    algorithm = nxe_jwx_token_alg(ctx->jwx_token);

    if (cf->revocation.subs != NULL) {
        ngx_http_auth_jwt_revocation_file_t **files = cf->revocation.subs->elts;
        nxe_json_t *sub_v;
        ngx_str_t sub_str;
        ngx_str_t empty = ngx_null_string;
        ngx_uint_t t;

        sub_v = nxe_json_object_get(ctx->jwt->payload, "sub");
        if (sub_v == NULL || nxe_json_string(sub_v, &sub_str) != NGX_OK) {
            return NGX_ERROR;
        }

        for (t = 0; t < cf->revocation.subs->nelts; t++) {
            nxe_json_t *value;

            ngx_http_auth_jwt_revocation_refresh(files[t],
                                                 r->connection->log);
            value = nxe_json_object_get_ns(files[t]->tree, &sub_str);

            if (value != NULL) {
                ngx_str_t *msg;

                if (ngx_http_auth_jwt_is_confidential(cf)) {
                    ngx_log_error(NGX_LOG_INFO, r->connection->log, 0,
                                  "auth_jwt: rejected due to sub in revocation"
                                  " list: sub=\"(hidden)\"");
                    return NGX_ERROR;
                }

                msg = nxe_json_stringify_compact(value, r->pool);
                ngx_log_error(NGX_LOG_INFO, r->connection->log, 0,
                              "auth_jwt: rejected due to sub in revocation"
                              " list: sub=\"%V\" %V", &sub_str,
                              msg ? msg : &empty);
                return NGX_ERROR;
            }
        }
    }

    kid = nxe_jwx_token_kid(ctx->jwx_token);

    if (cf->revocation.kids != NULL) {
        ngx_http_auth_jwt_revocation_file_t **files = cf->revocation.kids->elts;
        ngx_str_t empty = ngx_null_string;
        ngx_uint_t t;

        // note that revocation_kids turn on kid to required header
        if (kid == NULL || kid->len == 0) {
            ngx_log_error(NGX_LOG_INFO, r->connection->log, 0,
                          "auth_jwt: rejected due to kid cannot be empty"
                          " when revocation_kids set");
            return NGX_ERROR;
        }

        ngx_str_t kid_str = *kid;

        for (t = 0; t < cf->revocation.kids->nelts; t++) {
            nxe_json_t *value;

            ngx_http_auth_jwt_revocation_refresh(files[t],
                                                 r->connection->log);
            value = nxe_json_object_get_ns(files[t]->tree, &kid_str);

            if (value != NULL) {
                ngx_str_t *msg = nxe_json_stringify_compact(value, r->pool);
                ngx_log_error(NGX_LOG_INFO, r->connection->log, 0,
                              "auth_jwt: rejected due to kid in revocation"
                              " list: kid=\"%V\" %V", kid,
                              msg ? msg : &empty);
                return NGX_ERROR;
            }
        }
    }

    /* validate requirement claim */
    if (ngx_http_auth_jwt_validate_requirement(r, cf, ctx,
                                               cf->validate.requirement.claims,
                                               &algorithm,
                                               ngx_auth_jwt_claims_get_grants_json)
        != NGX_OK)
    {
        return NGX_ERROR;
    }

    /* validate exp claim */
    if (ctx->validate.exp) {
        time_t exp, now;

        exp = ngx_http_auth_jwt_get_grant_time(r, ctx->jwt, "exp", NULL, NULL);
        if (exp == -1) {
            return NGX_ERROR;
        }

        now = ngx_time();

        if (now >= exp + cf->leeway) {
            if (!ngx_http_auth_jwt_is_confidential(cf)) {
                ngx_log_error(NGX_LOG_INFO, r->connection->log, 0,
                              "auth_jwt: rejected due to token expired"
                              ": exp=%l: greater than expected=%l actual=%l",
                              exp, now, exp + cf->leeway);
            } else {
                ngx_log_error(NGX_LOG_INFO, r->connection->log, 0,
                              "auth_jwt: rejected due to token expired");
            }
            ngx_log_debug(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                          "auth_jwt: token: \"%s\"", (char *) ctx->token);
            return NGX_ERROR;
        }
    }

    /* validate requirement header */
    if (ngx_http_auth_jwt_validate_requirement(r, cf, ctx,
                                               cf->validate.requirement.headers,
                                               &algorithm,
                                               ngx_auth_jwt_claims_get_headers_json)
        != NGX_OK)
    {
        return NGX_ERROR;
    }

    /* rejected none algorithm */
    if (algorithm != NULL && ngx_http_auth_jwt_str_eq(algorithm, "none")) {
        ngx_log_error(NGX_LOG_INFO, r->connection->log, 0,
                      "auth_jwt: rejected due to none algorithm");
        return NGX_ERROR;
    }

    /* validate signature */
    if (!ctx->validate.sig) {
        ctx->verified = 1;
        return ngx_http_auth_jwt_validate_variable(r, cf, ctx);
    }

    rc = ngx_http_auth_jwt_refresh_on_miss(r, cf, ctx,
                                           nxe_jwx_token_kid(ctx->jwx_token),
                                           0, 0);
    if (rc != NGX_OK) {
        return rc;
    }

    if (!ctx->keys || ngx_http_auth_jwt_keystore_count_sig(ctx->keys) == 0) {
        ngx_log_error(NGX_LOG_INFO, r->connection->log, 0,
                      "auth_jwt: rejected due to without signature key");
        return NGX_ERROR;
    }

    /* re-read algorithm if it was cleared by alg requirement validation */
    if (algorithm == NULL) {
        algorithm = nxe_jwx_token_alg(ctx->jwx_token);
    }

    if (algorithm == NULL) {
        ngx_log_error(NGX_LOG_INFO, r->connection->log, 0,
                      "auth_jwt: rejected due to missing algorithm");
        return NGX_ERROR;
    }

    {
        const ngx_str_t *kid_str;
        ngx_int_t jws_rc;

        kid_str = nxe_jwx_token_kid(ctx->jwx_token);

        jws_rc = ngx_http_auth_jwt_keystore_verify(ctx->keys, ctx->jwx_token,
                                                   r->pool, kid_str,
                                                   r->connection->log);

        if (jws_rc == NGX_OK) {
            ctx->verified = 1;
            return ngx_http_auth_jwt_validate_variable(r, cf, ctx);
        }
    }

    ngx_log_error(NGX_LOG_INFO, r->connection->log, 0,
                  "auth_jwt: rejected due to missing signature key "
                  "or signature validate failure");

    ngx_log_debug(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                  "auth_jwt: token: \"%s\"", (char *) ctx->token);

    return NGX_ERROR;
}

static ngx_int_t
ngx_http_auth_jwt_preaccess_handler(ngx_http_request_t *r)
{
    return ngx_http_auth_jwt_handler(r, NGX_HTTP_PREACCESS_PHASE);
}

static ngx_int_t
ngx_http_auth_jwt_access_handler(ngx_http_request_t *r)
{
    return ngx_http_auth_jwt_handler(r, NGX_HTTP_ACCESS_PHASE);
}

static ngx_int_t
ngx_http_auth_jwt_handler(ngx_http_request_t *r, ngx_int_t phase)
{
    ngx_http_auth_jwt_loc_conf_t *cf;
    ngx_http_variable_value_t *variable;
    ngx_http_auth_jwt_ctx_t *ctx;
    ngx_pool_cleanup_t *cleanup;
    ngx_str_t var = ngx_string("");
    ngx_str_t text;
    ngx_int_t rc;
    size_t i, dots;
    ngx_flag_t parsable;

    cf = ngx_http_get_module_loc_conf(r, ngx_http_auth_jwt_module);

    if (cf->enabled != 1) {
        return NGX_DECLINED;
    }
    if (cf->phase != phase) {
        ngx_log_debug(NGX_LOG_DEBUG_HTTP, r->connection->log, 0,
                      "auth_jwt: ignore phase: %s",
                      phase ==
                      NGX_HTTP_PREACCESS_PHASE ? "PREACCESS" : "ACCESS");
        return NGX_DECLINED;
    }

    ctx = ngx_http_auth_jwt_get_module_ctx(r);

    /* after an internal redirect the restored context may belong to another
     * location: its token and keys must not carry over */
    if (ctx != NULL && ctx->conf == cf) {
        if (ctx->done < ctx->subrequest) {
            return NGX_AGAIN;
        }

        if (ctx->reject_request) {
            return ngx_http_auth_jwt_http_error();
        }

        rc = ngx_http_auth_jwt_validate(r, cf, ctx);
        if (rc == NGX_AGAIN) {
            return NGX_AGAIN;
        }
        if (rc == NGX_ERROR) {
            return ngx_http_auth_jwt_http_error();
        }

        return ngx_http_auth_jwt_http_ok();
    }

    ctx = ngx_pcalloc(r->pool, sizeof(ngx_http_auth_jwt_ctx_t));
    if (ctx == NULL) {
        ngx_log_error(NGX_LOG_CRIT, r->connection->log, 0,
                      "auth_jwt: failed to allocate context");
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    cleanup = ngx_pool_cleanup_add(r->pool, 0);
    if (cleanup == NULL) {
        ngx_log_error(NGX_LOG_CRIT, r->connection->log, 0,
                      "auth_jwt: failed to allocate cleanup");
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }
    cleanup->handler = ngx_http_auth_jwt_cleanup;
    cleanup->data = ctx;
    ctx->conf = cf;

    ngx_http_set_ctx(r, ctx, ngx_http_auth_jwt_module);

    /* read token */
    if (cf->token_variable != NGX_CONF_UNSET) {
        /* token from variable */
        variable = ngx_http_get_indexed_variable(r, cf->token_variable);
        if (variable == NULL || variable->not_found) {
            ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                          "auth_jwt: token variable specified was not provided");
            return ngx_http_auth_jwt_http_error();
        }
        var.data = variable->data;
        var.len = variable->len;
    } else if (r->headers_in.authorization
               && ngx_strncmp(r->headers_in.authorization->value.data,
                              "Bearer ", sizeof("Bearer ") - 1) == 0)
    {
        /* token from authorization header */
        var.data = r->headers_in.authorization->value.data + 7;
        var.len = r->headers_in.authorization->value.len - 7;

        ctx->use_bearer = 1;
    }

    if (var.len == 0) {
        ngx_log_error(NGX_LOG_INFO, r->connection->log, 0,
                      "auth_jwt: token was not provided");
        return ngx_http_auth_jwt_http_error_without_token();
    }

    ctx->token = ngx_http_auth_jwt_strdup(r->pool, var.data, var.len);
    if (ctx->token == NULL) {
        ngx_log_error(NGX_LOG_CRIT, r->connection->log, 0,
                      "auth_jwt: failed to allocate token");
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }
    ctx->token_len = var.len;

    /* parse a signed token now; reject anything that cannot be a JWE before
     * fetching keys, so that garbage does not reach the key endpoint */
    if (cf->type == NGX_HTTP_AUTH_JWT_TYPE_SIGNED) {
        parsable = ngx_http_auth_jwt_decode_token(r, ctx->token,
                                                  ctx->token_len,
                                                  &ctx->jwx_token, &ctx->jwt)
                   == NGX_OK;
    } else {
        text.data = ctx->token;
        text.len = ctx->token_len;

        parsable = text.len <= NXE_JWX_MAX_JWT_SIZE
                   && ngx_http_auth_jwt_is_compact_text(&text);

        for (i = 0, dots = 0; parsable && i < text.len; i++) {
            if (text.data[i] == '.') {
                dots++;
            }
        }
        parsable = parsable && dots == 4;
    }

    if (!parsable) {
        ngx_log_error(NGX_LOG_INFO, r->connection->log, 0,
                      "auth_jwt: failed to parse jwt token");
        return ngx_http_auth_jwt_http_error();
    }

    /* load keys */
    rc = ngx_http_auth_jwt_load_keys(r, cf, ctx, 0);
    if (rc == NGX_AGAIN) {
        return NGX_AGAIN;
    }
    if (rc == NGX_ERROR) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    /* validate */
    rc = ngx_http_auth_jwt_validate(r, cf, ctx);
    if (rc == NGX_AGAIN) {
        return NGX_AGAIN;
    }
    if (rc == NGX_ERROR) {
        return ngx_http_auth_jwt_http_error();
    }

    return ngx_http_auth_jwt_http_ok();
}


static ngx_int_t
ngx_http_auth_jwt_decode_token(ngx_http_request_t *r,
    u_char *token, size_t token_len,
    nxe_jwx_token_t **out_jwx, ngx_auth_jwt_t **out_jwt)
{
    nxe_jwx_token_t *jwx;
    ngx_auth_jwt_t *jwt;
    ngx_str_t token_str;

    if (out_jwx == NULL || out_jwt == NULL) {
        return NGX_ERROR;
    }

    *out_jwx = NULL;
    *out_jwt = NULL;

    token_str.data = token;
    token_str.len = token_len;

    jwx = nxe_jwx_decode(&token_str, r->pool);
    if (jwx == NULL) {
        return NGX_ERROR;
    }

    jwt = ngx_http_auth_jwt_create_jwt(r->pool, jwx);
    if (jwt == NULL) {
        return NGX_ERROR;
    }

    *out_jwx = jwx;
    *out_jwt = jwt;

    return NGX_OK;
}


/* === keystore: list of nxe_jwx_jwks_t * ============================ */

static ngx_http_auth_jwt_keystore_t *
ngx_http_auth_jwt_keystore_create(ngx_pool_t *pool)
{
    ngx_http_auth_jwt_keystore_t *ks;

    if (pool == NULL) {
        return NULL;
    }

    ks = ngx_pcalloc(pool, sizeof(*ks));
    if (ks == NULL) {
        return NULL;
    }

    ks->sig = ngx_array_create(pool, 2, sizeof(nxe_jwx_jwks_t *));
    ks->enc = ngx_array_create(pool, 2, sizeof(nxe_jwx_jwks_t *));
    if (ks->sig == NULL || ks->enc == NULL) {
        return NULL;
    }

    return ks;
}


static ngx_int_t
ngx_http_auth_jwt_keyset_array_push(ngx_array_t *arr, nxe_jwx_jwks_t *jwks)
{
    nxe_jwx_jwks_t **slot;

    slot = ngx_array_push(arr);
    if (slot == NULL) {
        return NGX_ERROR;
    }

    *slot = jwks;

    return NGX_OK;
}


/* either keyset may be NULL, but not both */
static ngx_int_t
ngx_http_auth_jwt_keystore_add(ngx_http_auth_jwt_keystore_t *ks,
    nxe_jwx_jwks_t *sig, nxe_jwx_jwks_t *enc)
{
    if (ks == NULL || (sig == NULL && enc == NULL)) {
        return NGX_ERROR;
    }

    if (sig != NULL
        && ngx_http_auth_jwt_keyset_array_push(ks->sig, sig) != NGX_OK)
    {
        return NGX_ERROR;
    }

    if (enc != NULL
        && ngx_http_auth_jwt_keyset_array_push(ks->enc, enc) != NGX_OK)
    {
        if (sig != NULL) {
            ks->sig->nelts--;
        }
        return NGX_ERROR;
    }

    return NGX_OK;
}


static ngx_int_t
ngx_http_auth_jwt_keystore_append(ngx_http_auth_jwt_keystore_t *dst,
    const ngx_http_auth_jwt_keystore_t *src)
{
    ngx_uint_t i;
    nxe_jwx_jwks_t **src_slot;

    if (dst == NULL || src == NULL || src->sig == NULL) {
        return NGX_ERROR;
    }

    src_slot = src->sig->elts;

    for (i = 0; i < src->sig->nelts; i++) {
        if (ngx_http_auth_jwt_keyset_array_push(dst->sig, src_slot[i])
            != NGX_OK)
        {
            return NGX_ERROR;
        }
    }

    src_slot = src->enc->elts;

    for (i = 0; i < src->enc->nelts; i++) {
        if (ngx_http_auth_jwt_keyset_array_push(dst->enc, src_slot[i])
            != NGX_OK)
        {
            return NGX_ERROR;
        }
    }

    return NGX_OK;
}


static void
ngx_http_auth_jwt_keyset_array_remove(ngx_array_t *arr, nxe_jwx_jwks_t *jwks)
{
    ngx_uint_t i;
    nxe_jwx_jwks_t **slot;

    if (jwks == NULL) {
        return;
    }

    slot = arr->elts;

    for (i = 0; i < arr->nelts; i++) {
        if (slot[i] == jwks) {
            ngx_memmove(&slot[i], &slot[i + 1],
                        (arr->nelts - i - 1) * sizeof(*slot));
            arr->nelts--;
            return;
        }
    }
}


static void
ngx_http_auth_jwt_keystore_remove(ngx_http_auth_jwt_keystore_t *ks,
    nxe_jwx_jwks_t *sig, nxe_jwx_jwks_t *enc)
{
    if (ks == NULL || ks->sig == NULL) {
        return;
    }

    ngx_http_auth_jwt_keyset_array_remove(ks->sig, sig);
    ngx_http_auth_jwt_keyset_array_remove(ks->enc, enc);
}


static ngx_uint_t
ngx_http_auth_jwt_keyset_array_count(const ngx_array_t *arr)
{
    ngx_uint_t total = 0;
    ngx_uint_t i;
    nxe_jwx_jwks_t **slot;

    slot = arr->elts;

    for (i = 0; i < arr->nelts; i++) {
        total += nxe_jwx_jwks_count(slot[i]);
    }

    return total;
}


static ngx_uint_t
ngx_http_auth_jwt_keystore_count_enc(const ngx_http_auth_jwt_keystore_t *ks)
{
    if (ks == NULL || ks->enc == NULL) {
        return 0;
    }

    return ngx_http_auth_jwt_keyset_array_count(ks->enc);
}


static ngx_uint_t
ngx_http_auth_jwt_keystore_count_sig(const ngx_http_auth_jwt_keystore_t *ks)
{
    if (ks == NULL || ks->sig == NULL) {
        return 0;
    }

    return ngx_http_auth_jwt_keyset_array_count(ks->sig);
}


static ngx_int_t
ngx_http_auth_jwt_keystore_verify(ngx_http_auth_jwt_keystore_t *ks,
    nxe_jwx_token_t *token, ngx_pool_t *pool,
    const ngx_str_t *kid, ngx_log_t *log)
{
    ngx_uint_t i;
    ngx_int_t rc;
    ngx_flag_t kid_tried = 0;
    nxe_jwx_jwks_t **slot;
    u_char *has_kid_cache = NULL;

    if (ks == NULL || token == NULL || ks->sig == NULL) {
        return NGX_DECLINED;
    }

    slot = ks->sig->elts;

    /*
     * The legacy ngx_auth_jwt_jwks layer concatenated every loaded
     * keyset into one container, so jws_verify saw all keys at once
     * and could fall back from a kid-matched failure to a kid-less
     * key in another file.  nxe-jwx keeps each parse result as its
     * own kid-strict keyset, so the fan-out happens here in two
     * passes:
     *
     *   pass 1 — try every keyset that owns the token's kid; remember
     *            that we did so (mirrors the legacy kid_tried
     *            out-param) without verifying yet.
     *   pass 2 — try the remaining (kid-less / non-matching)
     *            keysets so an unrelated key file can still verify
     *            an unsigned-by-this-kid token.
     *
     * A single audit log line is emitted only after both passes
     * fail to verify, so a token that succeeds via the fallback
     * pass is not recorded as a signature rejection.
     *
     * Either pass returns immediately on NGX_OK or NGX_ERROR.  The
     * per-keyset has_kid lookup is memoised in `has_kid_cache` so we
     * do not walk each keyset's kid list twice; allocation failure
     * falls back gracefully to live lookups.
     */

    if (kid != NULL && kid->len > 0 && ks->sig->nelts > 0) {
        has_kid_cache = ngx_pnalloc(pool, ks->sig->nelts);
        if (has_kid_cache != NULL) {
            for (i = 0; i < ks->sig->nelts; i++) {
                has_kid_cache[i] =
                    (u_char) (nxe_jwx_jwks_has_kid(slot[i], kid) ? 1 : 0);
            }
        }

        for (i = 0; i < ks->sig->nelts; i++) {
            ngx_flag_t matched = has_kid_cache != NULL
                                 ? (ngx_flag_t) has_kid_cache[i]
                                 : nxe_jwx_jwks_has_kid(slot[i], kid);

            if (!matched) {
                continue;
            }

            rc = nxe_jwx_jws_verify(token, slot[i], pool);
            if (rc == NGX_OK) {
                return NGX_OK;
            }
            if (rc == NGX_ERROR) {
                return NGX_ERROR;
            }

            kid_tried = 1;
        }
    }

    for (i = 0; i < ks->sig->nelts; i++) {
        if (kid != NULL && kid->len > 0) {
            ngx_flag_t matched = has_kid_cache != NULL
                                 ? (ngx_flag_t) has_kid_cache[i]
                                 : nxe_jwx_jwks_has_kid(slot[i], kid);

            if (matched) {
                /* already tried in pass 1 */
                continue;
            }
        }

        rc = nxe_jwx_jws_verify(token, slot[i], pool);
        if (rc == NGX_OK) {
            return NGX_OK;
        }
        if (rc == NGX_ERROR) {
            return NGX_ERROR;
        }
    }

    if (kid_tried) {
        ngx_log_error(NGX_LOG_INFO, log, 0,
                      "auth_jwt: rejected due to signature validate"
                      " failure: kid=\"%V\"", kid);
    }

    return NGX_DECLINED;
}
