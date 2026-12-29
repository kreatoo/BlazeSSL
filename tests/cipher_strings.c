/**
 * Cipher selection: the cipher string and ciphersuite list languages, the
 * functions that describe suites, and what connections then negotiate.
 *
 * The output must be the same with OpenSSL's libssl and with ours. OpenSSL has
 * many more suites than we do, so its lists are printed with only ours kept.
 * Strings that select only suites we lack are left out: OpenSSL accepts them,
 * and we have to refuse them.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>

/* Selects exactly the TLS1.2 suites that we have, in either library. */
#define OURS "ECDHE+AESGCM:ECDHE+CHACHA20"

static const char *const ours[] = {
    "TLS_AES_256_GCM_SHA384",      "TLS_CHACHA20_POLY1305_SHA256",
    "TLS_AES_128_GCM_SHA256",      "ECDHE-ECDSA-AES256-GCM-SHA384",
    "ECDHE-RSA-AES256-GCM-SHA384", "ECDHE-ECDSA-CHACHA20-POLY1305",
    "ECDHE-RSA-CHACHA20-POLY1305", "ECDHE-ECDSA-AES128-GCM-SHA256",
    "ECDHE-RSA-AES128-GCM-SHA256",
};

static int is_ours(const char *name, size_t len) {
  for (size_t i = 0; i < sizeof(ours) / sizeof(ours[0]); i++) {
    if (strlen(ours[i]) == len && memcmp(ours[i], name, len) == 0) {
      return 1;
    }
  }
  return 0;
}

static void check(int ok, const char *what) {
  if (!ok) {
    printf("failed: %s\n", what);
    ERR_print_errors_fp(stdout);
    exit(1);
  }
}

/** OpenSSL before 3.2. Ours is like the newer releases where they differ. */
static int old_openssl(void) { return OpenSSL_version_num() < 0x30200000L; }

/** Print the reason of the first error, and empty the queue. */
static void errors(void) {
  unsigned long error = ERR_peek_error();
  if (error == 0) {
    printf(" (no error)\n");
  } else {
    printf(" (error %d)\n", ERR_GET_REASON(error));
  }
  ERR_clear_error();
}

static const char *name_of(const SSL_CIPHER *cipher) {
  return cipher ? SSL_CIPHER_get_name(cipher) : "none";
}

static void list(const char *label, STACK_OF(SSL_CIPHER) * stack) {
  printf("  %s:", label);
  if (stack == NULL) {
    printf(" null\n");
    return;
  }
  for (int i = 0; i < sk_SSL_CIPHER_num(stack); i++) {
    const char *name = SSL_CIPHER_get_name(sk_SSL_CIPHER_value(stack, i));
    if (is_ours(name, strlen(name))) {
      printf(" %s", name);
    }
  }
  printf("\n");
}

static void supported(const char *label, SSL *ssl) {
  STACK_OF(SSL_CIPHER) *stack = SSL_get1_supported_ciphers(ssl);
  list(label, stack);
  sk_SSL_CIPHER_free(stack);
}

static const char *const rules[] = {
    "",
    "junk",
    "ALL",
    "DEFAULT",
    "HIGH",
    "LOW",
    "HIGH:!aNULL:!MD5",
    "DEFAULT:@SECLEVEL=2",
    "HIGH:MEDIUM:+3DES:!aNULL",
    "ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-SHA256:!RC4",
    "ECDHE-RSA-AES128-GCM-SHA256",
    "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
    "TLS_AES_256_GCM_SHA384",
    "AESGCM",
    "AES",
    "AES128",
    "AES256",
    "CHACHA20",
    "ECDHE",
    "EECDH",
    "kEECDH",
    "kECDHE",
    "ECDH",
    "aRSA",
    "aECDSA",
    "ECDSA",
    "TLSv1.2",
    "FIPS",
    "AES128:AES256",
    "AES256:AES128",
    "AESGCM:AES128",
    "AES128:AESGCM",
    "ECDHE+ECDSA+AESGCM",
    "ECDHE+RSA+AES128",
    "kECDHE+aRSA+CHACHA20",
    "AESGCM+CHACHA20",
    "AES256+AES128",
    "aECDSA+AES256",
    "ALL+TLSv1.2",
    "TLSv1.2+DEFAULT",
    "DEFAULT+TLSv1.2",
    "ECDHE-RSA-AES128-GCM-SHA256+AES256",
    "ECDHE-RSA-AES128-GCM-SHA256+ECDHE",
    "ALL:!AES128",
    "ALL:-AES128",
    "ALL:+AES128",
    "ALL:-AES128:+AES128",
    "ALL:-AES128:AES128",
    "AES128:AES256:+AES128",
    "AES128:AES256:-AES256",
    "AES128:AES256:!AES256",
    "AES128:!AES128:AES128",
    "ECDHE-RSA-AES128-GCM-SHA256:+AES256",
    "DEFAULT:@STRENGTH",
    "AES128:AES256:@STRENGTH",
    "@STRENGTH",
    "@SECLEVEL=0",
    "AES128:@SECLEVEL=5",
    "DEFAULT:@SECLEVEL=6",
    "DEFAULT:@SECLEVEL=-1",
    "DEFAULT:@SECLEVEL=10",
    "DEFAULT:@SECLEVEL=x",
    "DEFAULT:@BOGUS",
    "DEFAULT:@SECLEVEL=3:@BOGUS",
    "@BOGUS:@SECLEVEL=3",
    "DEFAULT:@SECLEVEL=3:!AES",
    "DEFAULT:@SECLEVEL=1:@STRENGTH",
    "DEFAULT!AES",
    "DEFAULT:-AES",
    "DEFAULT;!AES128",
    "DEFAULT !AES128",
    "DEFAULT,!AES128",
    "DEFAULT::!AES128",
    ":DEFAULT",
    "  DEFAULT  ",
    "DEFAULT:!DEFAULT",
    "ALL:!DEFAULT",
    "AES128/foo",
    "AES128!",
    "AES128@",
    "DEFAULT:-",
    "DEFAULT:!",
    "DEFAULT:+",
    "DEFAULT:@",
    "DEFAULT:!!",
    /* 3.x and 4.x differ in whether case matters */
    "default",
    "high",
    "aes128",
    "DEFAULT:@seclevel=2",
    "tls_ecdhE_rsa_with_aes_128_gcm_sha256",
};

static void cipher_strings(void) {
  printf("cipher strings\n");
  for (size_t i = 0; i < sizeof(rules) / sizeof(rules[0]); i++) {
    /* 3.0 knows only OpenSSL's own names here */
    if (old_openssl() && strstr(rules[i], "TLS_ECDHE"))
      continue;
    SSL_CTX *ctx = SSL_CTX_new(TLS_method());
    check(ctx != NULL, "SSL_CTX_new");
    printf(" \"%s\": %d", rules[i], SSL_CTX_set_cipher_list(ctx, rules[i]));
    errors();
    printf("  security level %d\n", SSL_CTX_get_security_level(ctx));
    list("context", SSL_CTX_get_ciphers(ctx));

    SSL *ssl = SSL_new(ctx);
    SSL_CTX *other = SSL_CTX_new(TLS_method());
    SSL *mine = SSL_new(other);
    printf("  on an SSL: %d", SSL_set_cipher_list(mine, rules[i]));
    errors();
    printf("  security level %d, context %d\n", SSL_get_security_level(mine),
           SSL_CTX_get_security_level(other));
    list("SSL", SSL_get_ciphers(mine));
    list("its context", SSL_CTX_get_ciphers(other));
    SSL_free(mine);
    SSL_free(ssl);
    SSL_CTX_free(other);
    SSL_CTX_free(ctx);
  }
}

static const char *const suites[] = {
    "",
    "junk",
    ":",
    "TLS_AES_128_GCM_SHA256",
    "TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384",
    "TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256",
    " TLS_AES_128_GCM_SHA256 : junk ",
    "TLS_AES_128_GCM_SHA256:TLS_AES_128_GCM_SHA256",
    "tls_aes_128_gcm_sha256",
    "TLS_AES_128_GCM_SHA256 TLS_AES_256_GCM_SHA384",
    "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
    "ECDHE-RSA-AES128-GCM-SHA256",
    "ALL",
};

static void ciphersuite_lists(void) {
  printf("ciphersuites\n");
  for (size_t i = 0; i < sizeof(suites) / sizeof(suites[0]); i++) {
    SSL_CTX *ctx = SSL_CTX_new(TLS_method());
    SSL *ssl = SSL_new(ctx);
    printf(" \"%s\": %d", suites[i], SSL_CTX_set_ciphersuites(ctx, suites[i]));
    errors();
    list("context", SSL_CTX_get_ciphers(ctx));
    printf("  cipher list afterwards: %d",
           SSL_CTX_set_cipher_list(ctx, "AES128"));
    errors();
    list("context", SSL_CTX_get_ciphers(ctx));
    SSL_free(ssl);

    SSL_CTX *other = SSL_CTX_new(TLS_method());
    ssl = SSL_new(other);
    printf("  on an SSL: %d", SSL_set_ciphersuites(ssl, suites[i]));
    errors();
    list("SSL", SSL_get_ciphers(ssl));
    list("its context", SSL_CTX_get_ciphers(other));
    printf("  cipher list afterwards: %d", SSL_set_cipher_list(ssl, "AES256"));
    errors();
    list("SSL", SSL_get_ciphers(ssl));
    SSL_free(ssl);
    SSL_CTX_free(other);
    SSL_CTX_free(ctx);
  }
}

static void describe(const SSL_CIPHER *cipher) {
  int alg_bits = -1;
  printf(" %s\n", name_of(cipher));
  if (cipher == NULL) {
    return;
  }
  int bits = SSL_CIPHER_get_bits(cipher, &alg_bits);
  printf("  standard name %s, version %s\n", SSL_CIPHER_standard_name(cipher),
         SSL_CIPHER_get_version(cipher));
  printf("  id %08x, protocol id %04x, bits %d of %d\n",
         (unsigned)SSL_CIPHER_get_id(cipher),
         (unsigned)SSL_CIPHER_get_protocol_id(cipher), bits, alg_bits);
  printf("  NIDs: cipher %d, digest %d, kx %d, auth %d; AEAD %d\n",
         SSL_CIPHER_get_cipher_nid(cipher), SSL_CIPHER_get_digest_nid(cipher),
         SSL_CIPHER_get_kx_nid(cipher), SSL_CIPHER_get_auth_nid(cipher),
         SSL_CIPHER_is_aead(cipher));
  const EVP_MD *digest = SSL_CIPHER_get_handshake_digest(cipher);
  printf("  handshake digest %s\n", digest ? EVP_MD_get0_name(digest) : "none");

  char *allocated = SSL_CIPHER_description(cipher, NULL, 0);
  check(allocated != NULL, "SSL_CIPHER_description");
  printf("  %s", allocated);
  OPENSSL_free(allocated);

  char buffer[128];
  memset(buffer, 'x', sizeof(buffer));
  char *result = SSL_CIPHER_description(cipher, buffer, 127);
  printf("  127 bytes: %d, untouched %d\n", result != NULL, buffer[0] == 'x');
  result = SSL_CIPHER_description(cipher, buffer, sizeof(buffer));
  printf("  128 bytes: %d", result == buffer);
  errors();
}

static void cipher_properties(void) {
  static const unsigned ids[] = {
      0x1301, 0x1302, 0x1303, 0xc02b, 0xc02c, 0xc02f,
      0xc030, 0xcca8, 0xcca9, 0x00ff, 0x5600, 0xfafa,
  };
  SSL_CTX *ctx = SSL_CTX_new(TLS_method());
  SSL *ssl = SSL_new(ctx);
  printf("suites\n");
  for (size_t i = 0; i < sizeof(ids) / sizeof(ids[0]); i++) {
    const unsigned char bytes[2] = {(unsigned char)(ids[i] >> 8),
                                    (unsigned char)ids[i]};
    describe(SSL_CIPHER_find(ssl, bytes));
  }

  int alg_bits = -1;
  int bits = SSL_CIPHER_get_bits(NULL, &alg_bits);
  printf(" NULL: %s, %s, %s, bits %d %d, cipher NID %d\n",
         SSL_CIPHER_get_name(NULL), SSL_CIPHER_standard_name(NULL),
         SSL_CIPHER_get_version(NULL), bits, alg_bits,
         SSL_CIPHER_get_cipher_nid(NULL));

  static const char *const names[] = {
      "TLS_AES_128_GCM_SHA256",
      "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
      "tls_ecdhe_rsa_with_aes_128_gcm_sha256",
      "ECDHE-RSA-AES128-GCM-SHA256",
      "TLS_FALLBACK_SCSV",
      "junk",
      "",
  };
  for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
    printf(" name of \"%s\": %s\n", names[i], OPENSSL_cipher_name(names[i]));
  }
  printf(" name of NULL: %s\n", OPENSSL_cipher_name(NULL));
  printf(" default cipher list %s\n", OSSL_default_cipher_list());
  printf(" default ciphersuites %s\n", OSSL_default_ciphersuites());
  SSL_free(ssl);
  SSL_CTX_free(ctx);
  errors();
}

static void from_bytes(SSL *ssl, const char *label, const unsigned char *bytes,
                       size_t len, int v2) {
  STACK_OF(SSL_CIPHER) *found = NULL, *signalling = NULL;
  int result =
      SSL_bytes_to_cipher_list(ssl, bytes, len, v2, &found, &signalling);
  printf(" %s: %d", label, result);
  errors();
  const struct {
    const char *label;
    STACK_OF(SSL_CIPHER) * stack;
  } stacks[] = {{"suites", found}, {"signalling", signalling}};
  for (int s = 0; s < 2; s++) {
    printf("  %s:", stacks[s].label);
    if (stacks[s].stack == NULL) {
      printf(" null");
    }
    for (int i = 0; i < sk_SSL_CIPHER_num(stacks[s].stack); i++) {
      printf(" %s", name_of(sk_SSL_CIPHER_value(stacks[s].stack, i)));
    }
    printf("\n");
  }
  sk_SSL_CIPHER_free(found);
  sk_SSL_CIPHER_free(signalling);
}

static void bytes_to_lists(void) {
  static const unsigned char bytes[] = {
      0xc0, 0x2f, 0x00, 0xff, 0xfa, 0xfa, 0x13,
      0x01, 0x56, 0x00, 0xcc, 0xa9, 0xc0, 0x2f,
  };
  static const unsigned char old[] = {
      0x00, 0xc0, 0x2f, 0x01, 0x00, 0x80, 0x00, 0x00, 0xff,
  };
  SSL_CTX *ctx = SSL_CTX_new(TLS_method());
  SSL *ssl = SSL_new(ctx);
  printf("bytes to cipher list\n");
  from_bytes(ssl, "some", bytes, sizeof(bytes), 0);
  from_bytes(ssl, "odd length", bytes, 3, 0);
  from_bytes(ssl, "empty", bytes, 0, 0);
  from_bytes(ssl, "SSLv2 format", old, sizeof(old), 1);
  from_bytes(ssl, "SSLv2 format, wrong length", old, 4, 1);
  if (!old_openssl()) {
    /* 3.0 crashes */
    from_bytes(NULL, "no SSL", bytes, sizeof(bytes), 0);
  }
  printf(" no outputs: %d",
         SSL_bytes_to_cipher_list(ssl, bytes, sizeof(bytes), 0, NULL, NULL));
  errors();
  SSL_free(ssl);
  SSL_CTX_free(ctx);
}

static void without_connection(void) {
  char buffer[64];
  SSL_CTX *ctx = SSL_CTX_new(TLS_method());
  SSL_CTX *client_ctx = SSL_CTX_new(TLS_client_method());
  SSL *ssl = SSL_new(ctx), *client = SSL_new(client_ctx);
  printf("without a connection\n");
  list("new context", SSL_CTX_get_ciphers(ctx));
  list("new SSL", SSL_get_ciphers(ssl));
  supported("supported", ssl);
  SSL_set_max_proto_version(ssl, TLS1_2_VERSION);
  supported("supported up to TLS1.2", ssl);
  SSL_set_max_proto_version(ssl, 0);
  SSL_set_min_proto_version(ssl, TLS1_3_VERSION);
  supported("supported from TLS1.3", ssl);
  SSL_set_min_proto_version(ssl, 0);
  SSL_set_security_level(ssl, 5);
  supported("supported at level 5", ssl);
  SSL_set_max_proto_version(ssl, TLS1_2_VERSION);
  check(SSL_set_cipher_list(ssl, "ECDHE-RSA-AES128-GCM-SHA256"), "list");
  STACK_OF(SSL_CIPHER) *none = SSL_get1_supported_ciphers(ssl);
  printf("  nothing supported: %s\n", none ? "a stack" : "null");
  sk_SSL_CIPHER_free(none);

  for (int i = -1; i < 3; i++) {
    const char *name = SSL_get_cipher_list(client, i);
    printf("  cipher %d: %s\n", i, name ? name : "none");
  }
  const char *far = SSL_get_cipher_list(client, 10000);
  printf("  cipher 10000: %s\n", far ? far : "none");
  if (!old_openssl()) {
    /* 3.0 crashes in some of these */
    printf("  NULL: %d %d %d %d %d %d %d\n",
           SSL_get_cipher_list(NULL, 0) != NULL, SSL_get_ciphers(NULL) != NULL,
           SSL_CTX_get_ciphers(NULL) != NULL,
           SSL_get1_supported_ciphers(NULL) != NULL,
           SSL_get_client_ciphers(NULL) != NULL,
           SSL_get_pending_cipher(NULL) != NULL,
           SSL_get_shared_ciphers(NULL, buffer, sizeof(buffer)) != NULL);
  }

  printf("  current %s, pending %s\n", name_of(SSL_get_current_cipher(client)),
         name_of(SSL_get_pending_cipher(client)));
  printf("  client's list on a server %d, on a client %d\n",
         SSL_get_client_ciphers(ssl) != NULL,
         SSL_get_client_ciphers(client) != NULL);
  if (!old_openssl()) {
    /* 3.0 returns NULL, and leaves the buffer alone */
    memset(buffer, 'x', sizeof(buffer));
    char *none_yet = SSL_get_shared_ciphers(ssl, buffer, sizeof(buffer));
    printf("  shared on a server: %d \"%s\"\n", none_yet == buffer, buffer);
  }
  char *shared = SSL_get_shared_ciphers(client, buffer, sizeof(buffer));
  printf("  shared on a client: %d\n", shared != NULL);
  printf("  shared, bad arguments: %d %d\n",
         SSL_get_shared_ciphers(ssl, NULL, sizeof(buffer)) != NULL,
         SSL_get_shared_ciphers(ssl, buffer, 1) != NULL);

  printf("  NULL string: %d", SSL_CTX_set_cipher_list(ctx, NULL));
  errors();
  printf("  NULL string: %d", SSL_set_cipher_list(ssl, NULL));
  errors();
  SSL_free(ssl);
  SSL_free(client);
  SSL_CTX_free(ctx);
  SSL_CTX_free(client_ctx);
}

/** What one side of a connection is configured with. */
struct side {
  const char *ciphers;
  const char *ciphersuites;
  const char *ssl_ciphers;
  const char *ssl_ciphersuites;
  uint64_t options;
  int max_version;
};

static SSL_CTX *new_context(int server, const char *key, const struct side *s) {
  SSL_CTX *ctx =
      SSL_CTX_new(server ? TLS_server_method() : TLS_client_method());
  check(ctx != NULL, "SSL_CTX_new");
  if (server) {
    char cert_file[64], key_file[64];
    snprintf(cert_file, sizeof(cert_file), "test-ca/%s/server.cert", key);
    snprintf(key_file, sizeof(key_file), "test-ca/%s/server.key", key);
    check(SSL_CTX_use_certificate_chain_file(ctx, cert_file), "certificate");
    check(SSL_CTX_use_PrivateKey_file(ctx, key_file, SSL_FILETYPE_PEM), "key");
  }
  if (s->ciphers) {
    check(SSL_CTX_set_cipher_list(ctx, s->ciphers), s->ciphers);
  }
  if (s->ciphersuites) {
    check(SSL_CTX_set_ciphersuites(ctx, s->ciphersuites), s->ciphersuites);
  }
  SSL_CTX_set_options(ctx, s->options);
  SSL_CTX_set_max_proto_version(ctx, s->max_version);
  return ctx;
}

static void configure(SSL *ssl, const struct side *s) {
  if (s->ssl_ciphers) {
    check(SSL_set_cipher_list(ssl, s->ssl_ciphers), s->ssl_ciphers);
  }
  if (s->ssl_ciphersuites) {
    check(SSL_set_ciphersuites(ssl, s->ssl_ciphersuites), s->ssl_ciphersuites);
  }
}

static void shared_ciphers(SSL *server, int size) {
  char buffer[512];
  char *result = SSL_get_shared_ciphers(server, buffer, size);
  if (result == NULL) {
    printf("  shared (%d): null\n", size);
    return;
  }
  printf("  shared (%d):", size);
  for (const char *p = buffer; *p;) {
    size_t len = strcspn(p, ":");
    if (is_ours(p, len)) {
      printf(" %.*s", (int)len, p);
    }
    p += len + (p[len] == ':');
  }
  printf("\n");
}

/** Runs on the server, after the client hello and before the answer. */
static int certificate(SSL *ssl, void *arg) {
  (void)arg;
  list("in the callback, client offered", SSL_get_client_ciphers(ssl));
  shared_ciphers(ssl, 512);
  return 1;
}

static int handshake(SSL *client, SSL *server) {
  int client_done = 0, server_done = 0;
  for (int i = 0; i < 10 && !(client_done && server_done); i++) {
    client_done = client_done || SSL_do_handshake(client) == 1;
    server_done = server_done || SSL_do_handshake(server) == 1;
  }
  ERR_clear_error();
  return client_done && server_done;
}

/**
 * `exact` says that both sides have only suites of ours configured, so that the
 * lists of shared ciphers can be compared even where they are truncated.
 */
static void connection(const char *label, const char *key, struct side c,
                       struct side s, int exact) {
  SSL_CTX *client_ctx = new_context(0, key, &c);
  SSL_CTX *server_ctx = new_context(1, key, &s);
  if (exact) {
    SSL_CTX_set_cert_cb(server_ctx, certificate, NULL);
  }
  SSL *client = SSL_new(client_ctx), *server = SSL_new(server_ctx);
  configure(client, &c);
  configure(server, &s);
  BIO *client_bio, *server_bio;
  check(BIO_new_bio_pair(&client_bio, 0, &server_bio, 0), "BIO pair");
  SSL_set_bio(client, client_bio, client_bio);
  SSL_set_bio(server, server_bio, server_bio);
  SSL_set_connect_state(client);
  SSL_set_accept_state(server);

  printf(" %s (%s)\n", label, key);
  int ok = handshake(client, server);
  printf("  connected %d: client %s, server %s\n", ok,
         name_of(SSL_get_current_cipher(client)),
         name_of(SSL_get_current_cipher(server)));
  if (ok) {
    const SSL_CIPHER *current = SSL_get_current_cipher(server);
    STACK_OF(SSL_CIPHER) *configured = SSL_get_ciphers(server);
    int listed = 0;
    for (int i = 0; i < sk_SSL_CIPHER_num(configured); i++) {
      listed += sk_SSL_CIPHER_value(configured, i) == current;
    }
    printf("  listed %d, pending %s %s\n", listed,
           name_of(SSL_get_pending_cipher(client)),
           name_of(SSL_get_pending_cipher(server)));
    supported("client supports", client);
    list("client offered", SSL_get_client_ciphers(server));
    printf("  client's list on the client: %d\n",
           SSL_get_client_ciphers(client) != NULL);
    shared_ciphers(server, 512);
    if (exact) {
      shared_ciphers(server, 70);
      shared_ciphers(server, 29);
      shared_ciphers(server, 28);
      shared_ciphers(server, 2);
    }
  }
  SSL_free(client);
  SSL_free(server);
  SSL_CTX_free(client_ctx);
  SSL_CTX_free(server_ctx);
}

#define TLS12 .max_version = TLS1_2_VERSION
#define SERVER_ORDER .options = SSL_OP_CIPHER_SERVER_PREFERENCE
#define AES128_FIRST "ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-AES256-GCM-SHA384"
#define AES256_FIRST "ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-AES128-GCM-SHA256"
#define SHA128 "TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384"
#define SHA256_FIRST                                                           \
  "TLS_CHACHA20_POLY1305_SHA256:TLS_AES_256_GCM_SHA384:"                       \
  "TLS_AES_128_GCM_SHA256"

static void connections(void) {
  printf("connections\n");
  struct side plain = {0}, tls12 = {TLS12};
  connection("nothing set", "rsa", plain, plain, 0);
  connection("nothing set, TLS1.2", "rsa", tls12, plain, 0);
  connection("nothing set, TLS1.2", "ecdsa-p256", tls12, plain, 0);

  static const char *const each[] = {
      "ECDHE-RSA-AES128-GCM-SHA256",
      "ECDHE-RSA-AES256-GCM-SHA384",
      "ECDHE-RSA-CHACHA20-POLY1305",
  };
  for (int i = 0; i < 3; i++) {
    struct side one = {.ciphers = each[i], TLS12};
    connection("client has one", "rsa", one, plain, 0);
    connection("server has one", "rsa", tls12, one, 0);
  }
  static const char *const each_ecdsa[] = {
      "ECDHE-ECDSA-AES128-GCM-SHA256",
      "ECDHE-ECDSA-AES256-GCM-SHA384",
      "ECDHE-ECDSA-CHACHA20-POLY1305",
  };
  for (int i = 0; i < 3; i++) {
    struct side one = {.ciphers = each_ecdsa[i], TLS12};
    connection("client has one", "ecdsa-p256", one, plain, 0);
    connection("server has one", "ecdsa-p256", tls12, one, 0);
  }

  struct side all = {.ciphers = OURS, TLS12};
  connection("ours", "rsa", all, all, 1);
  connection("client's order", "rsa",
             (struct side){.ciphers = AES128_FIRST, TLS12},
             (struct side){.ciphers = AES256_FIRST}, 1);
  connection("server's order", "rsa",
             (struct side){.ciphers = AES128_FIRST, TLS12},
             (struct side){.ciphers = AES256_FIRST, SERVER_ORDER}, 1);
  connection("server's order, the other way", "rsa",
             (struct side){.ciphers = AES256_FIRST, TLS12},
             (struct side){.ciphers = AES128_FIRST, SERVER_ORDER}, 1);
  connection("set on the SSL", "rsa",
             (struct side){
                 .ciphers = AES128_FIRST, .ssl_ciphers = AES256_FIRST, TLS12},
             (struct side){.ciphers = OURS}, 1);
  connection("set on the server's SSL", "rsa", all,
             (struct side){.ciphers = AES128_FIRST,
                           .ssl_ciphers = AES256_FIRST,
                           SERVER_ORDER},
             1);
  connection("suites we lack in the list", "rsa",
             (struct side){.ciphers = "ECDHE-RSA-AES128-SHA256:"
                                      "ECDHE-RSA-AES256-GCM-SHA384",
                           TLS12},
             (struct side){.ciphers = "ECDHE-RSA-AES256-GCM-SHA384"}, 0);
  connection("nothing in common", "rsa",
             (struct side){.ciphers = "ECDHE-RSA-AES128-GCM-SHA256", TLS12},
             (struct side){.ciphers = "ECDHE-RSA-AES256-GCM-SHA384"}, 0);
  connection("wrong key type", "rsa",
             (struct side){.ciphers = "ECDHE-ECDSA-AES128-GCM-SHA256", TLS12},
             plain, 0);
  connection("TLS1.3 is not affected by the list", "rsa",
             (struct side){.ciphers = "ECDHE-RSA-AES128-GCM-SHA256"},
             (struct side){.ciphers = "ECDHE-RSA-CHACHA20-POLY1305"}, 0);

  struct side mine = {.ciphers = OURS};
  connection("TLS1.3", "rsa", mine, mine, 1);
  connection("TLS1.3, client's order", "rsa",
             (struct side){.ciphers = OURS, .ciphersuites = SHA128},
             (struct side){.ciphers = OURS, .ciphersuites = SHA256_FIRST}, 1);
  connection("TLS1.3, server's order", "rsa",
             (struct side){.ciphers = OURS, .ciphersuites = SHA128},
             (struct side){
                 .ciphers = OURS, .ciphersuites = SHA256_FIRST, SERVER_ORDER},
             1);
  connection("TLS1.3, suites set on the SSL", "rsa",
             (struct side){.ciphers = OURS,
                           .ssl_ciphersuites = "TLS_CHACHA20_POLY1305_SHA256"},
             mine, 1);
  connection("TLS1.3, nothing in common", "rsa",
             (struct side){.ciphersuites = "TLS_AES_128_GCM_SHA256"},
             (struct side){.ciphersuites = "TLS_AES_256_GCM_SHA384"}, 0);

  connection("levels 1 and 2 from the string", "rsa",
             (struct side){.ciphers = "DEFAULT:@SECLEVEL=1", TLS12},
             (struct side){.ciphers = "DEFAULT:@SECLEVEL=2"}, 0);
}

/** A context's list is read when the handshake starts, not when the SSL is
 * made. */
static void changed_late(void) {
  struct side tls12 = {TLS12}, plain = {0};
  SSL_CTX *client_ctx = new_context(0, "rsa", &tls12);
  SSL_CTX *server_ctx = new_context(1, "rsa", &plain);
  SSL *client = SSL_new(client_ctx), *server = SSL_new(server_ctx);
  check(SSL_CTX_set_cipher_list(client_ctx, "ECDHE-RSA-AES128-GCM-SHA256"),
        "late list");
  BIO *client_bio, *server_bio;
  check(BIO_new_bio_pair(&client_bio, 0, &server_bio, 0), "BIO pair");
  SSL_set_bio(client, client_bio, client_bio);
  SSL_set_bio(server, server_bio, server_bio);
  SSL_set_connect_state(client);
  SSL_set_accept_state(server);
  int ok = handshake(client, server);
  printf(" list changed after SSL_new: %d %s\n", ok,
         name_of(SSL_get_current_cipher(client)));
  SSL_free(client);
  SSL_free(server);
  SSL_CTX_free(client_ctx);
  SSL_CTX_free(server_ctx);
}

/** The same settings through `SSL_CONF_cmd`, as from a configuration file. */
static void configuration(int target, int show_errors) {
  static const char *commands[][2] = {
      {"CipherString", "ECDHE-RSA-AES128-GCM-SHA256"},
      {"cipherstring", "ECDHE-RSA-AES256-GCM-SHA384"},
      {"CipherString", "nonsense"},
      {"CipherString", NULL},
      {"Ciphersuites", "TLS_AES_128_GCM_SHA256"},
      {"Ciphersuites", "nonsense"},
      {"-cipher", "ECDHE-RSA-AES128-GCM-SHA256"},
      {"-ciphersuites", "TLS_AES_128_GCM_SHA256"},
      {"Nonsense", "x"},
  };
  static const char *targets[] = {"nothing", "SSL_CTX", "SSL"};
  printf("SSL_CONF_cmd for %s, show errors %d\n", targets[target], show_errors);
  SSL_CTX *ctx = SSL_CTX_new(TLS_method());
  SSL *ssl = SSL_new(ctx);
  SSL_CONF_CTX *conf = SSL_CONF_CTX_new();
  if (show_errors)
    SSL_CONF_CTX_set_flags(conf, SSL_CONF_FLAG_SHOW_ERRORS);
  if (target == 1)
    SSL_CONF_CTX_set_ssl_ctx(conf, ctx);
  if (target == 2)
    SSL_CONF_CTX_set_ssl(conf, ssl);

  for (size_t i = 0; i < sizeof(commands) / sizeof(commands[0]); i++) {
    const char *name = commands[i][0], *value = commands[i][1];
    SSL_CONF_CTX_clear_flags(conf, SSL_CONF_FLAG_FILE | SSL_CONF_FLAG_CMDLINE);
    SSL_CONF_CTX_set_flags(conf, name[0] == '-' ? SSL_CONF_FLAG_CMDLINE
                                                : SSL_CONF_FLAG_FILE);
    ERR_clear_error();
    int type = SSL_CONF_cmd_value_type(conf, name);
    int ret = SSL_CONF_cmd(conf, name, value);
    printf("  %s %s: type %d, returns %d, reasons %d to %d, list %s\n", name,
           value ? value : "(null)", type, ret,
           ERR_GET_REASON(ERR_peek_error()),
           ERR_GET_REASON(ERR_peek_last_error()),
           ret == 2 && target ? SSL_get_cipher_list(ssl, 0) : "-");
  }
  SSL_CONF_CTX_free(conf);
  SSL_free(ssl);
  SSL_CTX_free(ctx);
}

int main(void) {
  /* so that what was printed is seen if something crashes */
  setvbuf(stdout, NULL, _IOLBF, 0);
  cipher_strings();
  ciphersuite_lists();
  cipher_properties();
  bytes_to_lists();
  without_connection();
  connections();
  changed_late();
  for (int i = 0; i < 6; i++)
    configuration(i % 3, i / 3);
  return 0;
}
