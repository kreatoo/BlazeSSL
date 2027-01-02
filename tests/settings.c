/**
 * The `SSL_ctrl` settings and protocol options: what the setters return, and
 * what real handshakes over a BIO pair then negotiate.
 *
 * The output must be the same with OpenSSL's libssl and with ours.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>

#include "engine_gaps.h"

#define LEN(a) (sizeof(a) / sizeof((a)[0]))

#ifndef SSL_OP_SERVER_PREFERENCE
#define SSL_OP_SERVER_PREFERENCE SSL_OP_CIPHER_SERVER_PREFERENCE
#endif

/** OpenSSL before 3.2. Ours is like the newer releases where they differ. */
static int old_openssl(void) { return OpenSSL_version_num() < 0x30200000L; }

static void check(int ok, const char *what) {
  if (!ok) {
    printf("failed: %s\n", what);
    ERR_print_errors_fp(stdout);
    exit(1);
  }
}

static SSL_CTX *new_context(int server, const char *kind) {
  SSL_CTX *ctx =
      SSL_CTX_new(server ? TLS_server_method() : TLS_client_method());
  check(ctx != NULL, "SSL_CTX_new");
  char ca[64], cert[64], key[64];
  snprintf(ca, sizeof(ca), "test-ca/%s/ca.cert", kind);
  snprintf(cert, sizeof(cert), "test-ca/%s/server.cert", kind);
  snprintf(key, sizeof(key), "test-ca/%s/server.key", kind);
  check(SSL_CTX_load_verify_locations(ctx, ca, NULL), "CA");
  if (server) {
    check(SSL_CTX_use_certificate_chain_file(ctx, cert), "certificate");
    check(SSL_CTX_use_PrivateKey_file(ctx, key, SSL_FILETYPE_PEM), "key");
  } else {
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
  }
  return ctx;
}

static void values(void) {
  printf("values\n");
  SSL_CTX *ctx = SSL_CTX_new(TLS_method());
  check(ctx != NULL, "SSL_CTX_new");

  printf("options %llx\n", (unsigned long long)SSL_CTX_get_options(ctx));
  printf("set %llx\n", (unsigned long long)SSL_CTX_set_options(
                           ctx, SSL_OP_NO_TLSv1_3 | SSL_OP_NO_TICKET));
  printf("clear %llx\n", (unsigned long long)SSL_CTX_clear_options(
                             ctx, SSL_OP_NO_TLSv1_3 | SSL_OP_NO_COMPRESSION));
  SSL *ssl = SSL_new(ctx);
  printf("inherited %llx\n", (unsigned long long)SSL_get_options(ssl));
  printf("ssl set %llx\n", (unsigned long long)SSL_set_options(
                               ssl, SSL_OP_IGNORE_UNEXPECTED_EOF));
  printf("ssl clear %llx\n",
         (unsigned long long)SSL_clear_options(ssl, SSL_OP_NO_TICKET));
  printf("context %llx\n", (unsigned long long)SSL_CTX_get_options(ctx));
  SSL_free(ssl);

  printf("mode %ld\n", SSL_CTX_get_mode(ctx));
  printf("set mode %ld\n", SSL_CTX_set_mode(ctx, SSL_MODE_RELEASE_BUFFERS));
  printf("clear mode %ld\n", SSL_CTX_clear_mode(ctx, SSL_MODE_AUTO_RETRY));

  printf("read ahead %ld\n", SSL_CTX_set_read_ahead(ctx, 1));
  printf("read ahead %ld\n", SSL_CTX_get_read_ahead(ctx));
  printf("cert list %ld\n", SSL_CTX_get_max_cert_list(ctx));
  printf("cert list %ld\n", SSL_CTX_set_max_cert_list(ctx, 5000));
  printf("cert list %ld\n", SSL_CTX_get_max_cert_list(ctx));

  static const long fragments[] = {0, 511, 512, 4096, 16384, 16385};
  for (size_t i = 0; i < LEN(fragments); i++) {
    printf("fragment %ld: %ld\n", fragments[i],
           (long)SSL_CTX_set_max_send_fragment(ctx, fragments[i]));
  }
  printf("split %ld %ld %ld\n", (long)SSL_CTX_set_split_send_fragment(ctx, 0),
         (long)SSL_CTX_set_split_send_fragment(ctx, 16384),
         (long)SSL_CTX_set_split_send_fragment(ctx, 16385));
  printf("pipelines %ld %ld %ld\n", (long)SSL_CTX_set_max_pipelines(ctx, 0),
         (long)SSL_CTX_set_max_pipelines(ctx, 32),
         (long)SSL_CTX_set_max_pipelines(ctx, 33));

  static const long versions[] = {0,      0x200,          TLS1_VERSION,
                                  0x305,  TLS1_2_VERSION, TLS1_3_VERSION,
                                  0xfefd, 12345};
  for (size_t i = 0; i < LEN(versions); i++) {
    int min = SSL_CTX_set_min_proto_version(ctx, versions[i]);
    printf("min %lx: %d, now %lx\n", versions[i], min,
           (long)SSL_CTX_get_min_proto_version(ctx));
    SSL_CTX_set_min_proto_version(ctx, 0);
    int max = SSL_CTX_set_max_proto_version(ctx, versions[i]);
    printf("max %lx: %d, now %lx\n", versions[i], max,
           (long)SSL_CTX_get_max_proto_version(ctx));
    SSL_CTX_set_max_proto_version(ctx, 0);
  }

  printf("ticket keys %ld\n",
         (long)SSL_CTX_get_tlsext_ticket_keys(ctx, NULL, 0));
  unsigned char keys[80], copy[80] = {0};
  memset(keys, 7, sizeof(keys));
  printf("short keys %ld\n",
         (long)SSL_CTX_set_tlsext_ticket_keys(ctx, keys, 48));
  printf("set keys %ld\n",
         (long)SSL_CTX_set_tlsext_ticket_keys(ctx, keys, sizeof(keys)));
  long got = SSL_CTX_get_tlsext_ticket_keys(ctx, copy, sizeof(copy));
  printf("get keys %ld, same %d\n", got, memcmp(keys, copy, sizeof(keys)) == 0);
  ERR_clear_error();
  SSL_CTX_free(ctx);
}

static const char *const group_lists[] = {
    "X25519",
    "x25519",
    "P-256:X25519",
    "prime256v1:secp384r1",
    "x25519mlkem768:SECP256R1MLKEM768",
    "?bogus:x25519",
    "bogus",
    "bogus:x25519",
    "",
    "x25519::secp256r1",
    "x25519:",
    "x25519/secp256r1",
    "x25519//secp256r1",
    "*X25519:*secp256r1",
    "**X25519",
    "DEFAULT",
    "DEFAULT:-X25519",
    "-X25519",
    "X25519:-X25519",
    "X448:x25519",
    "x25519:x25519",
    "?bogus",
};

static const char *const sigalg_lists[] = {
    "rsa_pss_rsae_sha256",
    "RSA-PSS+SHA256",
    "pss+sha384",
    "rsa+Sha256",
    "SHA256+ECDSA",
    "RSA+SHA999",
    "RSA+SHA256:ECDSA+SHA384",
    "ECDSA+SHA256:ed25519",
    "?bogus:ed25519",
    "bogus",
    "",
    "ed25519:",
    "?bogus",
    "rsa_pss_rsae_sha256:rsa_pss_rsae_sha384:ed448",
};

static void lists(void) {
  printf("lists\n");
  SSL_CTX *ctx = SSL_CTX_new(TLS_method());
  check(ctx != NULL, "SSL_CTX_new");
  for (size_t i = 0; i < LEN(group_lists); i++) {
    /* 3.0 has no prefixes, tuples, `DEFAULT` or ML-KEM, and refuses a group
     * named twice and an empty list */
    const char *list = group_lists[i];
    if (old_openssl() &&
        (strpbrk(list, "?*/-") != NULL || strstr(list, "DEFAULT") != NULL ||
         strstr(list, "mlkem") != NULL || list[0] == '\0' ||
         strcmp(list, "x25519:x25519") == 0)) {
      continue;
    }
    if (strstr(list, "mlkem") != NULL && engine_lacks("post-quantum")) {
      continue;
    }
    printf("groups \"%s\": %d\n", group_lists[i],
           (int)SSL_CTX_set1_groups_list(ctx, group_lists[i]));
  }
  /* 3.0 checks a group list without a context, and has no way to ask for only
   * that with one */
  if (!old_openssl()) {
    printf("syntax only %ld\n",
           SSL_CTX_ctrl(ctx, SSL_CTRL_SET_GROUPS_LIST, 1, (char *)"X25519"));
    printf("null context %ld\n",
           SSL_CTX_ctrl(NULL, SSL_CTRL_SET_GROUPS_LIST, 0, (char *)"X25519"));
    /* this crashes in OpenSSL 4.0.3 on ARM */
    if (OpenSSL_version_num() < 0x40000000L ||
        OpenSSL_version_num() >= 0x40100000L) {
      printf("null context, sigalgs %d\n",
             (int)SSL_CTX_set1_sigalgs_list(NULL, "ed25519"));
    }
  }
  for (size_t i = 0; i < LEN(sigalg_lists); i++) {
    /* 3.0 has no `?`, and reads key type names case-sensitively */
    if (old_openssl() && (strchr(sigalg_lists[i], '?') != NULL ||
                          strcmp(sigalg_lists[i], "pss+sha384") == 0)) {
      continue;
    }
    printf("sigalgs \"%s\": %d, client %d\n", sigalg_lists[i],
           (int)SSL_CTX_set1_sigalgs_list(ctx, sigalg_lists[i]),
           (int)SSL_CTX_set1_client_sigalgs_list(ctx, sigalg_lists[i]));
  }

  int good[] = {NID_X9_62_prime256v1, NID_X25519};
  int twice[] = {NID_X25519, NID_X25519};
  int bad[] = {NID_sha256};
  printf("group NIDs %d %d %d %d\n", (int)SSL_CTX_set1_groups(ctx, good, 2),
         (int)SSL_CTX_set1_groups(ctx, twice, 2),
         (int)SSL_CTX_set1_groups(ctx, bad, 1),
         (int)SSL_CTX_set1_groups(ctx, good, 0));
  int pairs[] = {NID_sha256, EVP_PKEY_RSA_PSS, NID_sha384, EVP_PKEY_EC};
  printf("sigalg NIDs %d %d\n", (int)SSL_CTX_set1_sigalgs(ctx, pairs, 4),
         (int)SSL_CTX_set1_client_sigalgs(ctx, pairs, 4));
  printf("odd sigalg NIDs %d\n", (int)SSL_CTX_set1_sigalgs(ctx, pairs, 3));
  ERR_clear_error();
  SSL_CTX_free(ctx);
}

struct side {
  const char *groups;
  const char *sigalgs;
  uint64_t options;
  int min, max;
  /* apply the settings to the SSL instead of its context */
  int on_ssl;
};

static void configure(SSL_CTX *ctx, SSL *ssl, const struct side *side) {
  if (ssl == NULL) {
    if (side->on_ssl) {
      return;
    }
    if (side->groups) {
      check(SSL_CTX_set1_groups_list(ctx, side->groups), "groups");
    }
    if (side->sigalgs) {
      check(SSL_CTX_set1_sigalgs_list(ctx, side->sigalgs), "sigalgs");
    }
    SSL_CTX_set_options(ctx, side->options);
    SSL_CTX_set_min_proto_version(ctx, side->min);
    SSL_CTX_set_max_proto_version(ctx, side->max);
  } else if (side->on_ssl) {
    if (side->groups) {
      check(SSL_set1_groups_list(ssl, side->groups), "groups");
    }
    if (side->sigalgs) {
      check(SSL_set1_sigalgs_list(ssl, side->sigalgs), "sigalgs");
    }
    SSL_set_options(ssl, side->options);
    SSL_set_min_proto_version(ssl, side->min);
    SSL_set_max_proto_version(ssl, side->max);
  }
}

static int step(SSL *ssl, int *done) {
  if (*done) {
    return 1;
  }
  int ret = SSL_do_handshake(ssl);
  if (ret == 1) {
    *done = 1;
    return 1;
  }
  int error = SSL_get_error(ssl, ret);
  return error == SSL_ERROR_WANT_READ || error == SSL_ERROR_WANT_WRITE;
}

static int handshake(SSL *client, SSL *server) {
  BIO *client_bio, *server_bio;
  check(BIO_new_bio_pair(&client_bio, 0, &server_bio, 0), "BIO pair");
  SSL_set_bio(client, client_bio, client_bio);
  SSL_set_bio(server, server_bio, server_bio);
  SSL_set_connect_state(client);
  SSL_set_accept_state(server);

  int client_done = 0, server_done = 0;
  for (int i = 0; i < 10 && !(client_done && server_done); i++) {
    if (!step(client, &client_done) || !step(server, &server_done)) {
      break;
    }
  }
  ERR_clear_error();
  return client_done && server_done;
}

static void report(SSL *client, SSL *server) {
  int client_nid = 0, server_nid = 0, peer_nid = 0;
  long client_got = SSL_get_signature_nid(client, &client_nid);
  long server_got = SSL_get_signature_nid(server, &server_nid);
  long peer_got = SSL_get_peer_signature_nid(client, &peer_nid);
  printf("  %s, group %ld/%ld\n", SSL_get_version(client),
         (long)SSL_get_negotiated_group(client),
         (long)SSL_get_negotiated_group(server));
  printf("  signature: client %ld %d, server %ld %d, seen %ld %d\n", client_got,
         client_nid, server_got, server_nid, peer_got, peer_nid);

  // only the groups both libraries have
  int lacks_p521 = engine_lacks("p-521");
  printf("  shared groups:");
  long shared = SSL_get_shared_group(server, -1);
  for (long i = 0; i < shared; i++) {
    long group = SSL_get_shared_group(server, i);
    if (group == NID_secp521r1 && lacks_p521) {
      continue;
    }
    switch (group) {
    case NID_X25519:
    case NID_X9_62_prime256v1:
    case NID_secp384r1:
    case NID_secp521r1:
    case TLSEXT_nid_unknown | 0x11eb:
    case TLSEXT_nid_unknown | 0x11ec:
    case TLSEXT_nid_unknown | 0x11ed:
      printf(" %ld", group);
      break;
    default:
      break;
    }
  }
  printf(", client %ld\n", (long)SSL_get_shared_group(client, -1));
  // for TLS1.2 rustls does not say, and ours does not claim it
  if (SSL_version(client) == TLS1_3_VERSION) {
    printf("  extended master secret %ld\n",
           (long)SSL_get_extms_support(client));
  }
}

/** Group lists which 3.0 does not understand: tuples, `*` and ML-KEM. */
static int too_new(const char *groups) {
  return old_openssl() && groups != NULL &&
         (strpbrk(groups, "*/") != NULL || strstr(groups, "MLKEM") != NULL);
}

/* Whether a side's groups include the hybrid group, or are the default list,
 * which has it from OpenSSL 3.5. */
static int may_offer_post_quantum(const char *groups) {
  return groups == NULL || strstr(groups, "MLKEM") != NULL;
}

/* Whether a side's groups name P-521. */
static int names_p521(const char *groups) {
  return groups != NULL && strstr(groups, "P-521") != NULL;
}

static void connection(const char *name, const char *kind, struct side client,
                       struct side server) {
  if (too_new(client.groups) || too_new(server.groups)) {
    return;
  }
  /* A list that names P-521 needs the group, which the engine may lack. */
  if ((names_p521(client.groups) || names_p521(server.groups)) &&
      engine_lacks("p-521")) {
    printf("%s\n", name);
    return;
  }
  /* Both sides must be able to offer the hybrid group for it to be chosen. */
  int both = may_offer_post_quantum(client.groups) &&
             may_offer_post_quantum(server.groups);
  int named =
      (client.groups != NULL && strstr(client.groups, "MLKEM") != NULL) ||
      (server.groups != NULL && strstr(server.groups, "MLKEM") != NULL);
  int defaults = client.groups == NULL && server.groups == NULL;
  if (both && (named || defaults) && engine_lacks("post-quantum")) {
    printf("%s\n", name);
    return;
  }
  printf("%s\n", name);
  SSL_CTX *client_ctx = new_context(0, kind);
  SSL_CTX *server_ctx = new_context(1, kind);
  configure(client_ctx, NULL, &client);
  configure(server_ctx, NULL, &server);
  SSL *client_ssl = SSL_new(client_ctx), *server_ssl = SSL_new(server_ctx);
  configure(NULL, client_ssl, &client);
  configure(NULL, server_ssl, &server);

  if (handshake(client_ssl, server_ssl)) {
    report(client_ssl, server_ssl);
  } else {
    printf("  no connection\n");
  }

  SSL_free(client_ssl);
  SSL_free(server_ssl);
  SSL_CTX_free(client_ctx);
  SSL_CTX_free(server_ctx);
}

#define SIDE(...) ((struct side){__VA_ARGS__})

static void handshakes(void) {
  struct side none = {0};
  connection("defaults", "rsa", none, none);

  static const char *const groups[] = {
      "X25519",
      "P-256",
      "P-384",
      "P-521",
      "X25519MLKEM768",
      "SecP256r1MLKEM768",
      "SecP384r1MLKEM1024",
      "MLKEM768",
      "P-384:X25519",
      "X25519:P-384",
      "P-256:X25519",
      "P-521:X25519",
  };
  for (size_t i = 0; i < LEN(groups); i++) {
    printf("-- %s\n", groups[i]);
    connection("client only", "rsa", SIDE(.groups = groups[i]), none);
    connection("server only", "rsa", none, SIDE(.groups = groups[i]));
    // without a group for TLS1.2, OpenSSL falls back to RSA key exchange,
    // which rustls does not have
    if (strstr(groups[i], "MLKEM") == NULL) {
      connection("TLS1.2", "rsa",
                 SIDE(.groups = groups[i], .max = TLS1_2_VERSION), none);
    }
  }

  connection("client order", "rsa", SIDE(.groups = "P-384:X25519"),
             SIDE(.groups = "X25519:P-384"));
  connection("client order, P-521", "rsa", SIDE(.groups = "P-521:P-384"),
             SIDE(.groups = "P-384:P-521"));
  connection(
      "server order", "rsa", SIDE(.groups = "P-384:X25519"),
      SIDE(.groups = "X25519:P-384", .options = SSL_OP_SERVER_PREFERENCE));
  connection("tuples", "rsa", SIDE(.groups = "X25519:P-384"),
             SIDE(.groups = "P-384/X25519"));
  connection("tuples, retry", "rsa", SIDE(.groups = "*X25519:P-384"),
             SIDE(.groups = "P-384/X25519"));
  connection("two key shares", "rsa", SIDE(.groups = "*X25519:*P-384"),
             SIDE(.groups = "P-384"));
  connection("nothing shared", "rsa", SIDE(.groups = "X25519"),
             SIDE(.groups = "P-384"));
  connection("groups on the SSL", "rsa", SIDE(.groups = "P-384", .on_ssl = 1),
             SIDE(.groups = "P-384:P-256", .on_ssl = 1));

  connection("no TLS1.3 client", "rsa", SIDE(.options = SSL_OP_NO_TLSv1_3),
             none);
  connection("no TLS1.3 server", "rsa", none,
             SIDE(.options = SSL_OP_NO_TLSv1_3));
  connection("no TLS1.2 client", "rsa", SIDE(.options = SSL_OP_NO_TLSv1_2),
             none);
  connection("disjoint", "rsa", SIDE(.options = SSL_OP_NO_TLSv1_2),
             SIDE(.options = SSL_OP_NO_TLSv1_3));
  connection("nothing enabled", "rsa",
             SIDE(.options = SSL_OP_NO_TLSv1_2 | SSL_OP_NO_TLSv1_3), none);
  connection("options and bounds", "rsa",
             SIDE(.options = SSL_OP_NO_TLSv1_3, .min = TLS1_3_VERSION), none);
  connection("empty range", "rsa",
             SIDE(.min = TLS1_3_VERSION, .max = TLS1_2_VERSION), none);
  connection("options on the SSL", "rsa",
             SIDE(.options = SSL_OP_NO_TLSv1_3, .on_ssl = 1), none);

  static const char *const sigalgs[] = {
      "rsa_pss_rsae_sha256", "rsa_pss_rsae_sha384",       "rsa_pss_rsae_sha512",
      "RSA+SHA256",          "RSA+SHA512:RSA-PSS+SHA384", "ECDSA+SHA256",
  };
  for (size_t i = 0; i < LEN(sigalgs); i++) {
    printf("-- %s\n", sigalgs[i]);
    connection("client only", "rsa", SIDE(.sigalgs = sigalgs[i]), none);
    connection("server only", "rsa", none, SIDE(.sigalgs = sigalgs[i]));
    connection("TLS1.2", "rsa",
               SIDE(.sigalgs = sigalgs[i], .max = TLS1_2_VERSION), none);
  }
  connection("signature, client order", "rsa",
             SIDE(.sigalgs = "rsa_pss_rsae_sha512:rsa_pss_rsae_sha256"),
             SIDE(.sigalgs = "rsa_pss_rsae_sha256:rsa_pss_rsae_sha512"));
  connection("signature, on the SSL", "rsa",
             SIDE(.sigalgs = "rsa_pss_rsae_sha384", .on_ssl = 1),
             SIDE(.sigalgs = "rsa_pss_rsae_sha384", .on_ssl = 1));
  connection("ECDSA P-256", "ecdsa-p256", none, none);
  connection("ECDSA P-384", "ecdsa-p384", none, none);
  connection("Ed25519", "ed25519", none, none);
}

static void client_certificate(const char *sigalgs, int version) {
  printf("client certificate, %s, %x\n", sigalgs, version);
  /* These use the default groups, which OpenSSL 3.5 has with the hybrid group,
   * see tests/engine.c. */
  if (version == TLS1_3_VERSION && engine_lacks("post-quantum")) {
    return;
  }
  SSL_CTX *client_ctx = new_context(0, "rsa");
  SSL_CTX *server_ctx = new_context(1, "rsa");
  check(
      SSL_CTX_use_certificate_chain_file(client_ctx, "test-ca/rsa/client.cert"),
      "client certificate");
  check(SSL_CTX_use_PrivateKey_file(client_ctx, "test-ca/rsa/client.key",
                                    SSL_FILETYPE_PEM),
        "client key");
  SSL_CTX_set_verify(server_ctx,
                     SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
  SSL_CTX_set_session_id_context(server_ctx, (const unsigned char *)"c", 1);
  check(SSL_CTX_set1_client_sigalgs_list(server_ctx, sigalgs), "sigalgs");
  SSL_CTX_set_max_proto_version(client_ctx, version);

  SSL *client = SSL_new(client_ctx), *server = SSL_new(server_ctx);
  if (handshake(client, server)) {
    report(client, server);
  } else {
    printf("  no connection\n");
  }
  SSL_free(client);
  SSL_free(server);
  SSL_CTX_free(client_ctx);
  SSL_CTX_free(server_ctx);
}

static int ticket_key(SSL *ssl, unsigned char *name, unsigned char *iv,
                      EVP_CIPHER_CTX *cipher, EVP_MAC_CTX *mac, int encrypt) {
  static const unsigned char key[32] = {1, 2, 3};
  OSSL_PARAM params[2];
  params[0] = OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST,
                                               (char *)"SHA256", 0);
  params[1] = OSSL_PARAM_construct_end();
  printf("  ticket key callback, encrypt %d, server %d\n", encrypt,
         SSL_is_server(ssl));
  if (!encrypt) {
    return 0;
  }
  memset(name, 'n', 16);
  check(RAND_bytes(iv, 16) == 1, "RAND_bytes");
  check(EVP_EncryptInit_ex(cipher, EVP_aes_256_cbc(), NULL, key, iv), "cipher");
  check(EVP_MAC_init(mac, key, sizeof(key), params), "MAC");
  return 1;
}

static void tickets(int version) {
  printf("tickets, %x\n", version);
  SSL_CTX *client_ctx = new_context(0, "rsa");
  SSL_CTX *server_ctx = new_context(1, "rsa");
  SSL_CTX_set_max_proto_version(client_ctx, version);
  printf("  set %d\n",
         SSL_CTX_set_tlsext_ticket_key_evp_cb(server_ctx, ticket_key));
  SSL *client = SSL_new(client_ctx), *server = SSL_new(server_ctx);
  printf("  connected %d\n", handshake(client, server));
  SSL_free(client);
  SSL_free(server);
  SSL_CTX_free(client_ctx);
  SSL_CTX_free(server_ctx);
}

/* an OCSPResponse which says to try later */
static const unsigned char response[] = {0x30, 0x03, 0x0a, 0x01, 0x03};

static int staple(SSL *ssl, void *arg) {
  int answer = *(int *)arg;
  printf("  server status callback, has certificate %d\n",
         SSL_get_certificate(ssl) != NULL);
  if (answer == SSL_TLSEXT_ERR_OK) {
    unsigned char *copy = OPENSSL_memdup(response, sizeof(response));
    check(SSL_set_tlsext_status_ocsp_resp(ssl, copy, sizeof(response)),
          "response");
  }
  return answer;
}

static int stapled(SSL *ssl, void *arg) {
  const unsigned char *got = NULL;
  long len = SSL_get_tlsext_status_ocsp_resp(ssl, &got);
  printf("  client status callback, %ld bytes, same %d\n", len,
         len == sizeof(response) &&
             memcmp(got, response, sizeof(response)) == 0);
  return *(int *)arg;
}

static void stapling(int server_answer, int client_answer, int version) {
  printf("stapling, server %d, client %d, %x\n", server_answer, client_answer,
         version);
  SSL_CTX *client_ctx = new_context(0, "rsa");
  SSL_CTX *server_ctx = new_context(1, "rsa");
  SSL_CTX_set_max_proto_version(client_ctx, version);
  SSL_CTX_set_tlsext_status_cb(server_ctx, staple);
  SSL_CTX_set_tlsext_status_arg(server_ctx, &server_answer);
  SSL_CTX_set_tlsext_status_cb(client_ctx, stapled);
  SSL_CTX_set_tlsext_status_arg(client_ctx, &client_answer);
  SSL *client = SSL_new(client_ctx), *server = SSL_new(server_ctx);
  printf("  asked %d\n",
         (int)SSL_set_tlsext_status_type(client, TLSEXT_STATUSTYPE_ocsp));
  printf("  connected %d\n", handshake(client, server));
  SSL_free(client);
  SSL_free(server);
  SSL_CTX_free(client_ctx);
  SSL_CTX_free(server_ctx);
}

int main(void) {
  setvbuf(stdout, NULL, _IONBF, 0);
  values();
  lists();
  handshakes();
  static const int versions[] = {TLS1_2_VERSION, TLS1_3_VERSION};
  for (size_t i = 0; i < LEN(versions); i++) {
    client_certificate("rsa_pss_rsae_sha384", versions[i]);
    client_certificate("RSA+SHA256", versions[i]);
    stapling(SSL_TLSEXT_ERR_OK, 1, versions[i]);
    stapling(SSL_TLSEXT_ERR_NOACK, 1, versions[i]);
    stapling(SSL_TLSEXT_ERR_OK, 0, versions[i]);
  }
  // a TLS1.2 ticket is only sent to a client which asks, and ours does not yet
  tickets(TLS1_3_VERSION);
  return 0;
}
