#ifndef SECURITY_UTIL_H
#define SECURITY_UTIL_H

/* Each program uses some of these helpers and not all. */
#pragma GCC diagnostic ignored "-Wunused-function"

/**
 * The security callback: the default answers that the getter gives, the answers
 * of an application callback in real handshakes, the errors of the security
 * settings that load certificates, tickets, and SSL_sendfile. The output must
 * be the same with OpenSSL's libssl and with ours.
 */

#include "certs.h"

#include <string.h>

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/opensslv.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

/* The fixed-version methods are deprecated in OpenSSL 3, and the cases use
 * them. */
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"

typedef int (*sec_callback)(const SSL *, const SSL_CTX *, int, int, int, void *,
                            void *);

static X509 *ca;
static EVP_PKEY *ca_key;
static struct identity ec_server, ec_client;

/* What the application callback refuses: the operation, and the value that
 * the item must have. -1 refuses every item of the operation, and -2 refuses
 * both TLS 1.2 and TLS 1.3 for SSL_SECOP_VERSION. */
static int refuse_op;
static long refuse_value;
/* 1 lets the application callback allow everything. */
static int allow_all;
static sec_callback default_callback;
static int asked;
static int marker;

/* Which side has the application callback: 0 both, 1 the server, 2 the client.
 */
static int side;
/* Whether the server asks for a client certificate. */
static int client_auth;
/* The methods, and a maximum version set on the client SSL object (0 for none).
 */
static const SSL_METHOD *client_method = NULL;
static const SSL_METHOD *server_method = NULL;
static int client_max;
/* Whether a failed connection prints the error queue. */
static int show_errors = 1;
/* Whether the server's error is printed. It is not, when the client fails
 * before its first message, which OpenSSL reports on the server and BlazeSSL
 * does not. */
static int show_server_error = 1;

static int item_value(int op, const void *other) {
  if (other == NULL) {
    return -1;
  }
  if (op == SSL_SECOP_CIPHER_SUPPORTED || op == SSL_SECOP_CIPHER_SHARED ||
      op == SSL_SECOP_CIPHER_CHECK) {
    return (int)SSL_CIPHER_get_protocol_id((const SSL_CIPHER *)other);
  }
  const unsigned char *p = other;
  return (p[0] << 8) | p[1];
}

static int refused_by_app(int op, int nid, void *other) {
  if (op != refuse_op) {
    return 0;
  }
  if (refuse_value == -1) {
    return 1;
  }
  if (op == SSL_SECOP_VERSION) {
    if (refuse_value == -2) {
      return nid == TLS1_2_VERSION || nid == TLS1_3_VERSION;
    }
    return nid == refuse_value;
  }
  return item_value(op, other) == refuse_value;
}

static int app_callback(const SSL *s, const SSL_CTX *ctx, int op, int bits,
                        int nid, void *other, void *ex) {
  asked += ex == &marker;
  if (allow_all) {
    return 1;
  }
  if (refused_by_app(op, nid, other)) {
    return 0;
  }
  return default_callback(s, ctx, op, bits, nid, other, ex);
}

static void print_error(const char *who) {
  unsigned long err = ERR_peek_last_error();
  if (err != 0) {
    printf("  %s error: lib %d, reason %d\n", who, ERR_GET_LIB(err),
           ERR_GET_REASON(err));
  }
  ERR_clear_error();
}

/* Prints the default answers for a level, the way an application would ask. */
static void print_defaults(SSL_CTX *ctx, SSL *ssl, int level) {
  SSL_CTX_set_security_level(ctx, level);
  sec_callback cb = SSL_CTX_get_security_callback(ctx);
  printf("level %d, callback %d\n", level, cb != NULL);
  static const int ee_bits[] = {79, 80, 111, 112, 127, 128, 256};
  for (size_t i = 0; i < sizeof(ee_bits) / sizeof(ee_bits[0]); i++) {
    printf("  EE key %d bits: %d\n", ee_bits[i],
           cb(NULL, ctx, SSL_SECOP_EE_KEY, ee_bits[i], 0, NULL, NULL));
    printf("  CA key %d bits: %d\n", ee_bits[i],
           cb(NULL, ctx, SSL_SECOP_CA_KEY, ee_bits[i], 0, NULL, NULL));
  }
  printf("  DH 79 bits: %d, 80 bits: %d\n",
         cb(NULL, ctx, SSL_SECOP_TMP_DH, 79, 0, NULL, NULL),
         cb(NULL, ctx, SSL_SECOP_TMP_DH, 80, 0, NULL, NULL));
  printf("  compression: %d, ticket: %d\n",
         cb(NULL, ctx, SSL_SECOP_COMPRESSION, 0, 0, NULL, NULL),
         cb(NULL, ctx, SSL_SECOP_TICKET, 0, 0, NULL, NULL));
  /* OpenSSL 3.0 dereferences the SSL for a version, so only the SSL is asked.
   */
  static const int versions[] = {0x0301, 0x0302, 0x0303, 0x0304};
  for (size_t i = 0; i < sizeof(versions) / sizeof(versions[0]); i++) {
    printf("  version %x with ssl: %d\n", versions[i],
           cb(ssl, NULL, SSL_SECOP_VERSION, 0, versions[i], NULL, NULL));
  }
  /* The AEAD suites with forward secrecy, which both libraries have. */
  STACK_OF(SSL_CIPHER) *ciphers = SSL_CTX_get_ciphers(ctx);
  int n = sk_SSL_CIPHER_num(ciphers);
  for (int i = 0; i < n; i++) {
    const SSL_CIPHER *c = sk_SSL_CIPHER_value(ciphers, i);
    const char *name = SSL_CIPHER_get_name(c);
    int aead = strstr(name, "GCM") != NULL || strstr(name, "CHACHA") != NULL;
    if (!aead ||
        (strncmp(name, "ECDHE-", 6) != 0 && strncmp(name, "TLS_", 4) != 0)) {
      continue;
    }
    int bits = SSL_CIPHER_get_bits(c, NULL);
    printf("  cipher %s %d: %d\n", name, bits,
           cb(NULL, ctx, SSL_SECOP_CIPHER_SHARED, bits, 0, (void *)c, NULL));
  }
  static const int curve_bits[] = {112, 128, 192, 256};
  for (size_t i = 0; i < sizeof(curve_bits) / sizeof(curve_bits[0]); i++) {
    unsigned char group[2] = {0x00, 0x1d};
    printf(
        "  curve %d bits: %d\n", curve_bits[i],
        cb(NULL, ctx, SSL_SECOP_CURVE_SHARED, curve_bits[i], 0, group, NULL));
  }
  unsigned char sigalg[2] = {0x04, 0x03};
  printf("  sigalg ecdsa_secp256r1_sha256 128 bits: %d\n",
         cb(NULL, ctx, SSL_SECOP_SIGALG_SHARED, 128, NID_sha256, sigalg, NULL));
  printf("  sigalg 64 bits: %d\n",
         cb(NULL, ctx, SSL_SECOP_SIGALG_SHARED, 64, NID_sha1, sigalg, NULL));
  /* The digest of a certificate signature: SHA-1 is 80 bits, SHA-256 is 128. */
  printf("  digest sha1 80 bits: %d, sha256 128 bits: %d\n",
         cb(NULL, ctx, SSL_SECOP_CA_MD, 80, NID_sha1, NULL, NULL),
         cb(NULL, ctx, SSL_SECOP_CA_MD, 128, NID_sha256, NULL, NULL));
}

/* Both sides get their contexts, with the callback on the sides that `side`
 * names, and the groups, the level and the versions of this case. */
static void make_contexts(SSL_CTX **server_ctx, SSL_CTX **client_ctx, int op,
                          int max_version, int level) {
  *server_ctx = SSL_CTX_new(server_method);
  *client_ctx = SSL_CTX_new(client_method);
  check(*server_ctx != NULL && *client_ctx != NULL, "contexts");
  if (max_version != 0) {
    (void)SSL_CTX_set_max_proto_version(*server_ctx, max_version);
    (void)SSL_CTX_set_max_proto_version(*client_ctx, max_version);
  }
  /* The default groups differ with the version of OpenSSL, so these are set. */
  check(SSL_CTX_set1_groups_list(*server_ctx, "X25519:P-256:P-384") == 1,
        "groups");
  check(SSL_CTX_set1_groups_list(*client_ctx, "X25519:P-256:P-384") == 1,
        "groups");
  SSL_CTX_set_security_level(*server_ctx, level);
  SSL_CTX_set_security_level(*client_ctx, level);
  default_callback = SSL_CTX_get_security_callback(*server_ctx);
  (void)op;
  if (side != 2) {
    SSL_CTX_set_security_callback(*server_ctx, app_callback);
    SSL_CTX_set0_security_ex_data(*server_ctx, &marker);
  }
  if (side != 1) {
    SSL_CTX_set_security_callback(*client_ctx, app_callback);
    SSL_CTX_set0_security_ex_data(*client_ctx, &marker);
  }
  check(X509_STORE_add_cert(SSL_CTX_get_cert_store(*server_ctx), ca) == 1,
        "store");
  check(X509_STORE_add_cert(SSL_CTX_get_cert_store(*client_ctx), ca) == 1,
        "store");
  if (client_auth) {
    SSL_CTX_set_verify(*server_ctx, SSL_VERIFY_PEER, NULL);
  }
  SSL_CTX_set_verify(*client_ctx, SSL_VERIFY_PEER, NULL);
}

/* Runs one connection between the contexts, and returns the session of the
 * client when `session_out` is not NULL. `resume` is a session of an earlier
 * connection, or NULL. */
static void connect_pair(SSL_CTX *server_ctx, SSL_CTX *client_ctx,
                         SSL_SESSION *resume, SSL_SESSION **session_out,
                         int *reused_out) {
  SSL *server = SSL_new(server_ctx);
  SSL *client = SSL_new(client_ctx);
  check(server != NULL && client != NULL, "connections");
  if (client_max != 0) {
    (void)SSL_set_max_proto_version(client, client_max);
  }
  if (resume != NULL) {
    check(SSL_set_session(client, resume) == 1, "resume");
  }
  BIO *client_bio, *server_bio;
  check(BIO_new_bio_pair(&client_bio, 0, &server_bio, 0) == 1, "bio");
  SSL_set_bio(client, client_bio, client_bio);
  SSL_set_bio(server, server_bio, server_bio);
  SSL_set_connect_state(client);
  SSL_set_accept_state(server);
  ERR_clear_error();
  int client_ok = 0, server_ok = 0;
  /* Each side's error is taken right after its own call, because the other
   * side's call may clear the queue. */
  unsigned long client_err = 0, server_err = 0;
  for (int i = 0; i < 10; i++) {
    if (!client_ok) {
      ERR_clear_error();
      client_ok = SSL_do_handshake(client) == 1;
      if (!client_ok && client_err == 0) {
        client_err = ERR_peek_last_error();
      }
    }
    if (!server_ok) {
      ERR_clear_error();
      server_ok = SSL_do_handshake(server) == 1;
      if (!server_ok && server_err == 0) {
        server_err = ERR_peek_last_error();
      }
    }
  }
  printf("  handshake: client %d, server %d\n", client_ok, server_ok);
  /* A client certificate that is refused inside client_cert_cb leaves an error
   * on OpenSSL's queue, although the handshake goes on without it.
   * SSL_get_error then reports a failure. BlazeSSL does not keep it. */
  if (show_errors && client_err != 0 && !client_ok) {
    printf("  client error: lib %d, reason %d\n", ERR_GET_LIB(client_err),
           ERR_GET_REASON(client_err));
  }
  if (show_errors && show_server_error && server_err != 0) {
    printf("  server error: lib %d, reason %d\n", ERR_GET_LIB(server_err),
           ERR_GET_REASON(server_err));
  }
  if (client_ok && server_ok) {
    printf("  version %s, cipher %s, group %ld\n", SSL_get_version(client),
           SSL_CIPHER_get_name(SSL_get_current_cipher(client)),
           (long)SSL_get_negotiated_group(client));
    /* The client takes the session ticket on its next read. */
    char byte;
    (void)SSL_read(client, &byte, 1);
  }
  ERR_clear_error();
  if (reused_out != NULL) {
    *reused_out = SSL_session_reused(client);
  }
  if (session_out != NULL) {
    *session_out = SSL_get1_session(client);
  }
  SSL_free(client);
  SSL_free(server);
}

/* Makes one connection where both sides ask the callback, which refuses `op`
 * for `value`, and where the server has `level`. */
static void handshake_with(const char *label, int op, long value,
                           int max_version, int level, X509 *server_cert,
                           EVP_PKEY *server_key) {
  printf("%s\n", label);
  refuse_op = op;
  refuse_value = value;
  asked = 0;
  SSL_CTX *server_ctx, *client_ctx;
  make_contexts(&server_ctx, &client_ctx, op, max_version, level);
  if (SSL_CTX_use_certificate(server_ctx, server_cert) != 1 ||
      SSL_CTX_use_PrivateKey(server_ctx, server_key) != 1) {
    printf("  server identity refused\n");
    print_error("load");
  } else {
    check(SSL_CTX_use_certificate(client_ctx, ec_client.cert) == 1, "client");
    check(SSL_CTX_use_PrivateKey(client_ctx, ec_client.key) == 1, "client key");
    connect_pair(server_ctx, client_ctx, NULL, NULL, NULL);
    printf("  callback asked: %d, ex data kept: %d\n", asked > 0,
           SSL_CTX_get0_security_ex_data(server_ctx) == &marker);
  }
  SSL_CTX_free(client_ctx);
  SSL_CTX_free(server_ctx);
}

#endif
