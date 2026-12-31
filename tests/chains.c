/**
 * The default groups that a client asks the callback about, and certificate
 * chains that the callback refuses at the handshake, after the certificates
 * are loaded. The output must be the same with OpenSSL's libssl and with ours.
 */

#include "certs.h"
#include "engine_gaps.h"
#include "security_util.h"

/* The default groups of a client, with the nid and the security bits that the
 * callback is given for each. Each group is printed once, in a fixed order, so
 * the number of questions does not matter. OpenSSL's default list also has
 * FFDHE and SM2 groups, which BlazeSSL does not implement, and does not ask
 * about. */
static const unsigned char known[][2] = {
    {0x00, 0x1d}, {0x00, 0x17}, {0x00, 0x18}, {0x11, 0xec}, {0x11, 0xeb}};
static int seen[sizeof(known) / sizeof(known[0])];
static int seen_bits[sizeof(known) / sizeof(known[0])];
static int seen_nid[sizeof(known) / sizeof(known[0])];

static int group_callback(const SSL *s, const SSL_CTX *ctx, int op, int bits,
                          int nid, void *other, void *ex) {
  if (op == SSL_SECOP_CURVE_SUPPORTED) {
    const unsigned char *p = other;
    for (size_t i = 0; i < sizeof(known) / sizeof(known[0]); i++) {
      if (p[0] == known[i][0] && p[1] == known[i][1]) {
        seen[i] = 1;
        seen_bits[i] = bits;
        seen_nid[i] = nid;
      }
    }
  }
  return default_callback(s, ctx, op, bits, nid, other, ex);
}

static void groups(void) {
  if (engine_lacks("post-quantum")) {
    return;
  }
  SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
  check(ctx != NULL, "groups");
  default_callback = SSL_CTX_get_security_callback(ctx);
  SSL_CTX_set_security_callback(ctx, group_callback);
  SSL *ssl = SSL_new(ctx);
  BIO *client_bio, *server_bio;
  check(BIO_new_bio_pair(&client_bio, 0, &server_bio, 0) == 1, "bio");
  SSL_set_bio(ssl, client_bio, client_bio);
  BIO_free(server_bio);
  SSL_set_connect_state(ssl);
  (void)SSL_do_handshake(ssl);
  ERR_clear_error();
  printf("default groups, client\n");
  for (size_t i = 0; i < sizeof(known) / sizeof(known[0]); i++) {
    if (seen[i]) {
      printf("  group %02x%02x bits %d nid %d\n", known[i][0], known[i][1],
             seen_bits[i], seen_nid[i]);
    }
  }
  SSL_free(ssl);
  SSL_CTX_free(ctx);
}

/* A certificate chain whose refusal is decided after the context is loaded.
 * The chain is the leaf and the CA, added with SSL_CTX_add1_chain_cert, or
 * the CA added with SSL_CTX_add_extra_chain_cert. The callback then refuses
 * `op` on the server, or on the client when the server asks for its
 * certificate. */
static void chain_case(const char *label, int max_version, int extra,
                       int on_server, int op) {
  printf("%s\n", label);
  refuse_op = -5;
  refuse_value = 0;
  asked = 0;
  SSL_CTX *server_ctx = SSL_CTX_new(TLS_server_method());
  SSL_CTX *client_ctx = SSL_CTX_new(TLS_client_method());
  check(server_ctx != NULL && client_ctx != NULL, "chain contexts");
  (void)SSL_CTX_set_max_proto_version(server_ctx, max_version);
  (void)SSL_CTX_set_max_proto_version(client_ctx, max_version);
  check(SSL_CTX_set1_groups_list(server_ctx, "X25519:P-256:P-384") == 1,
        "groups");
  check(SSL_CTX_set1_groups_list(client_ctx, "X25519:P-256:P-384") == 1,
        "groups");
  check(X509_STORE_add_cert(SSL_CTX_get_cert_store(server_ctx), ca) == 1,
        "store");
  check(X509_STORE_add_cert(SSL_CTX_get_cert_store(client_ctx), ca) == 1,
        "store");
  check(SSL_CTX_use_certificate(server_ctx, ec_server.cert) == 1, "server");
  check(SSL_CTX_use_PrivateKey(server_ctx, ec_server.key) == 1, "server key");
  check(SSL_CTX_use_certificate(client_ctx, ec_client.cert) == 1, "client");
  check(SSL_CTX_use_PrivateKey(client_ctx, ec_client.key) == 1, "client key");
  if (extra) {
    /* The context keeps the reference it is given, so a copy is given. */
    check(SSL_CTX_add_extra_chain_cert(server_ctx, X509_dup(ca)) == 1,
          "extra chain");
    check(SSL_CTX_add_extra_chain_cert(client_ctx, X509_dup(ca)) == 1,
          "extra chain");
  } else {
    check(SSL_CTX_add1_chain_cert(server_ctx, ca) == 1, "chain");
    check(SSL_CTX_add1_chain_cert(client_ctx, ca) == 1, "chain");
  }
  client_auth = !on_server;
  if (client_auth) {
    SSL_CTX_set_verify(server_ctx, SSL_VERIFY_PEER, NULL);
  }
  SSL_CTX_set_verify(client_ctx, SSL_VERIFY_PEER, NULL);
  /* The callback is set after the certificates are loaded. */
  SSL_CTX *target = on_server ? server_ctx : client_ctx;
  default_callback = SSL_CTX_get_security_callback(target);
  SSL_CTX_set_security_callback(target, app_callback);
  refuse_op = op;
  refuse_value = -1;
  connect_pair(server_ctx, client_ctx, NULL, NULL, NULL);
  refuse_op = -5;
  client_auth = 0;
  SSL_CTX_free(client_ctx);
  SSL_CTX_free(server_ctx);
}

static void chains(void) {
  client_method = TLS_client_method();
  server_method = TLS_server_method();
  static const int versions[] = {TLS1_2_VERSION, TLS1_3_VERSION};
  static const char *const version_names[] = {"TLS 1.2", "TLS 1.3"};
  static const int ops[] = {SSL_SECOP_CA_KEY, SSL_SECOP_EE_KEY};
  static const char *const op_names[] = {"CA_KEY", "EE_KEY"};
  for (int v = 0; v < 2; v++) {
    for (int extra = 0; extra < 2; extra++) {
      for (int o = 0; o < 2; o++) {
        char label[160];
        snprintf(label, sizeof label, "server chain, %s, %s, %s refused",
                 version_names[v], extra ? "extra" : "add1", op_names[o]);
        chain_case(label, versions[v], extra, 1, ops[o]);
        snprintf(label, sizeof label, "client chain, %s, %s, %s refused",
                 version_names[v], extra ? "extra" : "add1", op_names[o]);
        chain_case(label, versions[v], extra, 0, ops[o]);
      }
    }
  }
}

/* The server's certificate callback loads the certificate, an extra chain
 * certificate, and the security callback, which refuses `refuse_op`. */
static int server_cert_cb(SSL *ssl, void *arg) {
  (void)arg;
  SSL_CTX *ctx = SSL_get_SSL_CTX(ssl);
  check(SSL_use_certificate(ssl, ec_server.cert) == 1, "late server cert");
  check(SSL_use_PrivateKey(ssl, ec_server.key) == 1, "late server key");
  check(SSL_CTX_add_extra_chain_cert(ctx, X509_dup(ca)) == 1, "late extra");
  default_callback = SSL_CTX_get_security_callback(ctx);
  SSL_set_security_callback(ssl, app_callback);
  return 1;
}

/* The client's certificate callback does the same for the client. */
static int client_cert_cb(SSL *ssl, X509 **x509, EVP_PKEY **pkey) {
  SSL_CTX *ctx = SSL_get_SSL_CTX(ssl);
  *x509 = X509_dup(ec_client.cert);
  EVP_PKEY_up_ref(ec_client.key);
  *pkey = ec_client.key;
  check(SSL_CTX_add_extra_chain_cert(ctx, X509_dup(ca)) == 1, "late extra");
  default_callback = SSL_CTX_get_security_callback(ctx);
  SSL_set_security_callback(ssl, app_callback);
  return 1;
}

/* The certificate is loaded and the security callback set inside a callback,
 * so the chain is only known after the callback. */
static void late_case(const char *label, int max_version, int on_server,
                      int op) {
  printf("%s\n", label);
  /* The default groups of OpenSSL 3.5 include the hybrid group, see
   * tests/engine.c. */
  if (max_version == TLS1_3_VERSION && engine_lacks("post-quantum")) {
    return;
  }
  refuse_op = op;
  refuse_value = -1;
  asked = 0;
  client_auth = !on_server;
  SSL_CTX *server_ctx = SSL_CTX_new(TLS_server_method());
  SSL_CTX *client_ctx = SSL_CTX_new(TLS_client_method());
  check(server_ctx != NULL && client_ctx != NULL, "late contexts");
  (void)SSL_CTX_set_max_proto_version(server_ctx, max_version);
  (void)SSL_CTX_set_max_proto_version(client_ctx, max_version);
  check(X509_STORE_add_cert(SSL_CTX_get_cert_store(server_ctx), ca) == 1,
        "store");
  check(X509_STORE_add_cert(SSL_CTX_get_cert_store(client_ctx), ca) == 1,
        "store");
  SSL_CTX_set_verify(client_ctx, SSL_VERIFY_PEER, NULL);
  if (on_server) {
    SSL_CTX_set_cert_cb(server_ctx, server_cert_cb, NULL);
    check(SSL_CTX_use_certificate(client_ctx, ec_client.cert) == 1, "client");
    check(SSL_CTX_use_PrivateKey(client_ctx, ec_client.key) == 1, "client key");
  } else {
    check(SSL_CTX_use_certificate(server_ctx, ec_server.cert) == 1, "server");
    check(SSL_CTX_use_PrivateKey(server_ctx, ec_server.key) == 1, "server key");
    SSL_CTX_set_verify(server_ctx, SSL_VERIFY_PEER, NULL);
    SSL_CTX_set_client_cert_cb(client_ctx, client_cert_cb);
  }
  connect_pair(server_ctx, client_ctx, NULL, NULL, NULL);
  client_auth = 0;
  refuse_op = -5;
  SSL_CTX_free(client_ctx);
  SSL_CTX_free(server_ctx);
}

static void late_cases(void) {
  client_method = TLS_client_method();
  server_method = TLS_server_method();
  static const int versions[] = {TLS1_2_VERSION, TLS1_3_VERSION};
  static const char *const version_names[] = {"TLS 1.2", "TLS 1.3"};
  for (int v = 0; v < 2; v++) {
    char label[160];
    snprintf(label, sizeof label,
             "server loads in callback, %s, CA_KEY refused", version_names[v]);
    late_case(label, versions[v], 1, SSL_SECOP_CA_KEY);
    snprintf(label, sizeof label,
             "server loads in callback, %s, EE_KEY refused", version_names[v]);
    late_case(label, versions[v], 1, SSL_SECOP_EE_KEY);
    snprintf(label, sizeof label,
             "client loads in callback, %s, CA_KEY refused", version_names[v]);
    late_case(label, versions[v], 0, SSL_SECOP_CA_KEY);
    snprintf(label, sizeof label,
             "client loads in callback, %s, EE_KEY refused", version_names[v]);
    late_case(label, versions[v], 0, SSL_SECOP_EE_KEY);
  }
}

int main(void) {
  /* Unbuffered, so that the output before a crash is kept. */
  setvbuf(stdout, NULL, _IONBF, 0);
  ca_key = EVP_EC_gen("P-256");
  ca = make_cert("test CA", ca_key, NULL, ca_key, 1);
  ec_server.key = EVP_EC_gen("P-256");
  ec_server.cert = make_cert("server", ec_server.key, ca, ca_key, 3);
  ec_client.key = EVP_EC_gen("P-256");
  ec_client.cert = make_cert("client", ec_client.key, ca, ca_key, 3);
  groups();
  chains();
  late_cases();
  return 0;
}
