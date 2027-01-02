#include "certs.h"
#include "engine_gaps.h"
#include "security_util.h"
#include <openssl/x509v3.h>

static void defaults(void) {
  SSL_CTX *ctx = SSL_CTX_new(TLS_method());
  SSL *ssl = SSL_new(ctx);
  check(ctx != NULL && ssl != NULL, "defaults");
  printf("ctx getter %d, ssl getter %d, ex data %d\n",
         SSL_CTX_get_security_callback(ctx) != NULL,
         SSL_get_security_callback(ssl) != NULL,
         SSL_CTX_get0_security_ex_data(ctx) == NULL);
  for (int level = 0; level <= 5; level++) {
    print_defaults(ctx, ssl, level);
  }
  SSL_free(ssl);
  SSL_CTX_free(ctx);
}

/* A session is resumed, with the tickets refused on the second connection. */
static void resumed(const char *label, int max_version) {
  printf("%s\n", label);
  refuse_op = -5;
  refuse_value = 0;
  SSL_CTX *server_ctx, *client_ctx;
  make_contexts(&server_ctx, &client_ctx, -5, max_version, 2);
  SSL_CTX_use_certificate(server_ctx, ec_server.cert);
  SSL_CTX_use_PrivateKey(server_ctx, ec_server.key);
  check(SSL_CTX_use_certificate(client_ctx, ec_client.cert) == 1, "client");
  check(SSL_CTX_use_PrivateKey(client_ctx, ec_client.key) == 1, "client key");
  SSL_SESSION *first = NULL;
  connect_pair(server_ctx, client_ctx, NULL, &first, NULL);
  refuse_op = SSL_SECOP_TICKET;
  refuse_value = -1;
  printf("  second, tickets refused:\n");
  int reused = 0;
  connect_pair(server_ctx, client_ctx, first, NULL, &reused);
  printf("  reused: %d\n", reused);
  if (first != NULL) {
    SSL_SESSION_free(first);
  }
  SSL_CTX_free(client_ctx);
  SSL_CTX_free(server_ctx);
}

static void refusals(void) {
  client_method = TLS_client_method();
  server_method = TLS_server_method();
  handshake_with("no refusals, TLS 1.3", -5, 0, TLS1_3_VERSION, 2,
                 ec_server.cert, ec_server.key);
  handshake_with("TLS 1.3 refused, both sides", SSL_SECOP_VERSION,
                 TLS1_3_VERSION, TLS1_3_VERSION, 2, ec_server.cert,
                 ec_server.key);
  handshake_with("TLS 1.3 refused, TLS_method, no maximum", SSL_SECOP_VERSION,
                 TLS1_3_VERSION, 0, 2, ec_server.cert, ec_server.key);
  handshake_with("TLS 1.2 refused only", SSL_SECOP_VERSION, TLS1_2_VERSION, 0,
                 2, ec_server.cert, ec_server.key);
  handshake_with("TLS 1.2 and TLS 1.3 refused", SSL_SECOP_VERSION, -2, 0, 2,
                 ec_server.cert, ec_server.key);
#if OPENSSL_VERSION_NUMBER < 0x40000000L && !defined(OPENSSL_NO_DEPRECATED_3_0)
  client_method = TLSv1_2_client_method();
  server_method = TLSv1_2_server_method();
  handshake_with("TLS 1.2 refused, TLSv1_2_method", SSL_SECOP_VERSION,
                 TLS1_2_VERSION, 0, 2, ec_server.cert, ec_server.key);
  client_method = TLS_client_method();
  server_method = TLS_server_method();
#endif
  client_max = TLS1_2_VERSION;
  handshake_with("TLS 1.3 refused, client maximum 1.2", SSL_SECOP_VERSION,
                 TLS1_3_VERSION, 0, 2, ec_server.cert, ec_server.key);
  handshake_with("TLS 1.2 refused, client maximum 1.2", SSL_SECOP_VERSION,
                 TLS1_2_VERSION, 0, 2, ec_server.cert, ec_server.key);
  client_max = 0;
  handshake_with("TLS 1.3 suites refused", SSL_SECOP_CIPHER_SHARED, -1, 0, 2,
                 ec_server.cert, ec_server.key);
  handshake_with("AES-128 GCM suite refused", SSL_SECOP_CIPHER_SHARED, 0x1301,
                 0, 2, ec_server.cert, ec_server.key);
  /* OpenSSL's error reason for this is not known yet, so only the status is
   * compared. */
  handshake_with("every cipher refused as supported",
                 SSL_SECOP_CIPHER_SUPPORTED, -1, TLS1_2_VERSION, 2,
                 ec_server.cert, ec_server.key);
  handshake_with("X25519 refused as supported", SSL_SECOP_CURVE_SUPPORTED,
                 0x001d, 0, 2, ec_server.cert, ec_server.key);
  handshake_with("every group refused as shared", SSL_SECOP_CURVE_SHARED, -1, 0,
                 2, ec_server.cert, ec_server.key);
  handshake_with("ECDSA P-256 signature refused", SSL_SECOP_SIGALG_SUPPORTED,
                 0x0403, 0, 2, ec_server.cert, ec_server.key);
  handshake_with("ECDSA P-256 signature refused by check",
                 SSL_SECOP_SIGALG_CHECK, 0x0403, 0, 2, ec_server.cert,
                 ec_server.key);
  /* The reason for this is not known yet, so only the status is compared. */
  handshake_with("every signature refused for the mask, TLS 1.2",
                 SSL_SECOP_SIGALG_MASK, -1, TLS1_2_VERSION, 2, ec_server.cert,
                 ec_server.key);
  handshake_with("every signature refused for the mask, TLS 1.3",
                 SSL_SECOP_SIGALG_MASK, -1, TLS1_3_VERSION, 2, ec_server.cert,
                 ec_server.key);
  handshake_with("level 3 with TLS 1.2", -5, 0, TLS1_2_VERSION, 3,
                 ec_server.cert, ec_server.key);
  /* The server alone refuses the shared group and the shared signature. */
  side = 1;
  handshake_with("server refuses X25519 as shared", SSL_SECOP_CURVE_SHARED,
                 0x001d, 0, 2, ec_server.cert, ec_server.key);
  handshake_with("server refuses ECDSA P-256 as shared",
                 SSL_SECOP_SIGALG_SHARED, 0x0403, 0, 2, ec_server.cert,
                 ec_server.key);
  side = 0;
  /* The client alone refuses its ECDSA signature, which it uses for its own
   * certificate. */
  client_auth = 1;
  side = 2;
  handshake_with("client refuses ECDSA P-256 signature",
                 SSL_SECOP_SIGALG_SUPPORTED, 0x0403, 0, 2, ec_server.cert,
                 ec_server.key);
  side = 0;
  client_auth = 0;
  refuse_op = -5;
  resumed("resumed with tickets refused, TLS 1.2", TLS1_2_VERSION);
  resumed("resumed with tickets refused, TLS 1.3", TLS1_3_VERSION);
}

/* An RSA certificate of 2048 bits is 112 bits strong, which level 3 refuses,
 * and one of 1024 bits is 80 bits, which level 2 refuses. */
static void key_sizes(void) {
  client_method = TLS_client_method();
  server_method = TLS_server_method();
  EVP_PKEY *rsa = EVP_RSA_gen(2048);
  check(rsa != NULL, "rsa key");
  X509 *rsa_cert = make_cert("rsa", rsa, ca, ca_key, 3);
  handshake_with("RSA 2048 at level 2", -5, 0, TLS1_3_VERSION, 2, rsa_cert,
                 rsa);
  handshake_with("RSA 2048 at level 3", -5, 0, TLS1_3_VERSION, 3, rsa_cert,
                 rsa);
  X509_free(rsa_cert);
  EVP_PKEY_free(rsa);
}

/* A callback that allows everything lets a weak key or digest in. */
static void permissive(void) {
  SSL_CTX *ctx = SSL_CTX_new(TLS_method());
  check(ctx != NULL, "permissive");
  default_callback = SSL_CTX_get_security_callback(ctx);
  SSL_CTX_set_security_callback(ctx, app_callback);
  EVP_PKEY *weak = EVP_RSA_gen(1024);
  X509 *weak_cert = make_cert("weak", weak, ca, ca_key, 3);
  allow_all = 0;
  printf("RSA 1024 at level 2, default: %d\n",
         SSL_CTX_use_certificate(ctx, weak_cert));
  print_error("load");
  allow_all = 1;
  printf("RSA 1024 at level 2, allowed: %d\n",
         SSL_CTX_use_certificate(ctx, weak_cert));
  print_error("load");
  X509_free(weak_cert);
  EVP_PKEY_free(weak);
  /* A certificate signed with SHA-1 is refused from OpenSSL 3.0 to 3.4 at
   * level 2. OpenSSL 3.5 does not ask about the digest. */
  EVP_PKEY *sha1_key = EVP_EC_gen("P-256");
  X509 *sha1_cert = make_cert("sha1", sha1_key, ca, ca_key, 3);
  check(X509_sign(sha1_cert, ca_key, EVP_sha1()) > 0, "sign sha1");
  allow_all = 0;
  printf("SHA-1 certificate, default: %d\n",
         SSL_CTX_use_certificate(ctx, sha1_cert));
  print_error("load");
  allow_all = 1;
  printf("SHA-1 certificate, allowed: %d\n",
         SSL_CTX_use_certificate(ctx, sha1_cert));
  print_error("load");
  X509_free(sha1_cert);
  EVP_PKEY_free(sha1_key);
  allow_all = 0;
  /* The same for a CA certificate of a chain. The signature of a self-signed
   * certificate is not checked. */
  for (int self_signed = 0; self_signed <= 1; self_signed++) {
    EVP_PKEY *key = EVP_EC_gen("P-256");
    EVP_PKEY *signer = self_signed ? key : ca_key;
    X509 *cert = make_cert("sha1 ca", key, self_signed ? NULL : ca, signer, 3);
    X509_EXTENSION *ext = X509V3_EXT_conf_nid(NULL, NULL, NID_basic_constraints,
                                              "critical,CA:TRUE");
    check(ext != NULL && X509_add_ext(cert, ext, -1) == 1, "CA extension");
    X509_EXTENSION_free(ext);
    check(X509_sign(cert, signer, EVP_sha1()) > 0, "sign sha1 ca");
    printf("SHA-1 CA certificate, self-signed %d: %ld\n", self_signed,
           SSL_CTX_add1_chain_cert(ctx, cert));
    print_error("add");
    X509_free(cert);
    EVP_PKEY_free(key);
  }
  SSL_CTX_free(ctx);
}

/* The ciphers that the callback does not allow are not listed. */
static void supported(void) {
  SSL_CTX *ctx = SSL_CTX_new(TLS_method());
  check(ctx != NULL, "supported");
  default_callback = SSL_CTX_get_security_callback(ctx);
  refuse_op = SSL_SECOP_CIPHER_SUPPORTED;
  refuse_value = 0xc02b;
  SSL_CTX_set_security_callback(ctx, app_callback);
  SSL *ssl = SSL_new(ctx);
  STACK_OF(SSL_CIPHER) *listed = SSL_get1_supported_ciphers(ssl);
  int refused_listed = 0, tls13_listed = 0;
  for (int i = 0; listed != NULL && i < sk_SSL_CIPHER_num(listed); i++) {
    const char *name = SSL_CIPHER_get_name(sk_SSL_CIPHER_value(listed, i));
    refused_listed += strcmp(name, "ECDHE-ECDSA-AES128-GCM-SHA256") == 0;
    tls13_listed += strcmp(name, "TLS_AES_256_GCM_SHA384") == 0;
  }
  printf("supported: refused listed %d, TLS 1.3 listed %d\n", refused_listed,
         tls13_listed);
  sk_SSL_CIPHER_free(listed);
  SSL_free(ssl);
  SSL_CTX_free(ctx);
  refuse_op = -5;
}

static void sendfile(void) {
  SSL_CTX *ctx = SSL_CTX_new(TLS_method());
  SSL *ssl = SSL_new(ctx);
  check(ctx != NULL && ssl != NULL, "sendfile");
  /* No role yet: OpenSSL has no handshake function, so it says "uninitialized".
   */
  printf("no role: %zd\n", SSL_sendfile(ssl, 0, 0, 10, 0));
  print_error("sendfile");
  SSL_set_connect_state(ssl);
  printf("role set: %zd\n", SSL_sendfile(ssl, 0, 0, 10, 0));
  print_error("sendfile");
  SSL_free(ssl);
  SSL_CTX_free(ctx);
}

/* The server asks about the groups in `client_groups`, with X25519 refused as
 * shared, and the client offers `client_groups`. */
static void group_case(const char *label, const char *client_groups,
                       int max_version) {
  printf("%s\n", label);
  refuse_op = SSL_SECOP_CURVE_SHARED;
  refuse_value = 0x001d;
  asked = 0;
  side = 1;
  SSL_CTX *server_ctx, *client_ctx;
  make_contexts(&server_ctx, &client_ctx, SSL_SECOP_CURVE_SHARED, max_version,
                2);
  check(SSL_CTX_set1_groups_list(client_ctx, client_groups) == 1, "groups");
  check(SSL_CTX_use_certificate(server_ctx, ec_server.cert) == 1, "server");
  check(SSL_CTX_use_PrivateKey(server_ctx, ec_server.key) == 1, "server key");
  check(SSL_CTX_use_certificate(client_ctx, ec_client.cert) == 1, "client");
  check(SSL_CTX_use_PrivateKey(client_ctx, ec_client.key) == 1, "client key");
  connect_pair(server_ctx, client_ctx, NULL, NULL, NULL);
  side = 0;
  SSL_CTX_free(client_ctx);
  SSL_CTX_free(server_ctx);
}

/* A context is switched with SSL_set_SSL_CTX: the callback and the level come
 * with the new context, as OpenSSL copies them. */
static void set_ctx_case(void) {
  printf("SSL_set_SSL_CTX\n");
  client_method = TLS_client_method();
  server_method = TLS_server_method();
  SSL_CTX *first = SSL_CTX_new(TLS_method());
  SSL_CTX *second = SSL_CTX_new(TLS_method());
  check(first != NULL && second != NULL, "set ctx");
  SSL_CTX_set_security_level(first, 2);
  SSL_CTX_set_security_level(second, 4);
  default_callback = SSL_CTX_get_security_callback(second);
  SSL_CTX_set_security_callback(second, app_callback);
  SSL *ssl = SSL_new(first);
  printf("before: level %d, callback %d\n", SSL_get_security_level(ssl),
         SSL_get_security_callback(ssl) != NULL);
  SSL_set_SSL_CTX(ssl, second);
  printf("after: level %d, callback %d\n", SSL_get_security_level(ssl),
         SSL_get_security_callback(ssl) != NULL);
  EVP_PKEY *rsa = EVP_RSA_gen(2048);
  X509 *rsa_cert = make_cert("rsa", rsa, ca, ca_key, 3);
  printf("RSA 2048 after the switch: %d\n", SSL_use_certificate(ssl, rsa_cert));
  print_error("use");
  X509_free(rsa_cert);
  EVP_PKEY_free(rsa);
  SSL_free(ssl);
  SSL_CTX_free(first);
  SSL_CTX_free(second);
}

static SSL_CTX *switch_to;

static int switching_name_cb(SSL *ssl, int *alert, void *arg) {
  (void)alert;
  (void)arg;
  SSL_set_SSL_CTX(ssl, switch_to);
  return SSL_TLSEXT_ERR_OK;
}

/* The server name callback switches from a context with `first_level` to one
 * with `second_level`, whose callback refuses `op` unless it is 0. The client
 * shows an RSA certificate of 2048 bits, which level 3 refuses, if `rsa`. */
static void name_switch_case(const char *label, int max_version,
                             int first_level, int second_level, int op,
                             int rsa) {
  printf("%s, %s\n", label,
         max_version == TLS1_2_VERSION ? "TLS 1.2" : "TLS 1.3");
  /* These use the default groups, which OpenSSL 3.5 has with the hybrid group,
   * see tests/engine.c. */
  if (max_version == TLS1_3_VERSION && engine_lacks("post-quantum")) {
    return;
  }
  SSL_CTX *first = SSL_CTX_new(TLS_server_method());
  SSL_CTX *second = SSL_CTX_new(TLS_server_method());
  SSL_CTX *client_ctx = SSL_CTX_new(TLS_client_method());
  check(first != NULL && second != NULL && client_ctx != NULL, "switch");
  SSL_CTX *all[] = {first, second, client_ctx};
  for (int i = 0; i < 3; i++) {
    (void)SSL_CTX_set_max_proto_version(all[i], max_version);
    check(X509_STORE_add_cert(SSL_CTX_get_cert_store(all[i]), ca) == 1,
          "store");
    if (i < 2) {
      check(SSL_CTX_use_certificate(all[i], ec_server.cert) == 1, "cert");
      check(SSL_CTX_use_PrivateKey(all[i], ec_server.key) == 1, "key");
    }
  }
  EVP_PKEY *key = NULL;
  X509 *cert = NULL;
  if (rsa) {
    key = EVP_RSA_gen(2048);
    cert = make_cert("client", key, ca, ca_key, 4);
    check(SSL_CTX_use_certificate(client_ctx, cert) == 1, "client cert");
    check(SSL_CTX_use_PrivateKey(client_ctx, key) == 1, "client key");
    SSL_CTX_set_verify(first, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT,
                       NULL);
  }
  SSL_CTX_set_verify(client_ctx, SSL_VERIFY_PEER, NULL);
  SSL_CTX_set_security_level(first, first_level);
  SSL_CTX_set_security_level(second, second_level);
  refuse_op = op;
  refuse_value = -1;
  if (op != 0) {
    default_callback = SSL_CTX_get_security_callback(second);
    SSL_CTX_set_security_callback(second, app_callback);
  }
  switch_to = second;
  SSL_CTX_set_tlsext_servername_callback(first, switching_name_cb);
  /* From level 4, TLS 1.2 fails for another reason: see level_case. */
  show_errors = max_version == TLS1_3_VERSION || second_level < 4;
  connect_pair(first, client_ctx, NULL, NULL, NULL);
  show_errors = 1;
  refuse_op = -5;
  X509_free(cert);
  EVP_PKEY_free(key);
  for (int i = 0; i < 3; i++) {
    SSL_CTX_free(all[i]);
  }
}

static void name_switch_cases(void) {
  static const int versions[] = {TLS1_2_VERSION, TLS1_3_VERSION};
  for (int v = 0; v < 2; v++) {
    int version = versions[v];
    name_switch_case("name switch, same level", version, 2, 2, 0, 0);
    name_switch_case("name switch to level 4", version, 2, 4, 0, 0);
    /* OpenSSL 3.0 refuses the client's key share at level 4 before the switch,
     * and then asks for the same one again, which its client refuses. */
    if (version == TLS1_2_VERSION || OpenSSL_version_num() >= 0x30200000UL) {
      name_switch_case("name switch from level 4", version, 4, 2, 0, 0);
    }
    name_switch_case("name switch to a refusing callback", version, 2, 2,
                     SSL_SECOP_EE_KEY, 0);
    name_switch_case("name switch, RSA client, level 2", version, 2, 2, 0, 1);
    name_switch_case("name switch, RSA client, to level 3", version, 2, 3, 0,
                     1);
    name_switch_case("name switch, RSA client, from level 3", version, 3, 2, 0,
                     1);
  }
}

/* Both sides at their levels, with certificates of P-384 signed with SHA-384,
 * which are good for level 4, or of P-256, which are not. The certificates are
 * loaded before the level is set. */
static void level_case(int max_version, int client_level, int server_level,
                       int strong, const char *groups) {
  printf("client level %d, server level %d, %s, groups %s, %s\n", client_level,
         server_level, strong ? "P-384" : "P-256", groups ? groups : "default",
         max_version == TLS1_2_VERSION ? "TLS 1.2" : "TLS 1.3");
  const char *curve = strong ? "P-384" : "P-256";
  EVP_PKEY *root_key = EVP_EC_gen(curve), *key = EVP_EC_gen(curve);
  X509 *root = make_cert("level CA", root_key, NULL, root_key, 1);
  X509 *cert = make_cert("level server", key, root, root_key, 2);
  if (strong) {
    check(X509_sign(root, root_key, EVP_sha384()) > 0, "sign root");
    check(X509_sign(cert, root_key, EVP_sha384()) > 0, "sign server");
  }
  SSL_CTX *server_ctx = SSL_CTX_new(TLS_server_method());
  SSL_CTX *client_ctx = SSL_CTX_new(TLS_client_method());
  check(server_ctx != NULL && client_ctx != NULL, "level contexts");
  (void)SSL_CTX_set_max_proto_version(server_ctx, max_version);
  (void)SSL_CTX_set_max_proto_version(client_ctx, max_version);
  check(SSL_CTX_use_certificate(server_ctx, cert) == 1, "cert");
  check(SSL_CTX_use_PrivateKey(server_ctx, key) == 1, "key");
  check(X509_STORE_add_cert(SSL_CTX_get_cert_store(client_ctx), root) == 1,
        "store");
  SSL_CTX_set_verify(client_ctx, SSL_VERIFY_PEER, NULL);
  if (groups != NULL) {
    check(SSL_CTX_set1_groups_list(client_ctx, groups) == 1, "client groups");
    check(SSL_CTX_set1_groups_list(server_ctx, groups) == 1, "server groups");
  }
  SSL_CTX_set_security_level(client_ctx, client_level);
  SSL_CTX_set_security_level(server_ctx, server_level);
  /* In TLS 1.2, OpenSSL finds no shared cipher when the group or the
   * certificate is too weak. BlazeSSL fails earlier, and names the group or the
   * key. */
  show_errors =
      max_version == TLS1_3_VERSION || (client_level < 4 && server_level < 4);
  connect_pair(server_ctx, client_ctx, NULL, NULL, NULL);
  show_errors = 1;
  SSL_CTX_free(client_ctx);
  SSL_CTX_free(server_ctx);
  X509_free(cert);
  X509_free(root);
  EVP_PKEY_free(key);
  EVP_PKEY_free(root_key);
}

static void level_cases(void) {
  static const int versions[] = {TLS1_2_VERSION, TLS1_3_VERSION};
  for (int v = 0; v < 2; v++) {
    int version = versions[v];
    for (int level = 0; level <= 5; level++) {
      level_case(version, level, level, 1, "P-384:P-256");
      level_case(version, level, 2, 1, "P-384:P-256");
      level_case(version, 2, level, 1, "P-384:P-256");
      level_case(version, level, 2, 0, "P-384:P-256");
      level_case(version, 2, level, 0, "P-384:P-256");
      level_case(version, level, level, 1, "P-256");
      if (!engine_lacks("p-521")) {
        level_case(version, level, level, 1, "P-521");
      }
      /* OpenSSL also has X448, which level 4 and 5 allow. */
      if (level < 4 && !engine_lacks("post-quantum")) {
        level_case(version, level, level, 1, NULL);
      }
    }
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
  defaults();
  supported();
  refusals();
  /* A client that refuses the ticket, and one that refuses the suite that the
   * server chose. */
  side = 2;
  handshake_with("client refuses tickets, TLS 1.2", SSL_SECOP_TICKET, -1,
                 TLS1_2_VERSION, 2, ec_server.cert, ec_server.key);
  handshake_with("client refuses the chosen suite, TLS 1.2",
                 SSL_SECOP_CIPHER_CHECK, -1, TLS1_2_VERSION, 2, ec_server.cert,
                 ec_server.key);
  handshake_with("client refuses the chosen suite, TLS 1.3",
                 SSL_SECOP_CIPHER_CHECK, -1, TLS1_3_VERSION, 2, ec_server.cert,
                 ec_server.key);
  side = 0;
  group_case("server refuses X25519, client offers P-256, TLS 1.2", "P-256",
             TLS1_2_VERSION);
  group_case("server refuses X25519, client offers P-256, TLS 1.3", "P-256",
             TLS1_3_VERSION);
  group_case("server refuses X25519, client offers X25519 and P-256, TLS 1.2",
             "X25519:P-256", TLS1_2_VERSION);
  group_case("server refuses X25519, client offers X25519 and P-256, TLS 1.3",
             "X25519:P-256", TLS1_3_VERSION);
  group_case("server refuses X25519, client offers X25519 only, TLS 1.3",
             "X25519", TLS1_3_VERSION);
  set_ctx_case();
  key_sizes();
  permissive();
  sendfile();
  name_switch_cases();
  level_cases();
  return 0;
}
