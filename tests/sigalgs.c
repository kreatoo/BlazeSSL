/**
 * Reports the signature algorithms that each side sees before, during and after
 * handshakes, and which ones they share. The output must be the same with
 * OpenSSL's libssl and with ours.
 *
 * Only what is the same is printed. The list from SSL_get1_builtin_sigalgs
 * differs, so only the names that we have are checked in it, and the random
 * values never are.
 */

#include "certs.h"

#include <string.h>

#include <openssl/bio.h>
#include <openssl/opensslv.h>

/* Some of the functions here are not in every version, as the #if below says.
 */

static X509 *ca;
static struct identity server_id, client_id;

/* Each side has the same lists, in a different order, so that the shared list
 * shows which side's order counts. No DSA or SHA-1, and no RSA-PKCS1 for
 * TLS 1.3. */
static const char *const server_list =
    "ECDSA+SHA256:RSA-PSS+SHA256:RSA-PSS+SHA384";
static const char *const client_list =
    "RSA-PSS+SHA384:RSA-PSS+SHA256:ECDSA+SHA256";

struct setup {
  const char *label;
  int version;
  int server_preference;
};

static void print_peer(const char *who, SSL *ssl) {
  int n = SSL_get_sigalgs(ssl, -1, NULL, NULL, NULL, NULL, NULL);
  printf("%s peer sigalgs: %d\n", who, n);
  for (int i = 0; i < n; i++) {
    int sign = -1, hash = -1, signhash = -1;
    unsigned char rsig = 0, rhash = 0;
    int got = SSL_get_sigalgs(ssl, i, &sign, &hash, &signhash, &rsig, &rhash);
    printf("  %d: %d, %02x%02x, sign %d, hash %d, signhash %d\n", i, got, rhash,
           rsig, sign, hash, signhash);
  }
}

static void print_shared(const char *who, SSL *ssl) {
  int n = SSL_get_shared_sigalgs(ssl, 0, NULL, NULL, NULL, NULL, NULL);
  printf("%s shared sigalgs: %d\n", who, n);
  for (int i = 0; i < n; i++) {
    int sign = -1, hash = -1, signhash = -1;
    unsigned char rsig = 0, rhash = 0;
    int got =
        SSL_get_shared_sigalgs(ssl, i, &sign, &hash, &signhash, &rsig, &rhash);
    printf("  %d: %d, %02x%02x, sign %d, hash %d, signhash %d\n", i, got, rhash,
           rsig, sign, hash, signhash);
  }
  /* Out of range, and negative, give nothing. */
  int past = SSL_get_shared_sigalgs(ssl, n, NULL, NULL, NULL, NULL, NULL);
  int below = SSL_get_shared_sigalgs(ssl, -1, NULL, NULL, NULL, NULL, NULL);
  printf("%s shared past the end %d, below 0 %d\n", who, past, below);
}

static void print_nid(const char *who, SSL *ssl) {
  int nid = -1;
  int ok = SSL_get_signature_type_nid(ssl, &nid);
  printf("%s signature type: %d", who, ok);
  if (ok) {
    printf(", nid %d", nid);
  }
  printf("\n");
}

static void print_version(const char *who, SSL *ssl) {
  int version = SSL_client_version(ssl);
  printf("%s client version %x\n", who, version);
}

#if OPENSSL_VERSION_NUMBER >= 0x40000000L
static void print_named(const char *who, SSL *ssl) {
  int n = SSL_get0_sigalg(ssl, -1, NULL, NULL);
  printf("%s get0 sigalgs: %d\n", who, n);
  for (int i = 0; i < n; i++) {
    unsigned int codepoint = 0;
    const char *name = NULL;
    int got = SSL_get0_sigalg(ssl, i, &codepoint, &name);
    printf("  %d: %d, %04x, %s\n", i, got, codepoint,
           name != NULL ? name : "unknown");
  }
  int m = SSL_get0_shared_sigalg(ssl, -1, NULL, NULL);
  printf("%s get0 shared sigalgs: %d\n", who, m);
  for (int i = 0; i < m; i++) {
    unsigned int codepoint = 0;
    const char *name = NULL;
    int got = SSL_get0_shared_sigalg(ssl, i, &codepoint, &name);
    printf("  %d: %d, %04x, %s\n", i, got, codepoint,
           name != NULL ? name : "unknown");
  }
  int past = SSL_get0_shared_sigalg(ssl, m, NULL, NULL);
  printf("%s get0 shared past the end %d\n", who, past);
}
#endif

#if OPENSSL_VERSION_NUMBER >= 0x30400000L
/* Whether `name` is one of the colon-separated names in `list`. */
static int has_name(const char *list, const char *name) {
  size_t len = strlen(name);
  for (const char *p = list; (p = strstr(p, name)) != NULL; p += len) {
    if ((p == list || p[-1] == ':') && (p[len] == '\0' || p[len] == ':')) {
      return 1;
    }
  }
  return 0;
}

static void print_builtin(void) {
  char *names = SSL_get1_builtin_sigalgs(NULL);
  check(names != NULL, "builtin sigalgs");
  static const char *const wanted[] = {
      "ecdsa_secp256r1_sha256", "ecdsa_secp384r1_sha384",
      "ecdsa_secp521r1_sha512", "ed25519",
      "rsa_pss_rsae_sha256",    "rsa_pss_rsae_sha384",
      "rsa_pss_rsae_sha512",    "rsa_pss_pss_sha256",
      "rsa_pss_pss_sha384",     "rsa_pss_pss_sha512",
      "rsa_pkcs1_sha256",       "rsa_pkcs1_sha384",
      "rsa_pkcs1_sha512",
  };
  for (size_t i = 0; i < sizeof(wanted) / sizeof(wanted[0]); i++) {
    printf("builtin %s: %d\n", wanted[i], has_name(names, wanted[i]));
  }
  OPENSSL_free(names);
}
#endif

/* Makes a connection with the lists and version of `setup`, and resumes
 * `resume` if it is not NULL. Returns the client's session, which the caller
 * frees. */
static SSL_SESSION *connect_once(const struct setup *setup,
                                 SSL_SESSION *resume) {
  printf("%s\n", setup->label);
  SSL_CTX *server_ctx = SSL_CTX_new(TLS_server_method());
  SSL_CTX *client_ctx = SSL_CTX_new(TLS_client_method());
  check(server_ctx != NULL && client_ctx != NULL, "contexts");
  (void)SSL_CTX_set_max_proto_version(server_ctx, setup->version);
  (void)SSL_CTX_set_max_proto_version(client_ctx, setup->version);
  check(SSL_CTX_use_certificate(server_ctx, server_id.cert), "server cert");
  check(SSL_CTX_use_PrivateKey(server_ctx, server_id.key), "server key");
  check(SSL_CTX_use_certificate(client_ctx, client_id.cert), "client cert");
  check(SSL_CTX_use_PrivateKey(client_ctx, client_id.key), "client key");
  check(X509_STORE_add_cert(SSL_CTX_get_cert_store(server_ctx), ca), "store");
  check(X509_STORE_add_cert(SSL_CTX_get_cert_store(client_ctx), ca), "store");
  check(SSL_CTX_set1_sigalgs_list(server_ctx, server_list) == 1, "server list");
  check(SSL_CTX_set1_sigalgs_list(client_ctx, client_list) == 1, "client list");
  if (setup->server_preference) {
    (void)SSL_CTX_set_options(server_ctx, SSL_OP_CIPHER_SERVER_PREFERENCE);
  }
  /* The server asks for a client certificate, and the client has one. */
  SSL_CTX_set_verify(server_ctx, SSL_VERIFY_PEER, NULL);

  SSL *server = SSL_new(server_ctx);
  SSL *client = SSL_new(client_ctx);
  check(server != NULL && client != NULL, "connections");

  print_version("  before, server", server);
  print_version("  before, client", client);
  print_peer("  before, server", server);
  print_shared("  before, server", server);
  print_nid("  before, server", server);

  if (resume != NULL) {
    check(SSL_set_session(client, resume) == 1, "resume");
  }
  BIO *client_bio, *server_bio;
  check(BIO_new_bio_pair(&client_bio, 0, &server_bio, 0), "BIO pair");
  SSL_set_bio(client, client_bio, client_bio);
  SSL_set_bio(server, server_bio, server_bio);
  SSL_set_connect_state(client);
  SSL_set_accept_state(server);
  for (int i = 0; i < 10; i++) {
    if (!SSL_is_init_finished(client)) {
      (void)SSL_do_handshake(client);
      ERR_clear_error();
    }
    if (!SSL_is_init_finished(server)) {
      (void)SSL_do_handshake(server);
      ERR_clear_error();
    }
  }
  /* The client takes the new session ticket on its next read. */
  char byte;
  (void)SSL_read(client, &byte, 1);
  ERR_clear_error();
  printf("  finished: client %d, server %d, reused: client %d, server %d\n",
         SSL_is_init_finished(client), SSL_is_init_finished(server),
         SSL_session_reused(client), SSL_session_reused(server));

  print_version("  after, server", server);
  print_version("  after, client", client);
  print_peer("  after, server", server);
  print_peer("  after, client", client);
  print_shared("  after, server", server);
  print_shared("  after, client", client);
  print_nid("  after, server", server);
  print_nid("  after, client", client);
#if OPENSSL_VERSION_NUMBER >= 0x40000000L
  print_named("  after, server", server);
  print_named("  after, client", client);
#endif

  SSL_SESSION *session = SSL_get1_session(client);
  SSL_free(client);
  SSL_free(server);
  SSL_CTX_free(client_ctx);
  SSL_CTX_free(server_ctx);
  return session;
}

int main(void) {
  EVP_PKEY *ca_key = EVP_EC_gen("P-256");
  ca = make_cert("test CA", ca_key, NULL, ca_key, 1);
  server_id.key = EVP_EC_gen("P-256");
  server_id.cert = make_cert("server", server_id.key, ca, ca_key, 3);
  client_id.key = EVP_EC_gen("P-256");
  client_id.cert = make_cert("client", client_id.key, ca, ca_key, 3);

#if OPENSSL_VERSION_NUMBER >= 0x30400000L
  print_builtin();
#endif

  static const struct setup setups[] = {
      {"TLS 1.3, client order", TLS1_3_VERSION, 0},
      {"TLS 1.3, server preference", TLS1_3_VERSION, 1},
      {"TLS 1.2, client order", TLS1_2_VERSION, 0},
      {"TLS 1.2, server preference", TLS1_2_VERSION, 1},
  };
  for (size_t i = 0; i < sizeof(setups) / sizeof(setups[0]); i++) {
    SSL_SESSION *session = connect_once(&setups[i], NULL);
    SSL_SESSION_free(session);
  }

  /* A resumed connection, where the server does not keep a shared list. */
  struct setup resumed = {"TLS 1.3, resumed", TLS1_3_VERSION, 0};
  SSL_SESSION *first = connect_once(&setups[0], NULL);
  check(first != NULL, "session");
  SSL_SESSION *again = connect_once(&resumed, first);
  SSL_SESSION_free(again);
  SSL_SESSION_free(first);

  X509_free(server_id.cert);
  X509_free(client_id.cert);
  X509_free(ca);
  EVP_PKEY_free(server_id.key);
  EVP_PKEY_free(client_id.key);
  EVP_PKEY_free(ca_key);
  return 0;
}
