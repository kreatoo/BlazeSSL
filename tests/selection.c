/**
 * What a handshake chooses and shows: certificates and signature schemes, the
 * chain that is sent, what callbacks can see, and OCSP stapling.
 *
 * The output must be the same with OpenSSL's libssl and with ours.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>

#include "engine_gaps.h"

#define LEN(a) (sizeof(a) / sizeof((a)[0]))

static const char *const kinds[] = {"rsa", "ecdsa-p256", "ecdsa-p384",
                                    "ecdsa-p521"};

static void check(int ok, const char *what) {
  if (!ok) {
    printf("failed: %s\n", what);
    ERR_print_errors_fp(stdout);
    exit(1);
  }
}

static void load(SSL_CTX *ctx, const char *cert, const char *key) {
  check(SSL_CTX_use_certificate_chain_file(ctx, cert), cert);
  check(SSL_CTX_use_PrivateKey_file(ctx, key, SSL_FILETYPE_PEM), key);
}

static void load_kind(SSL_CTX *ctx, const char *kind) {
  char cert[64], key[64];
  snprintf(cert, sizeof(cert), "test-ca/%s/server.cert", kind);
  snprintf(key, sizeof(key), "test-ca/%s/server.key", kind);
  load(ctx, cert, key);
}

/* A client which trusts all the test CAs. */
static SSL_CTX *new_client(void) {
  SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
  check(ctx != NULL, "SSL_CTX_new");
  for (size_t i = 0; i < LEN(kinds); i++) {
    char ca[64];
    snprintf(ca, sizeof(ca), "test-ca/%s/ca.cert", kinds[i]);
    check(SSL_CTX_load_verify_locations(ctx, ca, NULL), ca);
  }
  SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
  return ctx;
}

static SSL_CTX *new_server(const char *kind) {
  SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
  check(ctx != NULL, "SSL_CTX_new");
  if (kind != NULL) {
    load_kind(ctx, kind);
  }
  return ctx;
}

static int client_reason, server_reason;

static int step(SSL *ssl, int *done, int *reason) {
  if (*done) {
    return 1;
  }
  int ret = SSL_do_handshake(ssl);
  if (ret == 1) {
    *done = 1;
    return 1;
  }
  int error = SSL_get_error(ssl, ret);
  if (error == SSL_ERROR_WANT_READ || error == SSL_ERROR_WANT_WRITE) {
    return 1;
  }
  *reason = ERR_GET_REASON(ERR_peek_error());
  ERR_clear_error();
  return 0;
}

static int handshake(SSL *client, SSL *server) {
  BIO *client_bio, *server_bio;
  check(BIO_new_bio_pair(&client_bio, 0, &server_bio, 0), "BIO pair");
  SSL_set_bio(client, client_bio, client_bio);
  SSL_set_bio(server, server_bio, server_bio);
  SSL_set_connect_state(client);
  SSL_set_accept_state(server);

  client_reason = server_reason = 0;
  int client_done = 0, server_done = 0, failed = 0;
  for (int i = 0; i < 10 && !(client_done && server_done); i++) {
    int client_ok = step(client, &client_done, &client_reason);
    int server_ok = step(server, &server_done, &server_reason);
    if (!client_ok || !server_ok) {
      /* one more turn, for the other side to read the alert */
      if (failed) {
        break;
      }
      failed = 1;
    }
  }
  ERR_clear_error();
  return client_done && server_done && !failed;
}

static void show_peer(const char *who, SSL *ssl) {
  X509 *cert = SSL_get0_peer_certificate(ssl);
  STACK_OF(X509) *chain = SSL_get_peer_cert_chain(ssl);
  printf("  %s: peer %d bits, chain of %d\n", who,
         cert ? EVP_PKEY_get_bits(X509_get0_pubkey(cert)) : 0,
         chain ? sk_X509_num(chain) : 0);
}

static void result(SSL *client, SSL *server) {
  if (!handshake(client, server)) {
    printf("  no connection\n");
    return;
  }
  int nid = 0;
  SSL_get_peer_signature_nid(client, &nid);
  printf("  %s, signature digest %d, verify %ld\n", SSL_get_version(client),
         nid, SSL_get_verify_result(client));
  show_peer("client", client);
}

static void run(SSL_CTX *client_ctx, SSL_CTX *server_ctx) {
  SSL *client = SSL_new(client_ctx), *server = SSL_new(server_ctx);
  result(client, server);
  SSL_free(client);
  SSL_free(server);
}

static const int versions[] = {TLS1_2_VERSION, TLS1_3_VERSION};

/* Whether a server has an ECDSA P-521 key. */
static int has_p521(const char *const kinds[2]) {
  return strcmp(kinds[0], "ecdsa-p521") == 0 ||
         (kinds[1] != NULL && strcmp(kinds[1], "ecdsa-p521") == 0);
}

static void certificates(void) {
  static const char *const servers[][2] = {
      {"ecdsa-p256", NULL},  {"ecdsa-p384", NULL},  {"ecdsa-p521", NULL},
      {"rsa", "ecdsa-p256"}, {"rsa", "ecdsa-p384"}, {"rsa", "ecdsa-p521"},
  };
  static const char *const sigalgs[] = {
      NULL,
      "ECDSA+SHA256:RSA-PSS+SHA256",
      "ECDSA+SHA384:RSA-PSS+SHA256",
      "ECDSA+SHA512:RSA-PSS+SHA256",
      "RSA-PSS+SHA256:ECDSA+SHA384",
      "ecdsa_secp521r1_sha512",
  };
  for (size_t i = 0; i < LEN(servers); i++) {
    if (has_p521(servers[i]) && engine_lacks("ecdsa-p521")) {
      continue;
    }
    for (size_t j = 0; j < LEN(sigalgs); j++) {
      for (size_t v = 0; v < LEN(versions); v++) {
        /* Our client offers no P-521 group, which TLS1.2 needs for such a
         * certificate. rustls has no such key exchange. */
        if (has_p521(servers[i]) && versions[v] == TLS1_2_VERSION) {
          continue;
        }
        /* In TLS 1.2, OpenSSL signs with SHA-512 even for a P-256 key. ring
         * cannot. */
        if (versions[v] == TLS1_2_VERSION && sigalgs[j] != NULL &&
            (strstr(sigalgs[j], "SHA512") != NULL ||
             strstr(sigalgs[j], "sha512") != NULL) &&
            engine_lacks("ecdsa-sha512")) {
          continue;
        }
        printf("certificates %s %s, sigalgs %s, %x\n", servers[i][0],
               servers[i][1] ? servers[i][1] : "",
               sigalgs[j] ? sigalgs[j] : "-", versions[v]);
        SSL_CTX *client = new_client();
        SSL_CTX *server = new_server(servers[i][0]);
        if (servers[i][1]) {
          load_kind(server, servers[i][1]);
        }
        if (sigalgs[j]) {
          check(SSL_CTX_set1_sigalgs_list(client, sigalgs[j]), "sigalgs");
        }
        SSL_CTX_set_max_proto_version(client, versions[v]);
        run(client, server);
        SSL_CTX_free(client);
        SSL_CTX_free(server);
      }
    }
  }
  /* a TLS1.2 client has to support the curve of an ECDSA key */
  static const char *const curves[] = {"ecdsa-p384", "ecdsa-p521"};
  for (size_t i = 0; i < LEN(curves); i++) {
    if (strcmp(curves[i], "ecdsa-p521") == 0 && engine_lacks("ecdsa-p521")) {
      continue;
    }
    printf("curve not offered, %s\n", curves[i]);
    SSL_CTX *client = new_client();
    SSL_CTX *server = new_server("rsa");
    load_kind(server, curves[i]);
    check(SSL_CTX_set1_groups_list(client, "X25519:P-256"), "groups");
    SSL_CTX_set_max_proto_version(client, TLS1_2_VERSION);
    run(client, server);
    SSL_CTX_free(client);
    SSL_CTX_free(server);
  }
}

static void same_context(void) {
  printf("same context again\n");
  SSL_CTX *client_ctx = new_client(), *server_ctx = new_server("rsa");
  SSL *client = SSL_new(client_ctx), *server = SSL_new(server_ctx);
  check(SSL_set1_sigalgs_list(server, "rsa_pss_rsae_sha512"), "sigalgs");
  SSL_set_SSL_CTX(server, server_ctx);
  result(client, server);
  SSL_free(client);
  SSL_free(server);
  SSL_CTX_free(client_ctx);
  SSL_CTX_free(server_ctx);
}

static int verify(int ok, X509_STORE_CTX *store) {
  SSL *ssl =
      X509_STORE_CTX_get_ex_data(store, SSL_get_ex_data_X509_STORE_CTX_idx());
  if (X509_STORE_CTX_get_error_depth(store) == 0) {
    show_peer(SSL_is_server(ssl) ? "server verifying" : "client verifying",
              ssl);
  }
  return ok;
}

/* an OCSPResponse which says to try later */
static const unsigned char response[] = {0x30, 0x03, 0x0a, 0x01, 0x03};

static int client_status(SSL *ssl, void *arg) {
  (void)arg;
  show_peer("client status callback", ssl);
  return 1;
}

static int server_status(SSL *ssl, void *arg) {
  int answer = *(int *)arg;
  printf("  server status callback, type %ld\n",
         (long)SSL_get_tlsext_status_type(ssl));
  if (answer == SSL_TLSEXT_ERR_OK) {
    unsigned char *copy = OPENSSL_memdup(response, sizeof(response));
    check(SSL_set_tlsext_status_ocsp_resp(ssl, copy, sizeof(response)),
          "response");
  }
  return answer;
}

static void callbacks(int version) {
  printf("peer in callbacks, %x\n", version);
  SSL_CTX *client_ctx = new_client(), *server_ctx = new_server("rsa");
  load(client_ctx, "test-ca/rsa/client.cert", "test-ca/rsa/client.key");
  check(SSL_CTX_load_verify_locations(server_ctx, "test-ca/rsa/ca.cert", NULL),
        "CA");
  SSL_CTX_set_session_id_context(server_ctx, (const unsigned char *)"v", 1);
  SSL_CTX_set_verify(client_ctx, SSL_VERIFY_PEER, verify);
  SSL_CTX_set_verify(server_ctx, SSL_VERIFY_PEER, verify);
  SSL_CTX_set_tlsext_status_cb(client_ctx, client_status);
  SSL_CTX_set_tlsext_status_type(client_ctx, TLSEXT_STATUSTYPE_ocsp);
  SSL_CTX_set_max_proto_version(client_ctx, version);
  run(client_ctx, server_ctx);
  SSL_CTX_free(client_ctx);
  SSL_CTX_free(server_ctx);
}

/* Take the status_request extension out of a client hello record. */
static int without_status_request(unsigned char *hello, int len) {
  /* record header 5, handshake header 4, version 2, random 32 */
  int at = 43;
  at += 1 + hello[at];                        /* session id */
  at += 2 + (hello[at] << 8 | hello[at + 1]); /* cipher suites */
  at += 1 + hello[at];                        /* compression */
  int extensions = at;
  for (at += 2; at + 4 <= len;) {
    int size = 4 + (hello[at + 2] << 8 | hello[at + 3]);
    if (hello[at] == 0 && hello[at + 1] == 5) {
      memmove(hello + at, hello + at + size, len - at - size);
      /* the lengths of the record, the message and the extensions */
      int places[] = {3, 7, extensions};
      for (size_t i = 0; i < LEN(places); i++) {
        int value = (hello[places[i]] << 8 | hello[places[i] + 1]) - size;
        hello[places[i]] = value >> 8;
        hello[places[i] + 1] = value & 0xff;
      }
      return len - size;
    }
    at += size;
  }
  check(0, "a status_request to remove");
  return len;
}

/* rustls clients always ask, so make a client hello which does not. */
static void not_asked(void) {
  printf("status callback: not asked\n");
  int answer = SSL_TLSEXT_ERR_OK;
  SSL_CTX *client_ctx = new_client(), *server_ctx = new_server("rsa");
  SSL_CTX_set_tlsext_status_cb(server_ctx, server_status);
  SSL_CTX_set_tlsext_status_arg(server_ctx, &answer);
  SSL *client = SSL_new(client_ctx), *server = SSL_new(server_ctx);
  BIO *in = BIO_new(BIO_s_mem()), *out = BIO_new(BIO_s_mem());
  SSL_set_tlsext_status_type(client, TLSEXT_STATUSTYPE_ocsp);
  SSL_set_bio(client, in, out);
  SSL_connect(client);

  unsigned char hello[8192];
  int len = BIO_read(out, hello, sizeof(hello));
  check(len > 43 && len < (int)sizeof(hello), "client hello");
  len = without_status_request(hello, len);

  BIO *from_client = BIO_new(BIO_s_mem()), *to_client = BIO_new(BIO_s_mem());
  BIO_set_mem_eof_return(from_client, -1);
  SSL_set_bio(server, from_client, to_client);
  check(BIO_write(from_client, hello, len) == len, "BIO_write");
  int ret = SSL_accept(server);
  printf("  wants more: %d, type %ld\n",
         SSL_get_error(server, ret) == SSL_ERROR_WANT_READ,
         (long)SSL_get_tlsext_status_type(server));
  ERR_clear_error();
  SSL_free(client);
  SSL_free(server);
  SSL_CTX_free(client_ctx);
  SSL_CTX_free(server_ctx);
}

static void stapling(const char *name, int asked, int answer,
                     const char *client_groups, const char *server_groups,
                     int version) {
  printf("status callback: %s, %x\n", name, version);
  SSL_CTX *client_ctx = new_client(), *server_ctx = new_server("rsa");
  SSL_CTX_set_tlsext_status_cb(server_ctx, server_status);
  SSL_CTX_set_tlsext_status_arg(server_ctx, &answer);
  if (client_groups) {
    check(SSL_CTX_set1_groups_list(client_ctx, client_groups), "groups");
    check(SSL_CTX_set1_groups_list(server_ctx, server_groups), "groups");
  }
  SSL_CTX_set_max_proto_version(client_ctx, version);
  SSL *client = SSL_new(client_ctx), *server = SSL_new(server_ctx);
  if (asked) {
    SSL_set_tlsext_status_type(client, TLSEXT_STATUSTYPE_ocsp);
  }
  printf("  connected %d\n", handshake(client, server));
  printf("  reasons: client %d, server %d\n", client_reason, server_reason);
  SSL_free(client);
  SSL_free(server);
  SSL_CTX_free(client_ctx);
  SSL_CTX_free(server_ctx);
}

enum chain {
  NOTHING,
  CHAIN_STORE,
  CHAIN_STORE_ON_SSL,
  CERT_STORE,
  NO_AUTO_CHAIN,
};

/* The server has only its own certificate. The client trusts only the root. */
static void chains(enum chain how, int version) {
  printf("chain %d, %x\n", how, version);
  SSL_CTX *client_ctx = SSL_CTX_new(TLS_client_method());
  SSL_CTX *server_ctx = SSL_CTX_new(TLS_server_method());
  check(SSL_CTX_load_verify_locations(client_ctx, "test-ca/rsa/ca.cert", NULL),
        "CA");
  SSL_CTX_set_max_proto_version(client_ctx, version);
  load(server_ctx, "test-ca/rsa/end.cert", "test-ca/rsa/end.key");

  X509_STORE *store = X509_STORE_new();
  check(X509_STORE_load_file(store, "test-ca/rsa/inter.cert"), "inter");
  check(X509_STORE_load_file(store, "test-ca/rsa/ca.cert"), "ca");
  if (how == CHAIN_STORE) {
    SSL_CTX_set1_chain_cert_store(server_ctx, store);
  }
  if (how == CERT_STORE || how == NO_AUTO_CHAIN) {
    check(SSL_CTX_load_verify_locations(server_ctx, "test-ca/rsa/inter.cert",
                                        NULL),
          "inter");
  }
  if (how == NO_AUTO_CHAIN) {
    SSL_CTX_set_mode(server_ctx, SSL_MODE_NO_AUTO_CHAIN);
  }

  SSL *client = SSL_new(client_ctx), *server = SSL_new(server_ctx);
  if (how == CHAIN_STORE_ON_SSL) {
    SSL_set1_chain_cert_store(server, store);
  }
  handshake(client, server);
  printf("  verify %ld\n", SSL_get_verify_result(client));
  show_peer("client", client);
  X509_STORE_free(store);
  SSL_free(client);
  SSL_free(server);
  SSL_CTX_free(client_ctx);
  SSL_CTX_free(server_ctx);
}

static void refusals(void) {
  printf("Suite B with an RSA certificate\n");
  SSL_CTX *client = new_client(), *server = new_server("rsa");
  SSL_CTX_set_cert_flags(server, SSL_CERT_FLAG_SUITEB_128_LOS);
  SSL *ssl = SSL_new(client), *peer = SSL_new(server);
  printf("  connected %d\n", handshake(ssl, peer));
  SSL_free(ssl);
  SSL_free(peer);

  const unsigned char *types = NULL;
  SSL *asking = SSL_new(server);
  static const unsigned char ours[] = {TLS_CT_RSA_SIGN, TLS_CT_ECDSA_SIGN};
  printf("certificate types on a server: set %d",
         (int)SSL_set1_client_certificate_types(asking, ours, sizeof(ours)));
  printf(", get %ld\n", (long)SSL_get0_certificate_types(asking, &types));
  SSL_free(asking);
  SSL_CTX_free(client);
  SSL_CTX_free(server);

  printf("PSS keys only\n");
  client = new_client();
  server = new_server("rsa");
  check(SSL_CTX_set1_sigalgs_list(client,
                                  "rsa_pss_pss_sha256:ecdsa_secp256r1_sha256"),
        "sigalgs");
  run(client, server);
  SSL_CTX_free(client);
  SSL_CTX_free(server);
}

/* rustls does not say whether TLS1.2 used it, so ours must not say that it did.
 * OpenSSL does know, so this is not part of the comparison. */
static void extended_master_secret(void) {
  SSL_CTX *client_ctx = new_client(), *server_ctx = new_server("rsa");
  SSL_CTX_set_max_proto_version(client_ctx, TLS1_2_VERSION);
  SSL *client = SSL_new(client_ctx), *server = SSL_new(server_ctx);
  printf("connected %d\n", handshake(client, server));
  printf("extended master secret %ld\n", (long)SSL_get_extms_support(client));
  SSL_free(client);
  SSL_free(server);
  SSL_CTX_free(client_ctx);
  SSL_CTX_free(server_ctx);
}

/* With an argument, only what differs from OpenSSL. */
int main(int argc, char **argv) {
  (void)argv;
  setvbuf(stdout, NULL, _IONBF, 0);
  if (argc > 1) {
    extended_master_secret();
    return 0;
  }
  certificates();
  same_context();
  for (size_t v = 0; v < LEN(versions); v++) {
    int version = versions[v];
    callbacks(version);
    stapling("asked", 1, SSL_TLSEXT_ERR_OK, NULL, NULL, version);
    stapling("no response", 1, SSL_TLSEXT_ERR_NOACK, NULL, NULL, version);
    stapling("fatal", 1, SSL_TLSEXT_ERR_ALERT_FATAL, NULL, NULL, version);
    stapling("after a retry request", 1, SSL_TLSEXT_ERR_OK, "X25519:P-384",
             "P-384", version);
    for (int how = NOTHING; how <= NO_AUTO_CHAIN; how++) {
      chains((enum chain)how, version);
    }
  }
  not_asked();
  refusals();
  return 0;
}
