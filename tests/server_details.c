/**
 * Details that the tests of programs found. Python: a server context that has a
 * list of ALPN protocols as well as a callback, and the chain of a client after
 * a session was resumed from a ticket. HAProxy: it changes the group's name.
 *
 * The output must be the same with OpenSSL's libssl and with ours.
 */

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/err.h>
#include <openssl/ssl.h>

/* TLSv1_2_method is deprecated, and that is what is being tested. */
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"

static void check(int ok, const char *what) {
  if (!ok) {
    printf("failed: %s\n", what);
    ERR_print_errors_fp(stdout);
    exit(1);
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
  for (int i = 0; i < 20 && !(client_done && server_done); i++) {
    if (!step(client, &client_done) || !step(server, &server_done)) {
      break;
    }
  }
  ERR_clear_error();
  return client_done && server_done;
}

static SSL_CTX *new_server(int version) {
  SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
  check(ctx != NULL, "SSL_CTX_new");
  check(SSL_CTX_use_certificate_chain_file(ctx, "test-ca/rsa/server.cert") == 1,
        "server certificate");
  check(SSL_CTX_use_PrivateKey_file(ctx, "test-ca/rsa/server.key",
                                    SSL_FILETYPE_PEM) == 1,
        "server key");
  SSL_CTX_set_max_proto_version(ctx, version);
  return ctx;
}

/* As Python does: the server's list, or "no answer" if nothing is shared. */
static int select_protocol(SSL *ssl, const unsigned char **out,
                           unsigned char *out_len, const unsigned char *in,
                           unsigned int in_len, void *arg) {
  (void)ssl;
  const char *list = arg;
  int ret = SSL_select_next_proto((unsigned char **)out, out_len,
                                  (const unsigned char *)list,
                                  (unsigned int)strlen(list), in, in_len);
  return ret == OPENSSL_NPN_NEGOTIATED ? SSL_TLSEXT_ERR_OK
                                       : SSL_TLSEXT_ERR_NOACK;
}

static void alpn(int version, const char *server_list, int with_callback,
                 const char *client_list) {
  SSL_CTX *server_ctx = new_server(version);
  SSL_CTX *client_ctx = SSL_CTX_new(TLS_client_method());
  check(SSL_CTX_set_alpn_protos(server_ctx, (const unsigned char *)server_list,
                                (unsigned int)strlen(server_list)) == 0,
        "server list");
  if (with_callback) {
    SSL_CTX_set_alpn_select_cb(server_ctx, select_protocol,
                               (void *)server_list);
  }
  if (client_list != NULL) {
    check(SSL_CTX_set_alpn_protos(client_ctx,
                                  (const unsigned char *)client_list,
                                  (unsigned int)strlen(client_list)) == 0,
          "client list");
  }
  SSL *client = SSL_new(client_ctx), *server = SSL_new(server_ctx);
  int connected = handshake(client, server);
  const unsigned char *theirs = NULL, *ours = NULL;
  unsigned int theirs_len = 0, ours_len = 0;
  SSL_get0_alpn_selected(client, &theirs, &theirs_len);
  SSL_get0_alpn_selected(server, &ours, &ours_len);
  printf("alpn %x, callback %d, client %s: connected %d, client '%.*s', server "
         "'%.*s'\n",
         version, with_callback, client_list ? client_list + 1 : "(none)",
         connected, (int)theirs_len, theirs ? (const char *)theirs : "",
         (int)ours_len, ours ? (const char *)ours : "");
  SSL_free(client);
  SSL_free(server);
  SSL_CTX_free(client_ctx);
  SSL_CTX_free(server_ctx);
}

/* HAProxy changes the name of the group to upper case, in the memory of the
 * library. */
static void group_name(int version) {
#if OPENSSL_VERSION_NUMBER >= 0x30200000L
  SSL_CTX *server_ctx = new_server(version);
  SSL_CTX *client_ctx = SSL_CTX_new(TLS_client_method());
  check(SSL_CTX_set1_groups_list(client_ctx, "P-256") == 1, "groups");
  SSL *client = SSL_new(client_ctx), *server = SSL_new(server_ctx);
  check(handshake(client, server), "handshake");
  char *name = (char *)SSL_get0_group_name(server);
  check(name != NULL, "SSL_get0_group_name");
  printf("group %s, ", name);
  for (char *at = name; *at; at++) {
    *at = (char)toupper((unsigned char)*at);
  }
  printf("changed to %s\n", SSL_get0_group_name(server));
  SSL_free(client);
  SSL_free(server);
  SSL_CTX_free(client_ctx);
  SSL_CTX_free(server_ctx);
#else
  (void)version;
#endif
}

static void show_version(const SSL *ssl, const char *where) {
  printf("  %s: %x %s\n", where, SSL_version(ssl), SSL_get_version(ssl));
}

static int version_in_hello(SSL *ssl, int *alert, void *arg) {
  (void)alert;
  (void)arg;
  show_version(ssl, "client hello callback");
  return SSL_CLIENT_HELLO_SUCCESS;
}

static int version_in_servername(SSL *ssl, int *alert, void *arg) {
  (void)alert;
  (void)arg;
  show_version(ssl, "server name callback");
  return SSL_TLSEXT_ERR_OK;
}

static int version_in_cert(SSL *ssl, void *arg) {
  show_version(ssl, arg);
  return 1;
}

static int version_in_find(SSL *ssl, const unsigned char *identity, size_t len,
                           SSL_SESSION **session) {
  (void)identity;
  (void)len;
  show_version(ssl, "find session callback");
  *session = NULL;
  return 1;
}

static unsigned int version_in_psk(SSL *ssl, const char *identity,
                                   unsigned char *psk, unsigned int max) {
  (void)identity;
  (void)psk;
  (void)max;
  show_version(ssl, "PSK server callback");
  return 0;
}

static unsigned int offer_psk(SSL *ssl, const char *hint, char *identity,
                              unsigned int max_identity, unsigned char *psk,
                              unsigned int max_psk) {
  (void)hint;
  (void)max_psk;
  show_version(ssl, "PSK client callback");
  snprintf(identity, max_identity, "somebody");
  memset(psk, 7, 32);
  return 32;
}

/* PHP asks for the version in its PSK callback. */
static void versions_in_callbacks(int client_max, int server_max, int psk) {
  printf("versions, client %x, server %x, PSK %d\n", client_max, server_max,
         psk);
  SSL_CTX *server_ctx = new_server(server_max);
  SSL_CTX *client_ctx = SSL_CTX_new(TLS_client_method());
  SSL_CTX_set_max_proto_version(client_ctx, client_max);
  SSL_CTX_set_client_hello_cb(server_ctx, version_in_hello, NULL);
  /* With PSK callbacks, the order of the callbacks differs, so only those. */
  if (!psk) {
    SSL_CTX_set_tlsext_servername_callback(server_ctx, version_in_servername);
    SSL_CTX_set_cert_cb(server_ctx, version_in_cert, "certificate callback");
  } else {
    SSL_CTX_set_psk_client_callback(client_ctx, offer_psk);
    SSL_CTX_set_psk_server_callback(server_ctx, version_in_psk);
    SSL_CTX_set_psk_find_session_callback(server_ctx, version_in_find);
  }
  SSL *client = SSL_new(client_ctx), *server = SSL_new(server_ctx);
  show_version(client, "new client");
  show_version(server, "new server");
  SSL_set_tlsext_host_name(client, "localhost");
  printf("  connected %d\n", handshake(client, server));
  show_version(client, "client");
  show_version(server, "server");
  SSL_free(client);
  SSL_free(server);
  SSL_CTX_free(client_ctx);
  SSL_CTX_free(server_ctx);
}

static long tell_free(BIO *bio, int oper, const char *data, size_t len,
                      int argi, long argl, int ret, size_t *processed) {
  (void)data;
  (void)len;
  (void)argi;
  (void)argl;
  (void)processed;
  if (oper == BIO_CB_FREE) {
    SSL *ssl = (SSL *)BIO_get_callback_arg(bio);
    const char *name = SSL_get_ex_data(ssl, 0);
    printf("  BIO freed, its SSL has: %s, version %x\n", name ? name : "(null)",
           SSL_version(ssl));
  }
  return ret;
}

static void tell_data_freed(void *parent, void *ptr, CRYPTO_EX_DATA *data,
                            int index, long argl, void *argp) {
  (void)data;
  (void)index;
  (void)argl;
  (void)argp;
  if (ptr != NULL) {
    printf("  data freed: %s, BIO %d\n", (const char *)ptr,
           SSL_get_rbio(parent) != NULL);
  }
}

/* Apache has a callback on its BIO that uses the SSL, also while SSL_free frees
 * the BIO. */
static void free_order(void) {
  int index = SSL_get_ex_new_index(0, NULL, NULL, NULL, tell_data_freed);
  SSL_CTX *ctx = new_server(TLS1_3_VERSION);
  for (int pair = 0; pair < 2; pair++) {
    printf("free order, two BIOs %d\n", pair);
    SSL *ssl = SSL_new(ctx);
    SSL_set_accept_state(ssl);
    SSL_set_ex_data(ssl, 0, "app data");
    SSL_set_ex_data(ssl, index, "more data");
    BIO *in = BIO_new(BIO_s_mem()), *out = pair ? BIO_new(BIO_s_mem()) : in;
    BIO_set_callback_ex(in, tell_free);
    BIO_set_callback_arg(in, (char *)ssl);
    BIO_set_callback_ex(out, tell_free);
    BIO_set_callback_arg(out, (char *)ssl);
    SSL_set_bio(ssl, in, out);
    if (pair) {
      BIO_puts(in, "GET / HTTP/1.1\r\n\r\n");
      int ret = SSL_accept(ssl);
      printf("  accept %d, error %d\n", ret, SSL_get_error(ssl, ret));
      printf("  reason %d\n", ERR_GET_REASON(ERR_peek_error()));
      ERR_clear_error();
    }
    SSL_free(ssl);
  }
  SSL_CTX_free(ctx);
}

static int accept_any(int ok, X509_STORE_CTX *ctx) {
  (void)ok;
  (void)ctx;
  return 1;
}

/* In TLS 1.2, the curve of the peer's ECDSA key must be one of the groups.
 * HAProxy's tests look for this. */
static void key_curve(int version, const char *client_kind,
                      const char *server_kind, const char *client_groups,
                      const char *server_groups) {
  char path[64];
  SSL_CTX *ctx[2] = {SSL_CTX_new(TLS_client_method()),
                     SSL_CTX_new(TLS_server_method())};
  const char *kind[2] = {client_kind, server_kind};
  const char *groups[2] = {client_groups, server_groups};
  SSL *ssl[2];
  for (int i = 0; i < 2; i++) {
    /* There are client certificates for RSA only, so both use one of a server.
     */
    snprintf(path, sizeof(path), "test-ca/%s/server.cert", kind[i]);
    check(SSL_CTX_use_certificate_chain_file(ctx[i], path) == 1, path);
    snprintf(path, sizeof(path), "test-ca/%s/server.key", kind[i]);
    check(SSL_CTX_use_PrivateKey_file(ctx[i], path, SSL_FILETYPE_PEM) == 1,
          path);
    SSL_CTX_set_verify(ctx[i], SSL_VERIFY_PEER, accept_any);
    SSL_CTX_set_max_proto_version(ctx[i], version);
    check(SSL_CTX_set1_groups_list(ctx[i], groups[i]) == 1, "groups");
    ssl[i] = SSL_new(ctx[i]);
  }
  BIO *client_bio, *server_bio;
  check(BIO_new_bio_pair(&client_bio, 0, &server_bio, 0), "BIO pair");
  SSL_set_bio(ssl[0], client_bio, client_bio);
  SSL_set_bio(ssl[1], server_bio, server_bio);
  SSL_set_connect_state(ssl[0]);
  SSL_set_accept_state(ssl[1]);
  printf("curve %x, client %s %s, server %s %s\n", version, client_kind,
         client_groups, server_kind, server_groups);
  int done[2] = {0, 0}, failed = 0;
  for (int i = 0; i < 20 && !failed && !(done[0] && done[1]); i++) {
    if (!step(ssl[i % 2], &done[i % 2])) {
      unsigned long error = ERR_get_error();
      printf("  %s failed: %d\n", i % 2 ? "server" : "client",
             ERR_GET_REASON(error));
      failed = 1;
      /* the peer gets the alert */
      if (!step(ssl[!(i % 2)], &done[!(i % 2)])) {
        printf("  the other side: %d\n", ERR_GET_REASON(ERR_get_error()));
      }
      ERR_clear_error();
    }
  }
  if (!failed) {
    printf("  connected, server sees a certificate %d\n",
           SSL_get0_peer_certificate(ssl[1]) != NULL);
  }
  for (int i = 0; i < 2; i++) {
    SSL_free(ssl[i]);
    SSL_CTX_free(ctx[i]);
  }
}

static void key_curves(void) {
  static const int versions[] = {TLS1_2_VERSION, TLS1_3_VERSION};
  for (int v = 0; v < 2; v++) {
    key_curve(versions[v], "ecdsa-p256", "rsa", "P-256:P-384", "P-384");
    key_curve(versions[v], "ecdsa-p256", "rsa", "P-384", "P-256:P-384");
    key_curve(versions[v], "ecdsa-p256", "rsa", "P-384:P-256", "P-384:P-256");
    key_curve(versions[v], "ecdsa-p384", "rsa", "P-256", "P-256");
    key_curve(versions[v], "rsa", "ecdsa-p256", "P-384", "P-384:P-256");
    key_curve(versions[v], "rsa", "ecdsa-p384", "P-384:P-256", "P-256:P-384");
  }
}

static int count(STACK_OF(X509) * chain) {
  return chain == NULL ? -1 : sk_X509_num(chain);
}

static void show_chains(const char *what, SSL *client, SSL *server) {
  printf("  %s, reused %d: server sees a certificate %d, chain %d, verified "
         "%d; client sees %d, chain %d, verified %d\n",
         what, SSL_session_reused(server),
         SSL_get0_peer_certificate(server) != NULL,
         count(SSL_get_peer_cert_chain(server)),
         count(SSL_get0_verified_chain(server)),
         SSL_get0_peer_certificate(client) != NULL,
         count(SSL_get_peer_cert_chain(client)),
         count(SSL_get0_verified_chain(client)));
}

static void resumed_chain(int version, int tickets) {
  printf("chains %x, tickets %d\n", version, tickets);
  SSL_CTX *server_ctx = new_server(version);
  SSL_CTX *client_ctx = SSL_CTX_new(TLS_client_method());
  check(SSL_CTX_use_certificate_chain_file(client_ctx,
                                           "test-ca/rsa/client.cert") == 1 &&
            SSL_CTX_use_PrivateKey_file(client_ctx, "test-ca/rsa/client.key",
                                        SSL_FILETYPE_PEM) == 1,
        "client certificate");
  check(SSL_CTX_load_verify_locations(client_ctx, "test-ca/rsa/ca.cert",
                                      NULL) == 1 &&
            SSL_CTX_load_verify_locations(server_ctx, "test-ca/rsa/ca.cert",
                                          NULL) == 1,
        "CA");
  SSL_CTX_set_verify(client_ctx, SSL_VERIFY_PEER, NULL);
  SSL_CTX_set_verify(server_ctx,
                     SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
  SSL_CTX_set_session_id_context(server_ctx, (const unsigned char *)"x", 1);
  if (!tickets) {
    SSL_CTX_set_options(server_ctx, SSL_OP_NO_TICKET);
  }

  SSL_SESSION *session = NULL;
  for (int i = 0; i < 2; i++) {
    SSL *client = SSL_new(client_ctx), *server = SSL_new(server_ctx);
    if (session != NULL) {
      check(SSL_set_session(client, session) == 1, "SSL_set_session");
    }
    check(handshake(client, server), "handshake");
    char byte;
    check(SSL_write(server, "x", 1) == 1 && SSL_read(client, &byte, 1) == 1,
          "data");
    show_chains(i ? "second" : "first", client, server);
    SSL_SESSION_free(session);
    session = SSL_get1_session(client);
    SSL_shutdown(client);
    SSL_shutdown(server);
    SSL_free(client);
    SSL_free(server);
  }
  SSL_SESSION_free(session);
  SSL_CTX_free(client_ctx);
  SSL_CTX_free(server_ctx);
}

int main(void) {
  static const int versions[] = {TLS1_2_VERSION, TLS1_3_VERSION};
  key_curves();
  free_order();
  for (int v = 0; v < 2; v++) {
    for (int callback = 0; callback < 2; callback++) {
      alpn(versions[v],
           "\x03"
           "foo"
           "\x03"
           "bar",
           callback,
           "\x03"
           "bar");
      alpn(versions[v],
           "\x03"
           "foo"
           "\x03"
           "bar",
           callback,
           "\x04"
           "http");
      alpn(versions[v],
           "\x03"
           "foo"
           "\x03"
           "bar",
           callback, NULL);
    }
    resumed_chain(versions[v], 1);
    resumed_chain(versions[v], 0);
    group_name(versions[v]);
    for (int other = 0; other < 2; other++) {
      versions_in_callbacks(versions[v], versions[other], 0);
      versions_in_callbacks(versions[v], versions[other], 1);
    }
  }
#if OPENSSL_VERSION_NUMBER < 0x40000000L
  SSL_CTX *ctx = SSL_CTX_new(TLSv1_2_method());
  SSL *ssl = SSL_new(ctx);
  show_version(ssl, "method for TLS 1.2");
  SSL_free(ssl);
  SSL_CTX_free(ctx);
#endif
  return 0;
}
