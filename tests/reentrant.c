/**
 * Uses the library from inside its own callbacks, and from several threads at
 * once.
 *
 * The output must be the same with OpenSSL's libssl and with ours.
 */

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/err.h>
#include <openssl/ssl.h>

static int ssl_index, ctx_index;
static SSL_CTX *plain_client, *plain_server;

static void check(int ok, const char *what) {
  if (!ok) {
    printf("failed: %s\n", what);
    ERR_print_errors_fp(stdout);
    exit(1);
  }
}

/** Read and change `ssl` and its context, and print what we find. */
static void poke(const char *where, SSL *ssl) {
  if (ssl == NULL) {
    printf("  %s: no SSL\n", where);
    return;
  }

  SSL_CTX *ctx = SSL_get_SSL_CTX(ssl);
  int *calls = SSL_get_ex_data(ssl, ssl_index);
  BIO *bio = SSL_get_rbio(ssl);
  ++*calls;
  SSL_set_ex_data(ssl, ssl_index, calls);
  SSL_CTX_set_ex_data(ctx, ctx_index, SSL_CTX_get_ex_data(ctx, ctx_index));
  SSL_set_options(ssl, SSL_OP_NO_COMPRESSION);
  SSL_CTX_set_timeout(ctx, SSL_CTX_get_timeout(ctx));
  SSL_up_ref(ssl);
  SSL_free(ssl);
  SSL_CTX_up_ref(ctx);
  SSL_CTX_free(ctx);

  printf("  %s: %s, %s, context \"%s\", BIO %s, verify mode %d, pending %d\n",
         where, SSL_is_server(ssl) ? "server" : "client",
         SSL_in_init(ssl) ? "in handshake" : "not in handshake",
         (const char *)SSL_CTX_get_ex_data(ctx, ctx_index),
         bio && bio == SSL_get_wbio(ssl) ? "present" : "missing",
         SSL_get_verify_mode(ssl), SSL_pending(ssl));
}

static void connect_pair(SSL *client, SSL *server) {
  BIO *client_bio, *server_bio;
  check(BIO_new_bio_pair(&client_bio, 0, &server_bio, 0), "BIO pair");
  SSL_set_bio(client, client_bio, client_bio);
  SSL_set_bio(server, server_bio, server_bio);
  SSL_set_connect_state(client);
  SSL_set_accept_state(server);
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

/** Make a connection between two other objects, and send something over it. */
static int plain_connection(void) {
  SSL *client = SSL_new(plain_client), *server = SSL_new(plain_server);
  char buffer[8] = {0};
  connect_pair(client, server);
  int ok = handshake(client, server) && SSL_write(client, "hello", 5) == 5 &&
           SSL_read(server, buffer, sizeof(buffer)) == 5 &&
           strcmp(buffer, "hello") == 0;
  SSL_free(client);
  SSL_free(server);
  return ok;
}

static int client_hello(SSL *ssl, int *alert, void *arg) {
  (void)alert;
  poke("client hello", ssl);
  printf("  argument %s\n", (const char *)arg);
  return SSL_CLIENT_HELLO_SUCCESS;
}

static int servername(SSL *ssl, int *alert, void *arg) {
  (void)alert;
  (void)arg;
  poke("server name", ssl);
  printf("  asked for %s\n",
         SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name));
  printf("  connection inside a callback: %d\n", plain_connection());
  /* This changes nothing, and takes no references. */
  SSL_set_bio(ssl, SSL_get_rbio(ssl), SSL_get_wbio(ssl));
  poke("server name, afterwards", ssl);
  return SSL_TLSEXT_ERR_OK;
}

static int certificate(SSL *ssl, void *arg) {
  (void)arg;
  poke("certificate", ssl);
  return 1;
}

static int alpn(SSL *ssl, const unsigned char **out, unsigned char *out_len,
                const unsigned char *in, unsigned int in_len, void *arg) {
  (void)in_len;
  (void)arg;
  poke("ALPN", ssl);
  *out = in + 1;
  *out_len = in[0];
  return SSL_TLSEXT_ERR_OK;
}

static int verify(int ok, X509_STORE_CTX *store) {
  if (X509_STORE_CTX_get_error_depth(store) == 0) {
    SSL *ssl =
        X509_STORE_CTX_get_ex_data(store, SSL_get_ex_data_X509_STORE_CTX_idx());
    SSL_set_bio(ssl, SSL_get_rbio(ssl), SSL_get_wbio(ssl));
    poke("verify", X509_STORE_CTX_get_ex_data(
                       store, SSL_get_ex_data_X509_STORE_CTX_idx()));
  }
  return ok;
}

static int new_session(SSL *ssl, SSL_SESSION *session) {
  (void)session;
  poke("new session", ssl);
  return 0;
}

static int sessions_removed;

static void remove_session(SSL_CTX *ctx, SSL_SESSION *session) {
  unsigned int len;
  SSL_SESSION_get_id(session, &len);
  sessions_removed += len > 0;
  SSL_CTX_set_timeout(ctx, SSL_CTX_get_timeout(ctx));
  printf("  session removed from context \"%s\"\n",
         (const char *)SSL_CTX_get_ex_data(ctx, ctx_index));
}

static SSL_CTX *new_context(const SSL_METHOD *method, const char *name,
                            int version) {
  SSL_CTX *ctx = SSL_CTX_new(method);
  check(ctx != NULL, "SSL_CTX_new");
  SSL_CTX_set_ex_data(ctx, ctx_index, (void *)name);
  SSL_CTX_set_min_proto_version(ctx, version);
  SSL_CTX_set_max_proto_version(ctx, version);
  check(SSL_CTX_load_verify_locations(ctx, "test-ca/rsa/ca.cert", NULL), "CA");
  check(SSL_CTX_use_certificate_chain_file(ctx, "test-ca/rsa/server.cert"),
        "certificate");
  check(SSL_CTX_use_PrivateKey_file(ctx, "test-ca/rsa/server.key",
                                    SSL_FILETYPE_PEM),
        "key");
  return ctx;
}

static void callbacks(int version) {
  printf("callbacks (%s)\n", version == TLS1_3_VERSION ? "1.3" : "1.2");
  int client_calls = 0, server_calls = 0;
  SSL_CTX *client_ctx = new_context(TLS_client_method(), "client", version);
  SSL_CTX *server_ctx = new_context(TLS_server_method(), "server", version);

  SSL_CTX_set_client_hello_cb(server_ctx, client_hello, "given");
  SSL_CTX_set_tlsext_servername_callback(server_ctx, servername);
  SSL_CTX_set_cert_cb(server_ctx, certificate, NULL);
  SSL_CTX_set_alpn_select_cb(server_ctx, alpn, NULL);
  SSL_CTX_set_verify(client_ctx, SSL_VERIFY_PEER, verify);
  if (version == TLS1_2_VERSION) {
    // stored during the handshake, without tickets
    SSL_CTX_set_options(server_ctx, SSL_OP_NO_TICKET);
    SSL_CTX_set_session_id_context(server_ctx, (const unsigned char *)"x", 1);
    SSL_CTX_sess_set_new_cb(server_ctx, new_session);
    SSL_CTX_sess_set_remove_cb(server_ctx, remove_session);
  }

  SSL *client = SSL_new(client_ctx), *server = SSL_new(server_ctx);
  SSL_set_ex_data(client, ssl_index, &client_calls);
  SSL_set_ex_data(server, ssl_index, &server_calls);
  SSL_set_tlsext_host_name(client, "localhost");
  // OpenSSL runs the ALPN callback at another point in TLS1.2
  if (version == TLS1_3_VERSION) {
    SSL_set_alpn_protos(client, (const unsigned char *)"\x02hi", 3);
  }
  connect_pair(client, server);
  printf("  connected: %d\n", handshake(client, server));
  printf("  callbacks: client %d, server %d\n", client_calls, server_calls);

  // The connections keep the contexts alive, so the last one tells us about
  // the sessions it drops.
  SSL_CTX_free(client_ctx);
  SSL_CTX_free(server_ctx);
  SSL_free(client);
  printf("  freeing the server\n");
  SSL_free(server);
  printf("  sessions removed: %d\n", sessions_removed);
}

enum { THREADS = 8, CONNECTIONS = 50 };

static void *run_thread(void *arg) {
  int *ok = arg;
  for (int i = 0; i < CONNECTIONS; i++) {
    *ok += plain_connection();
  }
  return NULL;
}

static void threads(void) {
  pthread_t thread[THREADS];
  int ok[THREADS] = {0}, total = 0;
  for (int i = 0; i < THREADS; i++) {
    check(pthread_create(&thread[i], NULL, run_thread, &ok[i]) == 0, "thread");
  }
  for (int i = 0; i < THREADS; i++) {
    pthread_join(thread[i], NULL);
    total += ok[i];
  }
  printf("connections from %d threads sharing contexts: %d\n", THREADS, total);
}

int main(void) {
  ssl_index = SSL_get_ex_new_index(0, NULL, NULL, NULL, NULL);
  ctx_index = SSL_CTX_get_ex_new_index(0, NULL, NULL, NULL, NULL);
  plain_client = new_context(TLS_client_method(), "plain", 0);
  plain_server = new_context(TLS_server_method(), "plain", 0);

  callbacks(TLS1_2_VERSION);
  callbacks(TLS1_3_VERSION);
  threads();

  SSL_CTX_free(plain_client);
  SSL_CTX_free(plain_server);
  return 0;
}
