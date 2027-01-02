/**
 * Threads that connect with one SSL_CTX, while another thread changes settings
 * of that SSL_CTX, as a server does when it reloads something. All connections
 * must end, and nothing may wait forever. The output must be the same with
 * OpenSSL's libssl and with ours.
 */

#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/ssl.h>

#define THREADS 4
#define CONNECTIONS 150

static SSL_CTX *client_ctx, *server_ctx;
static atomic_int running;

static void check(int ok, const char *what) {
  if (!ok) {
    printf("failed: %s\n", what);
    ERR_print_errors_fp(stdout);
    exit(1);
  }
}

static int connection(void) {
  SSL *client = SSL_new(client_ctx), *server = SSL_new(server_ctx);
  BIO *client_bio, *server_bio;
  check(client != NULL && server != NULL, "SSL_new");
  check(BIO_new_bio_pair(&client_bio, 0, &server_bio, 0) == 1, "BIO pair");
  SSL_set_bio(client, client_bio, client_bio);
  SSL_set_bio(server, server_bio, server_bio);
  SSL_set_connect_state(client);
  SSL_set_accept_state(server);
  int done = 0;
  for (int i = 0; i < 20 && !done; i++) {
    int c = SSL_do_handshake(client), s = SSL_do_handshake(server);
    done = c == 1 && s == 1;
  }
  ERR_clear_error();
  SSL_free(client);
  SSL_free(server);
  return done;
}

static void *connect_many(void *arg) {
  int *good = arg;
  for (int i = 0; i < CONNECTIONS; i++) {
    *good += connection();
  }
  return NULL;
}

/* Settings that do not change what the connections do. */
static void *change(void *arg) {
  (void)arg;
  while (atomic_load(&running)) {
    SSL_CTX_set_timeout(server_ctx, 300);
    SSL_CTX_set_timeout(client_ctx, 300);
    SSL_CTX_sess_set_cache_size(server_ctx, 1000);
    SSL_CTX_set_verify_depth(server_ctx, 5);
  }
  return NULL;
}

int main(void) {
  client_ctx = SSL_CTX_new(TLS_client_method());
  server_ctx = SSL_CTX_new(TLS_server_method());
  check(client_ctx != NULL && server_ctx != NULL, "SSL_CTX_new");
  check(SSL_CTX_use_certificate_chain_file(
            server_ctx, "test-ca/ecdsa-p256/server.cert") == 1,
        "certificate");
  check(SSL_CTX_use_PrivateKey_file(server_ctx, "test-ca/ecdsa-p256/server.key",
                                    SSL_FILETYPE_PEM) == 1,
        "key");

  pthread_t threads[THREADS], changer;
  int good[THREADS] = {0};
  atomic_store(&running, 1);
  check(pthread_create(&changer, NULL, change, NULL) == 0, "thread");
  for (int i = 0; i < THREADS; i++) {
    check(pthread_create(&threads[i], NULL, connect_many, &good[i]) == 0,
          "thread");
  }
  for (int i = 0; i < THREADS; i++) {
    pthread_join(threads[i], NULL);
    printf("thread %d: %d of %d connected\n", i, good[i], CONNECTIONS);
  }
  atomic_store(&running, 0);
  pthread_join(changer, NULL);
  SSL_CTX_free(client_ctx);
  SSL_CTX_free(server_ctx);
  return 0;
}
