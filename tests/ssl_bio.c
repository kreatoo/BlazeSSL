/**
 * `BIO_f_ssl` and the functions that make such a `BIO`.
 *
 * The output must be the same with OpenSSL's libssl and with ours.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/ssl.h>

static void check(int ok, const char *what) {
  if (!ok) {
    printf("failed: %s\n", what);
    ERR_print_errors_fp(stdout);
    exit(1);
  }
}

static SSL_CTX *context(const SSL_METHOD *method, int version) {
  SSL_CTX *ctx = SSL_CTX_new(method);
  check(ctx != NULL, "SSL_CTX_new");
  SSL_CTX_set_max_proto_version(ctx, version);
  check(SSL_CTX_use_certificate_chain_file(ctx, "test-ca/rsa/server.cert"),
        "certificate");
  check(SSL_CTX_use_PrivateKey_file(ctx, "test-ca/rsa/server.key",
                                    SSL_FILETYPE_PEM),
        "key");
  return ctx;
}

static void state(const char *what, BIO *bio, int ret) {
  printf("  %s: %d, retry %d read %d write %d special %d reason %d, error %d\n",
         what, ret, BIO_should_retry(bio) != 0, BIO_should_read(bio) != 0,
         BIO_should_write(bio) != 0, BIO_should_io_special(bio) != 0,
         BIO_get_retry_reason(bio), ERR_GET_REASON(ERR_peek_error()));
  ERR_clear_error();
}

static void handshake(BIO *client, BIO *server) {
  for (int i = 0; i < 5; i++) {
    state("client handshake", client, (int)BIO_do_handshake(client));
    state("server handshake", server, (int)BIO_do_handshake(server));
  }
}

static void exchange(BIO *client, BIO *server) {
  char buf[64] = {0};
  /* The size of tickets differs. */
  printf("  pending %d, flush %d\n", BIO_pending(server) > 0,
         (int)BIO_flush(client));
  state("read nothing", server, BIO_read(server, buf, sizeof(buf)));
  state("write", client, BIO_write(client, "hello world", 11));
  state("puts", client, BIO_puts(client, "again"));
  int ret = BIO_read(server, buf, 5);
  state("read", server, ret);
  printf("  got \"%.*s\", pending %d\n", ret > 0 ? ret : 0, buf,
         (int)BIO_pending(server));
  ret = BIO_read(server, buf, sizeof(buf));
  state("read", server, ret);
  printf("  got \"%.*s\", pending %d, wpending %d\n", ret > 0 ? ret : 0, buf,
         (int)BIO_pending(server), BIO_wpending(server) > 0);
  state("gets", server, BIO_gets(server, buf, sizeof(buf)));
}

/** Both sides with a `BIO` made by `BIO_new_ssl`, on top of a pair. */
static void pushed(int version) {
  printf("pushed, TLS 1.%d\n", version - TLS1_VERSION);
  SSL_CTX *server_ctx = context(TLS_server_method(), version);
  SSL_CTX *client_ctx = context(TLS_client_method(), version);
  SSL_CTX_set_mode(server_ctx, SSL_MODE_AUTO_RETRY);
  SSL_CTX_set_mode(client_ctx, SSL_MODE_AUTO_RETRY);
  BIO *client = BIO_new_ssl(client_ctx, 1);
  BIO *server = BIO_new_ssl(server_ctx, 0);
  check(client != NULL && server != NULL, "BIO_new_ssl");
  BIO *client_end, *server_end;
  check(BIO_new_bio_pair(&client_end, 0, &server_end, 0), "pair");
  check(BIO_push(client, client_end) == client, "push");
  check(BIO_push(server, server_end) == server, "push");

  SSL *ssl = NULL;
  printf("  get SSL %d", (int)BIO_get_ssl(client, &ssl));
  printf(", its BIO is the end %d, server %d, close %d, type %d %s\n",
         SSL_get_rbio(ssl) == client_end, SSL_is_server(ssl),
         (int)BIO_get_close(client), BIO_method_type(client) == BIO_TYPE_SSL,
         BIO_method_name(client));
  printf("  renegotiate bytes %ld", BIO_set_ssl_renegotiate_bytes(client, 100));
  printf(" %ld", BIO_set_ssl_renegotiate_bytes(client, 1L << 30));
  printf(" %ld", BIO_set_ssl_renegotiate_bytes(client, 1L << 30));
  printf(", count %ld\n", BIO_get_num_renegotiates(client));

  handshake(client, server);
  exchange(client, server);

  char byte;
  BIO_ssl_shutdown(client);
  state("read after shutdown", server, BIO_read(server, &byte, 1));
  if (OpenSSL_version_num() >= 0x30500000L) {
    printf("  eof %d\n", (int)BIO_eof(server));
  }
  state("shutdown state", server, SSL_get_shutdown(ssl));

  printf("  popped the end %d", BIO_pop(client) == client_end);
  printf(", SSL has a BIO %d\n", SSL_get_rbio(ssl) != NULL);
  BIO_free(client);
  BIO_free(client_end);
  BIO_free_all(server);
  SSL_CTX_free(server_ctx);
  SSL_CTX_free(client_ctx);
}

/** An `SSL` of the application, which has its own `BIO` already. This is what
 * Tcl does. */
static void own_ssl(int close) {
  printf("own SSL, close %d\n", close);
  SSL_CTX *server_ctx = context(TLS_server_method(), TLS1_3_VERSION);
  SSL_CTX *client_ctx = context(TLS_client_method(), TLS1_3_VERSION);
  SSL *server = SSL_new(server_ctx), *client = SSL_new(client_ctx);
  BIO *client_end, *server_end;
  check(BIO_new_bio_pair(&client_end, 0, &server_end, 0), "pair");
  SSL_set_bio(client, client_end, client_end);
  SSL_set_bio(server, server_end, server_end);
  BIO *client_bio = BIO_new(BIO_f_ssl()), *server_bio = BIO_new(BIO_f_ssl());
  SSL *none = NULL;
  printf("  without SSL: get %d, flush %d\n",
         (int)BIO_get_ssl(client_bio, &none), (int)BIO_flush(client_bio));
  ERR_clear_error();
  printf("  set %d %d\n", (int)BIO_set_ssl(client_bio, client, close),
         (int)BIO_set_ssl(server_bio, server, close));
  printf("  mode %d %d\n", (int)BIO_set_ssl_mode(client_bio, 1),
         (int)BIO_set_ssl_mode(server_bio, 0));
  printf("  next is the end %d\n", BIO_next(client_bio) == client_end);
  handshake(client_bio, server_bio);
  exchange(server_bio, client_bio);
  BIO_free_all(client_bio);
  BIO_free_all(server_bio);
  if (close == BIO_NOCLOSE) {
    printf("  still usable %d\n", SSL_write(client, "x", 1));
    SSL_free(client);
    SSL_free(server);
  }
  SSL_CTX_free(server_ctx);
  SSL_CTX_free(client_ctx);
  ERR_clear_error();
}

/** Start again on the same `BIO`s. */
static void reset(void) {
  printf("reset\n");
  SSL_CTX *server_ctx = context(TLS_server_method(), TLS1_2_VERSION);
  SSL_CTX *client_ctx = context(TLS_client_method(), TLS1_2_VERSION);
  BIO *client = BIO_new_ssl(client_ctx, 1),
      *server = BIO_new_ssl(server_ctx, 0);
  BIO *client_end, *server_end;
  check(BIO_new_bio_pair(&client_end, 0, &server_end, 0), "pair");
  BIO_push(client, client_end);
  BIO_push(server, server_end);
  handshake(client, server);
  printf("  reset %d %d\n", (int)BIO_reset(client), (int)BIO_reset(server));
  ERR_clear_error();
  handshake(client, server);
  printf("  copy session %d\n", BIO_ssl_copy_session_id(server, client));
  printf("  copy without SSL %d\n",
         BIO_ssl_copy_session_id(server, client_end));
  BIO_free_all(client);
  BIO_free_all(server);
  SSL_CTX_free(server_ctx);
  SSL_CTX_free(client_ctx);
  ERR_clear_error();
}

static void print_chain(const char *what, BIO *bio) {
  printf("  %s:", what);
  for (BIO *b = bio; b != NULL; b = BIO_next(b)) {
    printf(" %s", BIO_method_name(b));
  }
  printf("\n");
  BIO_free_all(bio);
}

static void connecting(void) {
  printf("connecting\n");
  SSL_CTX *ctx = context(TLS_client_method(), TLS1_3_VERSION);
  BIO *bio = BIO_new_ssl_connect(ctx);
  check(bio != NULL, "BIO_new_ssl_connect");
  printf("  host %d", (int)BIO_set_conn_hostname(bio, "127.0.0.1:1"));
  printf(" %s", BIO_get_conn_hostname(bio));
  printf(" port %s\n", BIO_get_conn_port(bio));
  printf("  connects %d\n", BIO_do_connect(bio) > 0);
  ERR_clear_error();
  print_chain("connect", bio);
  print_chain("buffered", BIO_new_buffer_ssl_connect(ctx));
  SSL_CTX_free(ctx);
}

int main(void) {
  pushed(TLS1_2_VERSION);
  pushed(TLS1_3_VERSION);
  own_ssl(BIO_CLOSE);
  own_ssl(BIO_NOCLOSE);
  reset();
  connecting();
  return 0;
}
