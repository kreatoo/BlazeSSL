/**
 * SSL_get_finished and SSL_get_peer_finished, for TLS 1.2 and TLS 1.3, full and
 * resumed handshakes, on both sides. The output must be the same with OpenSSL's
 * libssl and with ours, for OpenSSL 3.0, 3.5 and 4.0.
 *
 * The verify_data is random, so only what does not depend on it is printed:
 * its lengths, whether each side's copy matches the other side's, and what the
 * copies do with short and long buffers, NULL buffers, and SSL_clear.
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

struct pair {
  SSL_CTX *client_ctx;
  SSL_CTX *server_ctx;
  SSL *client;
  SSL *server;
  BIO *client_in;
  BIO *client_out;
  BIO *server_in;
  BIO *server_out;
};

static SSL_CTX *context(const SSL_METHOD *method, int version) {
  SSL_CTX *ctx = SSL_CTX_new(method);
  check(ctx != NULL, "SSL_CTX_new");
  check(SSL_CTX_set_min_proto_version(ctx, version), "min version");
  check(SSL_CTX_set_max_proto_version(ctx, version), "max version");
  return ctx;
}

static void pair_new(struct pair *p, int version, SSL_SESSION *session) {
  p->client_ctx = context(TLS_client_method(), version);
  p->server_ctx = context(TLS_server_method(), version);
  check(SSL_CTX_use_certificate_chain_file(p->server_ctx,
                                           "test-ca/rsa/server.cert"),
        "certificate");
  check(SSL_CTX_use_PrivateKey_file(p->server_ctx, "test-ca/rsa/server.key",
                                    SSL_FILETYPE_PEM),
        "key");
  p->client = SSL_new(p->client_ctx);
  p->server = SSL_new(p->server_ctx);
  check(p->client != NULL && p->server != NULL, "SSL_new");
  p->client_in = BIO_new(BIO_s_mem());
  p->client_out = BIO_new(BIO_s_mem());
  p->server_in = BIO_new(BIO_s_mem());
  p->server_out = BIO_new(BIO_s_mem());
  check(p->client_in && p->client_out && p->server_in && p->server_out, "bio");
  SSL_set_bio(p->client, p->client_in, p->client_out);
  SSL_set_connect_state(p->client);
  SSL_set_bio(p->server, p->server_in, p->server_out);
  SSL_set_accept_state(p->server);
  if (session != NULL) {
    check(SSL_set_session(p->client, session), "SSL_set_session");
  }
}

static void pair_free(struct pair *p) {
  SSL_free(p->client);
  SSL_free(p->server);
  SSL_CTX_free(p->client_ctx);
  SSL_CTX_free(p->server_ctx);
}

/** Move everything from one memory BIO to another. */
static void pump(BIO *from, BIO *to) {
  char buf[4096];
  int n;
  while ((n = BIO_read(from, buf, sizeof(buf))) > 0) {
    check(BIO_write(to, buf, n) == n, "pump");
  }
  ERR_clear_error();
}

static int handshake(struct pair *p) {
  for (int i = 0; i < 10; i++) {
    SSL_do_handshake(p->client);
    pump(p->client_out, p->server_in);
    SSL_do_handshake(p->server);
    pump(p->server_out, p->client_in);
    if (SSL_is_init_finished(p->client) && SSL_is_init_finished(p->server)) {
      return 1;
    }
  }
  return 0;
}

/** Application data both ways, which lets a TLS 1.3 server send its tickets. */
static void exchange(struct pair *p) {
  char b = 0;
  check(SSL_write(p->server, "x", 1) == 1, "server write");
  pump(p->server_out, p->client_in);
  check(SSL_read(p->client, &b, 1) == 1, "client read");
  check(SSL_write(p->client, "y", 1) == 1, "client write");
  pump(p->client_out, p->server_in);
  check(SSL_read(p->server, &b, 1) == 1, "server read");
}

/** Print whether two verify_data copies have the same length and bytes. */
static int same(const unsigned char *a, size_t alen, const unsigned char *b,
                size_t blen) {
  return alen == blen && memcmp(a, b, alen) == 0;
}

static void print_lengths(const char *label, struct pair *p) {
  unsigned char a[128], b[128];
  size_t sent_client = SSL_get_finished(p->client, a, sizeof(a));
  size_t peer_client = SSL_get_peer_finished(p->client, b, sizeof(b));
  printf("%s client sent %zu, peer %zu\n", label, sent_client, peer_client);
  size_t sent_server = SSL_get_finished(p->server, a, sizeof(a));
  size_t peer_server = SSL_get_peer_finished(p->server, b, sizeof(b));
  printf("%s server sent %zu, peer %zu\n", label, sent_server, peer_server);
}

/** The client's copy and the server's copy of each message agree. */
static void print_agreement(struct pair *p) {
  unsigned char client_sent[128], client_peer[128];
  unsigned char server_sent[128], server_peer[128];
  size_t n1 = SSL_get_finished(p->client, client_sent, sizeof(client_sent));
  size_t n2 =
      SSL_get_peer_finished(p->client, client_peer, sizeof(client_peer));
  size_t n3 = SSL_get_finished(p->server, server_sent, sizeof(server_sent));
  size_t n4 =
      SSL_get_peer_finished(p->server, server_peer, sizeof(server_peer));
  printf("client sent is server peer: %d\n",
         same(client_sent, n1, server_peer, n4));
  printf("server sent is client peer: %d\n",
         same(server_sent, n3, client_peer, n2));
  printf("client sent and server sent differ: %d\n",
         !same(client_sent, n1, server_sent, n3));
}

/** Buffers: a short one gets a prefix, a long one gets the length and no more.
 */
static void print_buffers(struct pair *p) {
  unsigned char full[128];
  size_t len = SSL_get_finished(p->client, full, sizeof(full));

  unsigned char shortbuf[4] = {0xee, 0xee, 0xee, 0xee};
  size_t n = SSL_get_finished(p->client, shortbuf, sizeof(shortbuf));
  printf("short buffer: length %zu, same length %d, prefix %d\n", n, n == len,
         memcmp(shortbuf, full, sizeof(shortbuf)) == 0);

  unsigned char longbuf[128];
  memset(longbuf, 0xee, sizeof(longbuf));
  n = SSL_get_finished(p->client, longbuf, sizeof(longbuf));
  int tail = 1;
  for (size_t i = len; i < sizeof(longbuf); i++) {
    tail = tail && longbuf[i] == 0xee;
  }
  printf("long buffer: length %zu, same length %d, tail untouched %d\n", n,
         n == len, tail);

  n = SSL_get_finished(p->client, longbuf, 0);
  printf("zero length: %zu, same length %d\n", n, n == len);
  n = SSL_get_finished(p->client, NULL, 0);
  printf("null buffer, zero length: %zu, same length %d\n", n, n == len);
  n = SSL_get_peer_finished(p->server, NULL, 0);
  printf("peer null buffer, zero length: %zu\n", n);
}

static void full_and_resumed(int version, const char *name) {
  printf("%s\n", name);
  struct pair p;
  pair_new(&p, version, NULL);

  print_lengths("before", &p);
  check(SSL_do_handshake(p.client) <= 0, "first client call");
  pump(p.client_out, p.server_in);
  print_lengths("after the client hello", &p);
  SSL_do_handshake(p.server);
  pump(p.server_out, p.client_in);
  print_lengths("after the server flight", &p);

  check(handshake(&p), "handshake");
  print_lengths("after the handshake", &p);
  print_agreement(&p);
  print_buffers(&p);
  printf("reused %d\n", SSL_session_reused(p.client));
  exchange(&p);
  SSL_SESSION *session = SSL_get1_session(p.client);
  pair_free(&p);

  if (session == NULL) {
    printf("no session\n");
    return;
  }
  pair_new(&p, version, session);
  check(handshake(&p), "resumed handshake");
  printf("resumed: reused %d, %d\n", SSL_session_reused(p.client),
         SSL_session_reused(p.server));
  print_lengths("resumed", &p);
  print_agreement(&p);

  check(SSL_clear(p.client) == 1, "SSL_clear");
  print_lengths("after SSL_clear", &p);
  pair_free(&p);
  SSL_SESSION_free(session);
}

int main(void) {
  full_and_resumed(TLS1_2_VERSION, "TLS 1.2");
  full_and_resumed(TLS1_3_VERSION, "TLS 1.3");
  return 0;
}
