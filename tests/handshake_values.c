/**
 * Randoms of connections, and key updates in TLS 1.3, which must print the same
 * with OpenSSL's libssl and with ours, for 3.0, 3.5 and 4.0.
 *
 * Randoms are compared with each other and never printed. Each function that a
 * version does not have would need an #if OPENSSL_VERSION_NUMBER; all of these
 * exist in 3.0. NULL is left out: OpenSSL 3.0 crashes for some of it, and 3.5
 * and 4.0 differ from 3.0 for the rest.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/err.h>
#include <openssl/ssl.h>

static void check(int ok, const char *what) {
  if (!ok) {
    printf("FAILED: %s\n", what);
    exit(1);
  }
}

/** The text of the oldest error, which the caller has just caused. */
static const char *reason(void) {
  unsigned long err = ERR_get_error();
  const char *text = ERR_reason_error_string(err);
  ERR_clear_error();
  return text != NULL ? text : "(no text)";
}

static int all_zero(const unsigned char *bytes, size_t len) {
  for (size_t i = 0; i < len; i++) {
    if (bytes[i] != 0) {
      return 0;
    }
  }
  return 1;
}

struct randoms {
  unsigned char client[32], server[32];
};

/** Both randoms, as the connection has them. */
static void fetch(SSL *ssl, struct randoms *out) {
  check(SSL_get_client_random(ssl, out->client, sizeof out->client) == 32,
        "client random length");
  check(SSL_get_server_random(ssl, out->server, sizeof out->server) == 32,
        "server random length");
}

/** What one side knows, without printing any random. */
static void print_known(const char *label, SSL *ssl) {
  struct randoms r;
  fetch(ssl, &r);
  printf("%s: client random zero %d, server random zero %d\n", label,
         all_zero(r.client, 32), all_zero(r.server, 32));
}

/** Both sides, compared with each other. */
static void print_randoms(const char *label, SSL *client, SSL *server) {
  struct randoms c, s;
  fetch(client, &c);
  fetch(server, &s);
  printf("%s:\n", label);
  printf("  client random: same on both sides %d, zero %d\n",
         memcmp(c.client, s.client, 32) == 0, all_zero(c.client, 32));
  printf("  server random: same on both sides %d, zero %d\n",
         memcmp(c.server, s.server, 32) == 0, all_zero(c.server, 32));
  printf("  client and server random differ %d\n",
         memcmp(c.client, c.server, 32) != 0);
}

/** The lengths, and the cut-off at 32 bytes, for both forms of the call. */
static void print_lengths(SSL *ssl) {
  unsigned char full[32], part[5], big[100];
  memset(big, 0xaa, sizeof big);
  size_t all = SSL_get_client_random(ssl, full, sizeof full);
  size_t asked = SSL_get_client_random(ssl, NULL, 0);
  size_t prefix = SSL_get_client_random(ssl, part, sizeof part);
  size_t long_len = SSL_get_client_random(ssl, big, sizeof big);
  printf("client random lengths: %zu %zu %zu %zu\n", all, asked, prefix,
         long_len);
  printf("  prefix matches %d, bytes after 32 untouched %d\n",
         memcmp(part, full, sizeof part) == 0,
         big[32] == 0xaa && big[99] == 0xaa);
}

static SSL_CTX *server_context(int version, const char *groups) {
  SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
  check(ctx != NULL, "SSL_CTX_new");
  check(SSL_CTX_use_certificate_chain_file(ctx, "test-ca/rsa/server.cert") == 1,
        "certificate");
  check(SSL_CTX_use_PrivateKey_file(ctx, "test-ca/rsa/server.key",
                                    SSL_FILETYPE_PEM) == 1,
        "private key");
  check(SSL_CTX_set_min_proto_version(ctx, version) == 1, "server minimum");
  check(SSL_CTX_set_max_proto_version(ctx, version) == 1, "server maximum");
  if (groups != NULL) {
    check(SSL_CTX_set1_groups_list(ctx, groups) == 1, "server groups");
  }
  return ctx;
}

static SSL_CTX *client_context(int version, const char *groups) {
  SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
  check(ctx != NULL, "SSL_CTX_new");
  check(SSL_CTX_set_min_proto_version(ctx, version) == 1, "client minimum");
  check(SSL_CTX_set_max_proto_version(ctx, version) == 1, "client maximum");
  SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
  if (groups != NULL) {
    check(SSL_CTX_set1_groups_list(ctx, groups) == 1, "client groups");
  }
  return ctx;
}

struct pair {
  SSL *client, *server;
};

/** A connection between two memory BIOs. `pipe` is the size of each direction,
 * 0 for the default. */
static struct pair new_pair(SSL_CTX *client_ctx, SSL_CTX *server_ctx,
                            size_t pipe) {
  struct pair p;
  BIO *client_bio, *server_bio;
  p.client = SSL_new(client_ctx);
  p.server = SSL_new(server_ctx);
  check(p.client != NULL && p.server != NULL, "SSL_new");
  check(BIO_new_bio_pair(&client_bio, pipe, &server_bio, pipe) == 1,
        "BIO pair");
  SSL_set_bio(p.client, client_bio, client_bio);
  SSL_set_bio(p.server, server_bio, server_bio);
  SSL_set_connect_state(p.client);
  SSL_set_accept_state(p.server);
  check(SSL_set_tlsext_host_name(p.client, "localhost") == 1, "host name");
  return p;
}

static void free_pair(struct pair p) {
  SSL_free(p.client);
  SSL_free(p.server);
  ERR_clear_error();
}

/** Shut both sides down before they go, which keeps the session that the
 * connection made. */
static void close_pair(struct pair p) {
  SSL_shutdown(p.client);
  SSL_shutdown(p.server);
  free_pair(p);
}

static int handshake(struct pair p) {
  int client_done = 0, server_done = 0;
  for (int i = 0; i < 2000 && !(client_done && server_done); i++) {
    client_done = client_done || SSL_do_handshake(p.client) == 1;
    server_done = server_done || SSL_do_handshake(p.server) == 1;
  }
  ERR_clear_error();
  return client_done && server_done;
}

/** Write `text` on one side, and read what the other side gets. */
static void send_text(const char *label, SSL *from, SSL *to, const char *text) {
  char buffer[64] = {0};
  int wrote = SSL_write(from, text, (int)strlen(text));
  int got = SSL_read(to, buffer, sizeof buffer);
  ERR_clear_error();
  printf("%s: wrote %d, read %d", label, wrote, got);
  if (got > 0) {
    printf(" \"%.*s\"", got, buffer);
  }
  printf("\n");
}

static void show_update(const char *label, SSL *ssl) {
  printf("%s: update type %d, in init %d, init finished %d\n", label,
         SSL_get_key_update_type(ssl), SSL_in_init(ssl),
         SSL_is_init_finished(ssl));
}

static void show_key_update(const char *label, SSL *ssl, int type) {
  int r = SSL_key_update(ssl, type);
  const char *why = r == 1 ? "" : reason();
  printf("%s: %d %s\n", label, r, why);
}

/** TLS 1.3 with a HelloRetryRequest: the client's group is not the server's. */
static void hello_retry(void) {
  printf("hello retry request, TLS 1.3\n");
  // The client sends a key share for its first group only, so the server must
  // ask for X25519.
  SSL_CTX *client_ctx = client_context(TLS1_3_VERSION, "P-256:X25519");
  SSL_CTX *server_ctx = server_context(TLS1_3_VERSION, "X25519");
  struct pair p = new_pair(client_ctx, server_ctx, 0);

  print_known("  client before hello", p.client);
  print_known("  server before hello", p.server);
  printf("  client: %d\n", SSL_do_handshake(p.client));
  print_known("  client after hello", p.client);
  printf("  server: %d\n", SSL_do_handshake(p.server));
  // The server has sent its retry request, and has not made a ServerHello yet.
  print_known("  server after retry request", p.server);
  printf("  client: %d\n", SSL_do_handshake(p.client));
  print_known("  client after retry request", p.client);
  check(handshake(p), "hello retry handshake");
  ERR_clear_error();
  print_randoms("  connected", p.client, p.server);
  print_lengths(p.client);
  printf("  version %s\n", SSL_get_version(p.client));
  free_pair(p);
  SSL_CTX_free(client_ctx);
  SSL_CTX_free(server_ctx);
}

/** TLS 1.2, with its key update error, and a resumed connection that is new. */
static void tls12(void) {
  printf("TLS 1.2\n");
  SSL_CTX *server_ctx = server_context(TLS1_2_VERSION, NULL);
  check(SSL_CTX_set_options(server_ctx, SSL_OP_NO_TICKET) != 0, "no tickets");
  SSL_CTX *client_ctx = client_context(TLS1_2_VERSION, NULL);

  struct pair p = new_pair(client_ctx, server_ctx, 0);
  print_known("  client before hello", p.client);
  print_known("  server before hello", p.server);
  check(handshake(p), "TLS 1.2 handshake");
  print_randoms("  connected", p.client, p.server);
  print_lengths(p.server);
  show_key_update("  key update requested", p.client, SSL_KEY_UPDATE_REQUESTED);
  show_key_update("  key update not requested", p.client,
                  SSL_KEY_UPDATE_NOT_REQUESTED);
  show_update("  after errors", p.client);
  struct randoms first;
  fetch(p.client, &first);
  SSL_SESSION *session = SSL_get1_session(p.client);
  check(session != NULL, "session");
  close_pair(p);

  struct pair q = new_pair(client_ctx, server_ctx, 0);
  check(SSL_set_session(q.client, session) == 1, "SSL_set_session");
  check(handshake(q), "resumed handshake");
  printf("resumed: client %d, server %d\n", SSL_session_reused(q.client),
         SSL_session_reused(q.server));
  print_randoms("  resumed connection", q.client, q.server);
  struct randoms second;
  fetch(q.client, &second);
  printf("  new randoms: client %d, server %d\n",
         memcmp(first.client, second.client, 32) != 0,
         memcmp(first.server, second.server, 32) != 0);
  SSL_SESSION_free(session);
  free_pair(q);
  SSL_CTX_free(client_ctx);
  SSL_CTX_free(server_ctx);
}

/** The errors of SSL_key_update while the handshake is under way, and a bad
 * type. */
static void errors_in_handshake(void) {
  printf("key update errors, TLS 1.3\n");
  SSL_CTX *client_ctx = client_context(TLS1_3_VERSION, NULL);
  SSL_CTX *server_ctx = server_context(TLS1_3_VERSION, NULL);
  struct pair p = new_pair(client_ctx, server_ctx, 0);

  show_key_update("  client before hello", p.client, SSL_KEY_UPDATE_REQUESTED);
  check(SSL_do_handshake(p.client) == -1, "client hello");
  show_key_update("  client after hello", p.client, SSL_KEY_UPDATE_REQUESTED);
  check(SSL_do_handshake(p.server) == -1, "server flight");
  show_key_update("  server before finished", p.server,
                  SSL_KEY_UPDATE_REQUESTED);
  show_update("  server before finished", p.server);
  check(handshake(p), "handshake");
  show_key_update("  bad type", p.client, 2);
  show_key_update("  bad type, negative", p.client, -1);
  free_pair(p);
  SSL_CTX_free(client_ctx);
  SSL_CTX_free(server_ctx);
}

/** TLS 1.3 resumed with a ticket, which is new randoms. */
static void resumed13(void) {
  printf("resumed connection, TLS 1.3\n");
  SSL_CTX *client_ctx = client_context(TLS1_3_VERSION, NULL);
  SSL_CTX *server_ctx = server_context(TLS1_3_VERSION, NULL);

  struct pair p = new_pair(client_ctx, server_ctx, 0);
  check(handshake(p), "first handshake");
  // The client gets its tickets when it reads.
  char buffer[8];
  SSL_read(p.client, buffer, sizeof buffer);
  ERR_clear_error();
  SSL_SESSION *session = SSL_get1_session(p.client);
  check(session != NULL, "ticket");
  struct randoms first;
  fetch(p.client, &first);
  close_pair(p);

  struct pair q = new_pair(client_ctx, server_ctx, 0);
  check(SSL_set_session(q.client, session) == 1, "SSL_set_session");
  check(handshake(q), "resumed handshake");
  printf("resumed: client %d, server %d\n", SSL_session_reused(q.client),
         SSL_session_reused(q.server));
  print_randoms("  resumed connection", q.client, q.server);
  struct randoms second;
  fetch(q.client, &second);
  printf("  new randoms: client %d, server %d\n",
         memcmp(first.client, second.client, 32) != 0,
         memcmp(first.server, second.server, 32) != 0);
  SSL_SESSION_free(session);
  free_pair(q);
  SSL_CTX_free(client_ctx);
  SSL_CTX_free(server_ctx);
}

/** Key updates of both types from both sides, with data in both directions
 * after each. */
static void key_updates(void) {
  printf("key updates, TLS 1.3\n");
  SSL_CTX *client_ctx = client_context(TLS1_3_VERSION, NULL);
  SSL_CTX *server_ctx = server_context(TLS1_3_VERSION, NULL);
  struct pair p = new_pair(client_ctx, server_ctx, 0);
  check(handshake(p), "handshake");
  show_update("  client", p.client);
  show_update("  server", p.server);

  show_key_update("  client requests", p.client, SSL_KEY_UPDATE_REQUESTED);
  show_update("  client, waiting", p.client);
  send_text("  client to server", p.client, p.server, "one");
  show_update("  client, sent", p.client);
  show_update("  server, after its read", p.server);
  send_text("  server to client", p.server, p.client, "two");

  show_key_update("  server does not request", p.server,
                  SSL_KEY_UPDATE_NOT_REQUESTED);
  show_update("  server, waiting", p.server);
  printf("  server do_handshake: %d\n", SSL_do_handshake(p.server));
  show_update("  server, sent", p.server);
  send_text("  client to server", p.client, p.server, "three");
  send_text("  server to client", p.server, p.client, "four");

  show_key_update("  client does not request", p.client,
                  SSL_KEY_UPDATE_NOT_REQUESTED);
  printf("  client do_handshake: %d\n", SSL_do_handshake(p.client));
  send_text("  client to server", p.client, p.server, "five");
  send_text("  server to client", p.server, p.client, "six");

  show_key_update("  server requests", p.server, SSL_KEY_UPDATE_REQUESTED);
  send_text("  server to client", p.server, p.client, "seven");
  send_text("  client to server", p.client, p.server, "eight");
  send_text("  server to client", p.server, p.client, "nine");
  send_text("  client to server", p.client, p.server, "ten");
  show_update("  client, at the end", p.client);
  show_update("  server, at the end", p.server);

  free_pair(p);
  SSL_CTX_free(client_ctx);
  SSL_CTX_free(server_ctx);
}

/**
 * A key update whose message does not fit in the BIO. The update must be sent
 * once, when the write is repeated, and the data after it must arrive.
 */
static void blocked_update(void) {
  printf("key update with a blocked message, TLS 1.3\n");
  SSL_CTX *client_ctx = client_context(TLS1_3_VERSION, NULL);
  SSL_CTX *server_ctx = server_context(TLS1_3_VERSION, NULL);
  // Each direction holds 4096 bytes.
  struct pair p = new_pair(client_ctx, server_ctx, 4096);
  check(handshake(p), "handshake");

  // A record of 4082 bytes leaves less than the 27 bytes of a KeyUpdate.
  static char fill[4060];
  memset(fill, 'f', sizeof fill);
  printf("  fill: %d\n", SSL_write(p.client, fill, (int)sizeof fill));
  show_key_update("  client requests", p.client, SSL_KEY_UPDATE_REQUESTED);
  int blocked = SSL_write(p.client, "after the update", 16);
  int error = SSL_get_error(p.client, blocked);
  ERR_clear_error();
  printf("  write while the message waits: %d, want write %d\n", blocked,
         error == SSL_ERROR_WANT_WRITE);
  printf("  update type after the blocked write: %d\n",
         SSL_get_key_update_type(p.client));

  // The server reads what fits, and does not see the update yet.
  size_t got = 0;
  for (;;) {
    char buffer[4096];
    int r = SSL_read(p.server, buffer, sizeof buffer);
    if (r <= 0) {
      break;
    }
    got += (size_t)r;
  }
  ERR_clear_error();
  printf("  server read before the retry: %zu bytes\n", got);

  int wrote = SSL_write(p.client, "after the update", 16);
  printf("  retry: %d\n", wrote);
  char buffer[64] = {0};
  int received = SSL_read(p.server, buffer, sizeof buffer);
  ERR_clear_error();
  printf("  server read: %d \"%.*s\"\n", received, received > 0 ? received : 0,
         buffer);
  send_text("  server to client", p.server, p.client, "after");
  show_update("  client, at the end", p.client);
  show_update("  server, at the end", p.server);
  free_pair(p);
  SSL_CTX_free(client_ctx);
  SSL_CTX_free(server_ctx);
}

int main(void) {
  hello_retry();
  tls12();
  errors_in_handshake();
  resumed13();
  key_updates();
  blocked_update();
  return 0;
}
