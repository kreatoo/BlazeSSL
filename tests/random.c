/**
 * Makes random calls on connections, and prints a digest of what happened to
 * each. Run it with the number of a connection to see all of its calls.
 *
 * The output must be the same with OpenSSL's libssl and with ours.
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/err.h>
#include <openssl/ssl.h>

#define CONNECTIONS 2000
#define CALLS 80
#define LARGEST 40000

struct side {
  const char *name;
  SSL *ssl;
  BIO *bio, *other;
  /* how much was written, and the length of a write that must be repeated */
  size_t written;
  int unfinished;
  /* how much was read */
  size_t read;
  int write_failed, closed;
};

static uint64_t state, digest;
static int verbose;

static void check(int ok, const char *what) {
  if (!ok) {
    printf("failed: %s\n", what);
    ERR_print_errors_fp(stdout);
    exit(1);
  }
}

/** The same numbers on every system, unlike `rand`. */
static unsigned int pick(unsigned int below) {
  state ^= state << 13;
  state ^= state >> 7;
  state ^= state << 17;
  return (unsigned int)(state >> 20) % below;
}

static void record(const char *line) {
  if (verbose)
    fputs(line, stdout);
  for (; *line; line++)
    digest = (digest ^ (uint8_t)*line) * 0x100000001b3;
}

/** What each side sends: any byte lost, repeated or moved is noticed. */
static uint8_t stream(size_t position) {
  return (uint8_t)(position * 31 + position / 251 + position / 65521);
}

/**
 * OpenSSL before 3.2. Ours is like the newer releases where they differ, and
 * docs/PLAN.md lists the differences that this test leaves out.
 */
static int old(void) { return OpenSSL_version_num() < 0x30200000L; }

static void outcome(struct side *side, const char *what, int asked, int ret) {
  char line[256];
  int error = SSL_get_error(side->ssl, ret);
  int waiting = error == SSL_ERROR_WANT_READ || error == SSL_ERROR_WANT_WRITE;
  int closed = SSL_get_shutdown(side->ssl) & SSL_RECEIVED_SHUTDOWN;
  unsigned long code = ERR_get_error();
  snprintf(
      line, sizeof(line),
      "  %s %s %d: %d error %d want %d shutdown %d queue %d pending %d %d "
      "in init %d\n",
      side->name, what, asked, ret, error,
      old() && !waiting ? 0 : SSL_want(side->ssl), SSL_get_shutdown(side->ssl),
      code ? ERR_GET_REASON(code) : 0, SSL_pending(side->ssl),
      old() && closed ? 0 : SSL_has_pending(side->ssl), SSL_in_init(side->ssl));
  ERR_clear_error();
  record(line);
}

static int length(void) {
  switch (pick(4)) {
  case 0:
    return (int)pick(4);
  case 1:
    return 16380 + (int)pick(10);
  case 2:
    return (int)pick(LARGEST);
  default:
    return (int)pick(500);
  }
}

static void do_write(struct side *side) {
  static uint8_t data[LARGEST + 1000];
  int len = side->unfinished ? side->unfinished : length();
  /* a write may be repeated with more data, and rarely someone gets it wrong */
  if (side->unfinished && pick(4) == 0)
    len += (int)pick(1000);
  if (side->unfinished && pick(100) == 0)
    len /= 2;
  /*
   * On a broken connection, OpenSSL 3 confuses an alert that it could not send
   * with a write to repeat, and has another error for writes shorter than that.
   */
  if (SSL_in_init(side->ssl) && len < 2)
    len = 2;
  if (len > (int)sizeof(data))
    len = sizeof(data);
  for (int i = 0; i < len; i++)
    data[i] = stream(side->written + i);

  int ret = SSL_write(side->ssl, data, len);
  int again = ret <= 0 && SSL_get_error(side->ssl, ret) == SSL_ERROR_WANT_WRITE;
  outcome(side, "write", len, ret);
  /* the caller may have thought of other data, but not of other bytes */
  memset(data, 0, sizeof(data));
  side->unfinished = again ? len : 0;
  if (len > 0)
    side->write_failed = ret <= 0;
  if (ret > 0)
    side->written += ret;
}

static void do_read(struct side *side, int peek) {
  static uint8_t data[LARGEST];
  int len = length();
  int ret =
      peek ? SSL_peek(side->ssl, data, len) : SSL_read(side->ssl, data, len);
  for (int i = 0; i < ret; i++) {
    check(data[i] == stream(side->read + i), "the data is wrong");
  }
  if (ret > 0 && !peek)
    side->read += ret;
  outcome(side, peek ? "peek" : "read", len, ret);
}

static void step(struct side *side) {
  unsigned int choice = pick(200);
  if (choice < 90) {
    do_read(side, 0);
  } else if (choice < 105) {
    do_read(side, 1);
  } else if (choice < 194) {
    do_write(side);
  } else if (choice < 197) {
    /* here 3.0 breaks the connection */
    if (old() && side->write_failed)
      return;
    /* An ignored end of file makes OpenSSL forget that it has sent its
     * `close_notify`. It sends another, which rustls refuses to do. */
    if (side->closed && !(SSL_get_shutdown(side->ssl) & SSL_SENT_SHUTDOWN))
      return;
    side->closed = 1;
    outcome(side, "shutdown", 0, SSL_shutdown(side->ssl));
  } else if (choice < 198) {
    /*
     * In both directions, because OpenSSL answers this with an alert, and
     * rustls has no way to do that.
     */
    record("  end of file\n");
    BIO_shutdown_wr(side->bio);
    BIO_shutdown_wr(side->other);
  } else {
    outcome(side, "handshake", 0, SSL_do_handshake(side->ssl));
  }
}

static void connection(SSL_CTX *client_ctx, SSL_CTX *server_ctx, int number) {
  static const size_t sizes[] = {600, 5000, 17000, 40000, 100000};
  struct side client = {.name = "client", .ssl = SSL_new(client_ctx)};
  struct side server = {.name = "server", .ssl = SSL_new(server_ctx)};

  state = 0x9e3779b97f4a7c15 * (uint64_t)(number + 1);
  digest = 0xcbf29ce484222325;
  size_t size = sizes[pick(5)];
  check(BIO_new_bio_pair(&client.bio, size, &server.bio, size), "BIO pair");
  client.other = server.bio;
  server.other = client.bio;
  SSL_set_bio(client.ssl, client.bio, client.bio);
  SSL_set_bio(server.ssl, server.bio, server.bio);
  SSL_set_connect_state(client.ssl);
  SSL_set_accept_state(server.ssl);

  /* The sizes of handshake messages differ, so start when they are gone. */
  int client_done = 0, server_done = 0;
  uint8_t byte;
  for (int i = 0; i < 1000 && !(client_done && server_done); i++) {
    client_done = client_done || SSL_do_handshake(client.ssl) == 1;
    if (client_done)
      SSL_peek(client.ssl, &byte, 1);
    server_done = server_done || SSL_do_handshake(server.ssl) == 1;
  }
  check(client_done && server_done, "handshake");
  SSL_peek(client.ssl, &byte, 1);
  SSL_peek(server.ssl, &byte, 1);
  ERR_clear_error();
  check(BIO_pending(client.bio) == 0 && BIO_pending(server.bio) == 0, "empty");

  struct side *sides[] = {&client, &server};
  for (int i = 0; i < 2; i++) {
    SSL_set_mode(sides[i]->ssl, SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
    if (pick(2))
      SSL_set_mode(sides[i]->ssl, SSL_MODE_ENABLE_PARTIAL_WRITE);
    if (pick(8) == 0)
      SSL_set_options(sides[i]->ssl, SSL_OP_IGNORE_UNEXPECTED_EOF);
  }
  for (int i = 0; i < CALLS; i++)
    step(sides[pick(2)]);

  printf("%d: %016llx, sent %zu %zu, received %zu %zu\n", number,
         (unsigned long long)digest, client.written, server.written,
         server.read, client.read);
  check(server.read <= client.written + LARGEST + 1000, "from nowhere");
  SSL_free(client.ssl);
  SSL_free(server.ssl);
}

int main(int argc, char **argv) {
  SSL_CTX *client_ctx = SSL_CTX_new(TLS_client_method());
  SSL_CTX *server_ctx = SSL_CTX_new(TLS_server_method());
  check(SSL_CTX_use_certificate_chain_file(server_ctx,
                                           "test-ca/rsa/server.cert") == 1,
        "certificate");
  check(SSL_CTX_use_PrivateKey_file(server_ctx, "test-ca/rsa/server.key",
                                    SSL_FILETYPE_PEM) == 1,
        "key");

  verbose = argc > 1;
  for (int i = 0; i < CONNECTIONS; i++) {
    /* the second half is TLS 1.2 */
    if (i == CONNECTIONS / 2)
      SSL_CTX_set_max_proto_version(client_ctx, TLS1_2_VERSION);
    if (!verbose || atoi(argv[1]) == i)
      connection(client_ctx, server_ctx, i);
  }
  SSL_CTX_free(client_ctx);
  SSL_CTX_free(server_ctx);
  return 0;
}
