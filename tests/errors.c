/**
 * Prints what each function returns, what `SSL_get_error` makes of it, and what
 * is on the error queue: when connections work, wait, close and break.
 *
 * The output must be the same with OpenSSL's libssl and with ours.
 */

#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include <openssl/err.h>
#include <openssl/ssl.h>

static SSL_CTX *client_ctx, *server_ctx;
static SSL *client, *server;
static BIO *client_bio, *server_bio;
static char buffer[100000];

static void check(int ok, const char *what) {
  if (!ok) {
    printf("failed: %s\n", what);
    ERR_print_errors_fp(stdout);
    exit(1);
  }
}

static const char *error_name(int error) {
  static const char *names[] = {
      "NONE",        "SSL",        "WANT_READ",      "WANT_WRITE",
      "WANT_X509",   "SYSCALL",    "ZERO_RETURN",    "WANT_CONNECT",
      "WANT_ACCEPT", "WANT_ASYNC", "WANT_ASYNC_JOB", "WANT_CLIENT_HELLO"};
  return error >= 0 && error < 12 ? names[error] : "?";
}

/** Print the outcome of an operation, then clear the error queue. */
static int outcome(const char *what, SSL *ssl, int ret) {
  int error = SSL_get_error(ssl, ret);
  printf("  %-28s %6d %-11s shutdown %d", what, ret, error_name(error),
         SSL_get_shutdown(ssl));
  /*
   * Before 3.2, OpenSSL left what it had waited for in `SSL_want` in a few
   * cases where nothing waits. Ours is like the newer releases there.
   */
  if (OpenSSL_version_num() >= 0x30200000L || error == SSL_ERROR_WANT_READ ||
      error == SSL_ERROR_WANT_WRITE || error == SSL_ERROR_WANT_X509_LOOKUP ||
      error == SSL_ERROR_WANT_CLIENT_HELLO_CB) {
    printf(" want %d", SSL_want(ssl));
  }
  unsigned long code;
  while ((code = ERR_get_error()) != 0) {
    /* what the provider says about a record that cannot be decrypted */
    if (ERR_GET_LIB(code) == ERR_LIB_PROV)
      continue;
    printf(" [%d:%d]", ERR_GET_LIB(code), ERR_GET_REASON(code));
  }
  printf("\n");
  return ret;
}

/** The same with an empty queue, as programs that clear it too early do. */
static void outcome_cleared(const char *what, SSL *ssl, int ret) {
  ERR_clear_error();
  outcome(what, ssl, ret);
}

static void begin(const char *what) { printf("%s\n", what); }

static void make_pair(size_t size) {
  client = SSL_new(client_ctx);
  server = SSL_new(server_ctx);
  check(BIO_new_bio_pair(&client_bio, size, &server_bio, size), "BIO pair");
  SSL_set_bio(client, client_bio, client_bio);
  SSL_set_bio(server, server_bio, server_bio);
  SSL_set_connect_state(client);
  SSL_set_accept_state(server);
}

static void free_pair(void) {
  SSL_free(client);
  SSL_free(server);
  ERR_clear_error();
}

static void shake(void) {
  int client_done = 0, server_done = 0;
  for (int i = 0; i < 1000 && !(client_done && server_done); i++) {
    client_done = client_done || SSL_do_handshake(client) == 1;
    server_done = server_done || SSL_do_handshake(server) == 1;
  }
  check(client_done && server_done, "handshake");
  /* take in the session tickets */
  check(SSL_read(client, buffer, 1) == -1, "no data");
  ERR_clear_error();
}

static void connected(size_t size) {
  make_pair(size);
  shake();
}

static void unprepared(void) {
  begin("no connection type");
  SSL *ssl = SSL_new(client_ctx);
  size_t len = 0;
  outcome("read", ssl, SSL_read(ssl, buffer, 1));
  outcome("peek", ssl, SSL_peek(ssl, buffer, 1));
  outcome("read_ex", ssl, SSL_read_ex(ssl, buffer, 1, &len));
  outcome("write", ssl, SSL_write(ssl, "x", 1));
  outcome("write_ex", ssl, SSL_write_ex(ssl, "x", 1, &len));
  outcome("shutdown", ssl, SSL_shutdown(ssl));
  outcome("do_handshake", ssl, SSL_do_handshake(ssl));
  outcome("read, negative", ssl, SSL_read(ssl, buffer, -1));
  outcome("peek, negative", ssl, SSL_peek(ssl, buffer, -1));
  outcome("write, negative", ssl, SSL_write(ssl, "x", -1));
  printf("  pending %d %d\n", SSL_pending(ssl), SSL_has_pending(ssl));
  SSL_free(ssl);

  begin("no BIO");
  ssl = SSL_new(server_ctx);
  outcome("accept", ssl, SSL_accept(ssl));
  SSL_free(ssl);

  begin("no BIO, client");
  ssl = SSL_new(client_ctx);
  outcome("connect", ssl, SSL_connect(ssl));
  SSL_free(ssl);

  begin("shutdown before the handshake");
  ssl = SSL_new(client_ctx);
  SSL_set_connect_state(ssl);
  outcome("shutdown", ssl, SSL_shutdown(ssl));
  SSL_set_quiet_shutdown(ssl, 1);
  outcome("quiet shutdown", ssl, SSL_shutdown(ssl));
  SSL_free(ssl);

  begin("shutdown flags");
  ssl = SSL_new(client_ctx);
  SSL_set_shutdown(ssl, SSL_SENT_SHUTDOWN | SSL_RECEIVED_SHUTDOWN);
  printf("  %d", SSL_get_shutdown(ssl));
  SSL_set_shutdown(ssl, SSL_RECEIVED_SHUTDOWN);
  printf(" %d", SSL_get_shutdown(ssl));
  SSL_set_shutdown(ssl, 0);
  printf(" %d\n", SSL_get_shutdown(ssl));
  SSL_free(ssl);
}

static void steps(void) {
  begin("handshake, step by step");
  make_pair(0);
  outcome("client", client, SSL_connect(client));
  outcome("client again", client, SSL_connect(client));
  outcome("client read", client, SSL_read(client, buffer, 10));
  outcome("client write", client, SSL_write(client, "x", 1));
  outcome("client shutdown", client, SSL_shutdown(client));
  outcome("server", server, SSL_accept(server));
  outcome("client", client, SSL_connect(client));
  outcome("server", server, SSL_accept(server));
  outcome("server, once more", server, SSL_accept(server));

  begin("data");
  size_t len = 99;
  outcome("nothing to read", client, SSL_read(client, buffer, 10));
  outcome_cleared("still nothing", client, -1);
  outcome("nothing to peek", client, SSL_peek(client, buffer, 10));
  outcome("nothing, read_ex", client, SSL_read_ex(client, buffer, 10, &len));
  outcome("write", server, SSL_write(server, "hello world", 11));
  printf("  pending %d %d\n", SSL_pending(client), SSL_has_pending(client));
  outcome("peek", client, SSL_peek(client, buffer, 5));
  printf("  %.5s, pending %d %d\n", buffer, SSL_pending(client),
         SSL_has_pending(client));
  outcome("peek_ex", client, SSL_peek_ex(client, buffer, 100, &len));
  printf("  %zu\n", len);
  outcome("read", client, SSL_read(client, buffer, 6));
  printf("  %.6s, pending %d\n", buffer, SSL_pending(client));
  outcome("read_ex", client, SSL_read_ex(client, buffer, 100, &len));
  printf("  %zu %.5s, pending %d\n", len, buffer, SSL_pending(client));
  outcome("write_ex", client, SSL_write_ex(client, "abc", 3, &len));
  printf("  %zu\n", len);
  outcome("write", client, SSL_write(client, "def", 3));
  outcome("read nothing", server, SSL_read(server, buffer, 0));
  outcome("read_ex nothing", server, SSL_read_ex(server, buffer, 0, &len));
  printf("  pending %d\n", SSL_pending(server));
  outcome("one record at a time", server, SSL_read(server, buffer, 100));
  outcome("the next", server, SSL_read(server, buffer, 100));
  outcome("nothing left", server, SSL_read(server, buffer, 100));
  outcome("write nothing", client, SSL_write(client, "x", 0));
  len = 99;
  outcome("write_ex nothing", client, SSL_write_ex(client, "x", 0, &len));
  printf("  %zu\n", len);
  outcome("read nothing", client, SSL_read(client, buffer, 0));
  outcome("write, negative", client, SSL_write(client, "x", -1));
  outcome("read, negative", client, SSL_read(client, buffer, -1));
  outcome("then read", client, SSL_read(client, buffer, 1));
  ERR_raise(ERR_LIB_USER, 5);
  outcome("write, with an old error", client, SSL_write(client, "x", 1));
  ERR_raise(ERR_LIB_USER, 5);
  outcome("read, with an old error", client, SSL_read(client, buffer, 1));

  /* Looking for things that are not there must leave no error. */
  const unsigned char *proto = (const unsigned char *)"x";
  unsigned int proto_len = 9;
  SSL_get0_next_proto_negotiated(client, &proto, &proto_len);
  printf("  NPN %d %u\n", proto == NULL, proto_len);
  SSL_CTX_get_client_CA_list(client_ctx);
  outcome("after lookups", client, SSL_read(client, buffer, 1));

  begin("close");
  outcome("server reads", server, SSL_read(server, buffer, 100));
  outcome("client shutdown", client, SSL_shutdown(client));
  outcome("client writes", client, SSL_write(client, "x", 1));
  outcome("client shutdown", client, SSL_shutdown(client));
  outcome("server reads", server, SSL_read(server, buffer, 100));
  outcome("server reads", server, SSL_read(server, buffer, 100));
  outcome("server peeks", server, SSL_peek(server, buffer, 100));
  outcome("server read_ex", server, SSL_read_ex(server, buffer, 100, &len));
  outcome("server still writes", server, SSL_write(server, "bye", 3));
  outcome("client still reads", client, SSL_read(client, buffer, 100));
  outcome("server shutdown", server, SSL_shutdown(server));
  outcome("client shutdown", client, SSL_shutdown(client));
  outcome("client shutdown", client, SSL_shutdown(client));
  outcome("client reads", client, SSL_read(client, buffer, 100));
  free_pair();
}

static void closing(void) {
  begin("shutdown with data on its way");
  connected(0);
  outcome("server writes", server, SSL_write(server, "late", 4));
  outcome("client shutdown", client, SSL_shutdown(client));
  outcome("client shutdown", client, SSL_shutdown(client));
  outcome("client shutdown", client, SSL_shutdown(client));
  outcome("client reads", client, SSL_read(client, buffer, 100));
  free_pair();

  begin("quiet shutdown");
  connected(0);
  SSL_set_quiet_shutdown(client, 1);
  outcome("client shutdown", client, SSL_shutdown(client));
  outcome("server reads", server, SSL_read(server, buffer, 100));
  outcome("client reads", client, SSL_read(client, buffer, 100));
  free_pair();

  begin("shutdown blocked");
  connected(4096);
  SSL_set_mode(client, SSL_MODE_ENABLE_PARTIAL_WRITE);
  check(BIO_write(client_bio, buffer, 4096) == 4096, "fill the pipe");
  outcome("client shutdown", client, SSL_shutdown(client));
  outcome("client shutdown", client, SSL_shutdown(client));
  free_pair();
}

static void unexpected_eof(uint64_t options) {
  begin(options ? "end of file, ignored" : "end of file");
  connected(0);
  SSL_set_options(client, options);
  SSL_write(server, "last", 4);
  BIO_shutdown_wr(server_bio);
  outcome("read", client, SSL_read(client, buffer, 100));
  outcome("read", client, SSL_read(client, buffer, 100));
  outcome("read again", client, SSL_read(client, buffer, 100));
  outcome_cleared("cleared", client, -1);
  outcome("write", client, SSL_write(client, "x", 1));
  outcome("shutdown", client, SSL_shutdown(client));
  printf("  in init %d\n", SSL_in_init(client));
  free_pair();

  begin("end of file in shutdown");
  connected(0);
  SSL_set_options(client, options);
  outcome("shutdown", client, SSL_shutdown(client));
  BIO_shutdown_wr(server_bio);
  outcome("shutdown", client, SSL_shutdown(client));
  free_pair();

  begin("end of file in the handshake");
  make_pair(0);
  SSL_set_options(client, options);
  outcome("client", client, SSL_do_handshake(client));
  BIO_shutdown_wr(server_bio);
  outcome("client", client, SSL_do_handshake(client));
  outcome("client", client, SSL_do_handshake(client));
  outcome("client reads", client, SSL_read(client, buffer, 1));
  free_pair();
}

/** Write a lot through a small pipe. Nothing may be lost or sent twice. */
static void large(long mode, int len, size_t size) {
  printf("write %d bytes through %zu, mode %ld\n", len, size, mode);
  connected(size);
  SSL_set_mode(client, mode);
  char *out = malloc(len), *in = malloc(len + 1);
  for (int i = 0; i < len; i++)
    out[i] = (char)(i * 7 + i / 251);
  int sent = 0, received = 0, blocked = 0, writes = 0;
  for (int i = 0; i < 100000 && received < len; i++) {
    if (sent < len) {
      int ret = SSL_write(client, out + sent, len - sent);
      if (ret > 0) {
        sent += ret;
        writes++;
      } else {
        if (blocked++ == 0)
          outcome("first blocked", client, ret);
        check(SSL_get_error(client, ret) == SSL_ERROR_WANT_WRITE, "blocked");
      }
    }
    int ret = SSL_read(server, in + received, len + 1 - received);
    if (ret > 0) {
      received += ret;
    } else {
      check(SSL_get_error(server, ret) == SSL_ERROR_WANT_READ, "reading");
    }
  }
  printf("  sent %d in %d, received %d, %s, blocked %d\n", sent, writes,
         received, memcmp(in, out, len) ? "different" : "the same",
         blocked > 0);
  outcome("nothing more", server, SSL_read(server, buffer, 100));
  free(in);
  free(out);
  free_pair();
}

static void retry(void) {
  begin("retry of a blocked write");
  connected(4096);
  SSL_set_mode(client, SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
  memset(buffer, 'a', sizeof(buffer));
  outcome("write", client, SSL_write(client, buffer, 10000));
  outcome("again", client, SSL_write(client, buffer, 10000));
  outcome("shorter", client, SSL_write(client, buffer, 5000));
  outcome("after that", client, SSL_write(client, buffer, 10000));
  free_pair();
}

/**
 * Without this mode, a read returns after a session ticket, because the caller
 * may not want to block for the data behind it.
 */
static void no_auto_retry(long clear) {
  printf("one ticket, then data, without mode %ld\n", clear);
  make_pair(0);
  /* rustls puts several in one record, so there may be fewer to stop at */
  SSL_set_num_tickets(server, 1);
  SSL_clear_mode(client, clear);
  for (int i = 0; i < 3; i++) {
    SSL_do_handshake(client);
    SSL_do_handshake(server);
  }
  ERR_clear_error();
  SSL_write(server, "data", 4);
  outcome("read", client, SSL_read(client, buffer, 10));
  outcome("read", client, SSL_read(client, buffer, 10));
  free_pair();

  begin("the same in shutdown");
  make_pair(0);
  SSL_set_num_tickets(server, 1);
  SSL_clear_mode(client, clear);
  for (int i = 0; i < 3; i++) {
    SSL_do_handshake(client);
    SSL_do_handshake(server);
  }
  ERR_clear_error();
  SSL_shutdown(server);
  for (int i = 0; i < 4; i++) {
    outcome("shutdown", client, SSL_shutdown(client));
  }
  free_pair();
}

static void null_bio(void) {
  begin("BIO taken away");
  connected(0);
  SSL_set_bio(client, NULL, NULL);
  printf("  %d %d\n", SSL_get_rbio(client) == NULL,
         SSL_get_wbio(client) == NULL);
  free_pair();
}

/** Give one side something that is not TLS. */
static void junk(const char *name, const char *data, size_t len,
                 int to_server) {
  printf("junk for the %s: %s\n", to_server ? "server" : "client", name);
  make_pair(0);
  SSL *ssl = to_server ? server : client;
  if (!to_server)
    SSL_do_handshake(client);
  BIO_write(to_server ? client_bio : server_bio, data, (int)len);
  /* Going on after this makes no sense, and OpenSSL 3 and 4 differ there. */
  outcome("handshake", ssl, SSL_do_handshake(ssl));
  free_pair();
}

static void alerts(void) {
  begin("alert in the handshake");
  make_pair(0);
  SSL_do_handshake(client);
  BIO_write(server_bio, "\x15\x03\x03\x00\x02\x02\x28", 7);
  outcome("client", client, SSL_do_handshake(client));
  outcome("client", client, SSL_do_handshake(client));
  outcome("client reads", client, SSL_read(client, buffer, 1));
  outcome("client writes", client, SSL_write(client, "x", 1));
  outcome("client shutdown", client, SSL_shutdown(client));
  free_pair();

  begin("damaged record");
  connected(0);
  SSL_write(server, "hello", 5);
  int len = (int)BIO_pending(client_bio);
  check(BIO_read(client_bio, buffer, len) == len, "take out");
  buffer[len - 1] ^= 1;
  check(BIO_write(server_bio, buffer, len) == len, "put back");
  outcome("client reads", client, SSL_read(client, buffer, 100));
  outcome("client reads", client, SSL_read(client, buffer, 100));
  outcome("client writes", client, SSL_write(client, "x", 1));
  outcome("server reads the alert", server, SSL_read(server, buffer, 100));
  outcome("server reads", server, SSL_read(server, buffer, 100));
  outcome("server writes", server, SSL_write(server, "x", 1));
  outcome("server shutdown", server, SSL_shutdown(server));
  free_pair();
}

static int refuse(void) {
  begin("certificate refused");
  SSL_CTX_set_verify(client_ctx, SSL_VERIFY_PEER, NULL);
  make_pair(0);
  outcome("client", client, SSL_do_handshake(client));
  outcome("server", server, SSL_do_handshake(server));
  outcome("client", client, SSL_do_handshake(client));
  outcome("client", client, SSL_do_handshake(client));
  outcome("server", server, SSL_do_handshake(server));
  outcome("server reads", server, SSL_read(server, buffer, 1));
  free_pair();
  SSL_CTX_set_verify(client_ctx, SSL_VERIFY_NONE, NULL);
  return 0;
}

static void nothing_in_common(void) {
  begin("no version in common");
  make_pair(0);
  SSL_set_max_proto_version(client, TLS1_2_VERSION);
  SSL_set_min_proto_version(server, TLS1_3_VERSION);
  SSL_set_max_proto_version(server, TLS1_3_VERSION);
  outcome("client", client, SSL_do_handshake(client));
  outcome("server", server, SSL_do_handshake(server));
  outcome("client", client, SSL_do_handshake(client));
  free_pair();

  begin("server without a certificate");
  SSL_CTX *empty = SSL_CTX_new(TLS_server_method());
  client = SSL_new(client_ctx);
  server = SSL_new(empty);
  check(BIO_new_bio_pair(&client_bio, 0, &server_bio, 0), "BIO pair");
  SSL_set_bio(client, client_bio, client_bio);
  SSL_set_bio(server, server_bio, server_bio);
  SSL_set_connect_state(client);
  SSL_set_accept_state(server);
  SSL_do_handshake(client);
  outcome("server", server, SSL_do_handshake(server));
  outcome("client", client, SSL_do_handshake(client));
  free_pair();
  SSL_CTX_free(empty);

  begin("client certificate missing");
  make_pair(0);
  SSL_set_verify(server, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT,
                 NULL);
  outcome("client", client, SSL_do_handshake(client));
  outcome("server", server, SSL_do_handshake(server));
  SSL_do_handshake(client);
  ERR_clear_error();
  outcome("server", server, SSL_do_handshake(server));
  outcome("server", server, SSL_do_handshake(server));
  free_pair();
}

static int answer;
static int calls;

static int certificate(SSL *ssl, void *arg) {
  (void)ssl;
  (void)arg;
  calls++;
  return answer;
}

static int hello(SSL *ssl, int *alert, void *arg) {
  (void)ssl;
  (void)arg;
  calls++;
  if (answer == SSL_CLIENT_HELLO_ERROR)
    *alert = SSL_AD_ACCESS_DENIED;
  return answer;
}

static int servername(SSL *ssl, int *alert, void *arg) {
  (void)ssl;
  (void)arg;
  calls++;
  if (answer == SSL_TLSEXT_ERR_ALERT_FATAL)
    *alert = SSL_AD_UNRECOGNIZED_NAME;
  return answer;
}

static int alpn(SSL *ssl, const unsigned char **out, unsigned char *out_len,
                const unsigned char *in, unsigned int in_len, void *arg) {
  (void)ssl;
  (void)in_len;
  (void)arg;
  calls++;
  *out = in + 1;
  *out_len = in[0];
  return answer;
}

/** Let a callback on the server answer `first`, and then `second`. */
static void callback(const char *name, int first, int second) {
  printf("callback %s answers %d\n", name, first);
  SSL_set_tlsext_host_name(client, "example.com");
  SSL_set_alpn_protos(client, (const unsigned char *)"\x02h2", 3);
  calls = 0;
  answer = first;
  outcome("client", client, SSL_do_handshake(client));
  outcome("server", server, SSL_do_handshake(server));
  outcome("server", server, SSL_do_handshake(server));
  printf("  calls %d\n", calls);
  answer = second;
  outcome("server", server, SSL_do_handshake(server));
  outcome("client", client, SSL_do_handshake(client));
  outcome("server", server, SSL_do_handshake(server));
  printf("  calls %d\n", calls);
  free_pair();
}

static void callbacks(void) {
  SSL_CTX_set_cert_cb(server_ctx, certificate, NULL);
  make_pair(0);
  callback("certificate", 1, 1);
  make_pair(0);
  callback("certificate", 0, 1);
  make_pair(0);
  callback("certificate", -1, 1);
  SSL_CTX_set_cert_cb(server_ctx, NULL, NULL);

  SSL_CTX_set_client_hello_cb(server_ctx, hello, NULL);
  make_pair(0);
  callback("client hello", SSL_CLIENT_HELLO_ERROR, 1);
  make_pair(0);
  callback("client hello", SSL_CLIENT_HELLO_RETRY, 1);
  SSL_CTX_set_client_hello_cb(server_ctx, NULL, NULL);

  SSL_CTX_set_tlsext_servername_callback(server_ctx, servername);
  make_pair(0);
  callback("server name", SSL_TLSEXT_ERR_ALERT_FATAL, SSL_TLSEXT_ERR_OK);
  make_pair(0);
  callback("server name", SSL_TLSEXT_ERR_NOACK, SSL_TLSEXT_ERR_OK);
  SSL_CTX_set_tlsext_servername_callback(server_ctx, NULL);

  SSL_CTX_set_alpn_select_cb(server_ctx, alpn, NULL);
  make_pair(0);
  callback("ALPN", SSL_TLSEXT_ERR_ALERT_FATAL, SSL_TLSEXT_ERR_OK);
  make_pair(0);
  callback("ALPN", SSL_TLSEXT_ERR_NOACK, SSL_TLSEXT_ERR_OK);
  SSL_CTX_set_alpn_select_cb(server_ctx, NULL, NULL);
}

/** Real sockets, so that there is an `errno`. */
static void sockets(void) {
  int fds[2];
  begin("sockets");
  check(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0, "socketpair");
  client = SSL_new(client_ctx);
  SSL_set_fd(client, fds[0]);
  SSL_set_connect_state(client);
  close(fds[1]);
  errno = 0;
  int ret = SSL_do_handshake(client);
  int saved = errno;
  outcome("peer gone", client, ret);
  printf("  broken pipe: %d\n", saved == EPIPE);
  errno = 0;
  ret = SSL_do_handshake(client);
  outcome("again", client, ret);
  SSL_free(client);
  close(fds[0]);

  begin("closed file descriptor");
  server = SSL_new(server_ctx);
  SSL_set_fd(server, fds[0]);
  SSL_set_accept_state(server);
  errno = 0;
  ret = SSL_do_handshake(server);
  saved = errno;
  outcome("server", server, ret);
  printf("  bad descriptor: %d\n", saved == EBADF);
  errno = 0;
  ret = SSL_do_handshake(server);
  saved = errno;
  outcome("server", server, ret);
  printf("  bad descriptor: %d\n", saved == EBADF);
  SSL_free(server);
}

static void all(void) {
  steps();
  closing();
  unexpected_eof(0);
  unexpected_eof(SSL_OP_IGNORE_UNEXPECTED_EOF);
  large(0, 100000, 4096);
  large(SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER,
        100000, 4096);
  large(0, 40000, 100000);
  large(SSL_MODE_ENABLE_PARTIAL_WRITE, 40000, 100000);
  retry();
  no_auto_retry(SSL_MODE_AUTO_RETRY);
  no_auto_retry(0);
  null_bio();
  alerts();
  refuse();
  callbacks();
}

int main(void) {
  signal(SIGPIPE, SIG_IGN);
  setvbuf(stdout, NULL, _IOLBF, 0);
  client_ctx = SSL_CTX_new(TLS_client_method());
  server_ctx = SSL_CTX_new(TLS_server_method());
  check(SSL_CTX_use_certificate_chain_file(server_ctx,
                                           "test-ca/rsa/server.cert") == 1,
        "certificate");
  check(SSL_CTX_use_PrivateKey_file(server_ctx, "test-ca/rsa/server.key",
                                    SSL_FILETYPE_PEM) == 1,
        "key");

  unprepared();
  sockets();
  nothing_in_common();
  junk("HTTP", "GET / HTTP/1.1\r\n\r\n", 18, 1);
  junk("proxy", "CONNECT a:443 HTTP/1.1\r\n\r\n", 26, 1);
  junk("text", "hello there, how are you?", 25, 1);
  junk("text", "220 mail.example.com ESMTP", 26, 0);

  printf("\n=== TLS 1.3\n");
  all();
  printf("\n=== TLS 1.2\n");
  SSL_CTX_set_max_proto_version(client_ctx, TLS1_2_VERSION);
  all();

  SSL_CTX_free(client_ctx);
  SSL_CTX_free(server_ctx);
  return 0;
}
