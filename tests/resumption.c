/**
 * Resumption callbacks: sessions that may not be resumed, the application's
 * data in tickets, the ticket callback, and session IDs that the application
 * chooses.
 *
 * The output must be the same with OpenSSL's libssl and with ours.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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
  SSL *client, *server;
};

/* Callbacks, which record their calls */

static int not_resumable_calls, not_resumable_answer, not_resumable_fs;
static int not_resumable_cb(SSL *ssl, int forward_secure) {
  (void)ssl;
  not_resumable_calls++;
  not_resumable_fs = forward_secure;
  return not_resumable_answer;
}

static int gen_calls, gen_answer = 1;
static int gen_session_seen;
static int gen_ticket(SSL *ssl, void *arg) {
  char text[16];
  (void)arg;
  gen_calls++;
  SSL_SESSION *session = SSL_get_session(ssl);
  gen_session_seen = session != NULL;
  snprintf(text, sizeof(text), "app%d", gen_calls);
  if (session != NULL) {
    check(SSL_SESSION_set1_ticket_appdata(session, text, strlen(text)) == 1,
          "set appdata");
  }
  return gen_answer;
}

static int dec_calls, dec_answer = SSL_TICKET_RETURN_USE;
/* An empty ticket or one that does not decrypt is ignored, unless this is 1. */
static int strict_failures;
static SSL_TICKET_RETURN dec_ticket(SSL *ssl, SSL_SESSION *session,
                                    const unsigned char *name, size_t name_len,
                                    SSL_TICKET_STATUS status, void *arg) {
  (void)ssl;
  (void)arg;
  dec_calls++;
  printf("  decrypt: status %d, name %zu bytes, session %s", status, name_len,
         session != NULL ? "given" : "none");
  if (!strict_failures &&
      (status == SSL_TICKET_EMPTY || status == SSL_TICKET_NO_DECRYPT)) {
    printf(", answer %d\n", SSL_TICKET_RETURN_IGNORE);
    return SSL_TICKET_RETURN_IGNORE;
  }
  if (session != NULL) {
    void *data = NULL;
    size_t len = 0;
    check(SSL_SESSION_get0_ticket_appdata(session, &data, &len) == 1,
          "get appdata");
    printf(", appdata %.*s", (int)len, data != NULL ? (const char *)data : "");
  }
  printf(", answer %d\n", dec_answer);
  (void)name;
  return dec_answer;
}

static int id_calls, id_answer = 1, id_length = 16, id_fixed;
static int id_matches_seen = -1;
static int gen_id(SSL *ssl, unsigned char *id, unsigned int *len) {
  id_calls++;
  memset(id, 0, *len);
  if (id_fixed) {
    memcpy(id, "same-id", 7);
  } else {
    memcpy(id, "id", 2);
    id[2] = (unsigned char)id_calls;
  }
  *len = (unsigned int)id_length;
  /* The usual loop: a free ID is wanted. */
  id_matches_seen = SSL_has_matching_session_id(ssl, id, *len);
  return id_answer;
}

static int other_id_calls;
static int gen_other_id(SSL *ssl, unsigned char *id, unsigned int *len) {
  (void)ssl;
  other_id_calls++;
  memset(id, 'o', 5);
  *len = 5;
  return 1;
}

/* Contexts and connections */

static SSL_CTX *server_context(int max_version, int tickets) {
  SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
  check(ctx != NULL, "SSL_CTX_new");
  check(SSL_CTX_use_certificate_chain_file(ctx, "test-ca/rsa/server.cert"),
        "certificate");
  check(SSL_CTX_use_PrivateKey_file(ctx, "test-ca/rsa/server.key",
                                    SSL_FILETYPE_PEM),
        "key");
  SSL_CTX_set_max_proto_version(ctx, max_version);
  if (!tickets) {
    SSL_CTX_set_options(ctx, SSL_OP_NO_TICKET);
  }
  return ctx;
}

static SSL_CTX *client_context(int max_version) {
  SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
  check(ctx != NULL, "SSL_CTX_new");
  SSL_CTX_set_max_proto_version(ctx, max_version);
  SSL_CTX_set_min_proto_version(ctx, max_version);
  SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
  return ctx;
}

static struct pair new_pair(SSL_CTX *client_ctx, SSL_CTX *server_ctx,
                            SSL_SESSION *session) {
  struct pair p = {SSL_new(client_ctx), SSL_new(server_ctx)};
  BIO *client_bio, *server_bio;
  check(p.client && p.server, "SSL_new");
  check(BIO_new_bio_pair(&client_bio, 0, &server_bio, 0), "BIO pair");
  SSL_set_bio(p.client, client_bio, client_bio);
  SSL_set_bio(p.server, server_bio, server_bio);
  SSL_set_connect_state(p.client);
  SSL_set_accept_state(p.server);
  check(SSL_set_tlsext_host_name(p.client, "localhost"), "host name");
  if (session != NULL) {
    check(SSL_set_session(p.client, session), "SSL_set_session");
  }
  return p;
}

static void close_pair(struct pair p) {
  SSL_shutdown(p.client);
  SSL_shutdown(p.server);
  SSL_free(p.client);
  SSL_free(p.server);
  ERR_clear_error();
}

/* The reason of the server's first error, or 0. */
static int run_handshake(struct pair p, int *done) {
  int client_done = 0, server_done = 0, reason = 0;
  for (int i = 0; i < 10 && !(client_done && server_done); i++) {
    client_done = client_done || SSL_do_handshake(p.client) == 1;
    ERR_clear_error();
    server_done = server_done || SSL_do_handshake(p.server) == 1;
    if (reason == 0) {
      reason = ERR_GET_REASON(ERR_peek_error());
    }
    ERR_clear_error();
  }
  *done = client_done && server_done;
  return reason;
}

/**
 * Connect once, offering `*session`. On success `*session` is what the client
 * has afterwards, and `*reused` says whether the server resumed it.
 */
static void connect_once(SSL_CTX *client_ctx, SSL_CTX *server_ctx,
                         SSL_SESSION **session, int *reused, int *done,
                         int *reason) {
  struct pair p = new_pair(client_ctx, server_ctx, *session);
  *reason = run_handshake(p, done);
  *reused = 0;
  if (*done) {
    char buffer[8] = {0};
    check(SSL_write(p.client, "ping", 4) == 4, "write");
    check(SSL_read(p.server, buffer, sizeof(buffer)) == 4, "read");
    check(SSL_write(p.server, "pong", 4) == 4, "write back");
    /* TLS 1.3 tickets arrive with the server's data, and are read here. */
    check(SSL_read(p.client, buffer, sizeof(buffer)) == 4, "read back");
    *reused = SSL_session_reused(p.server);
    SSL_SESSION_free(*session);
    *session = SSL_get1_session(p.client);
  }
  close_pair(p);
}

static const char *version_name(int version) {
  return version == TLS1_2_VERSION ? "1.2" : "1.3";
}

static void print_session(const char *what, SSL_SESSION *session) {
  if (session == NULL) {
    printf("  %s: none\n", what);
    return;
  }
  printf("  %s: ticket %d, resumable %d\n", what,
         SSL_SESSION_has_ticket(session), SSL_SESSION_is_resumable(session));
}

/* Scenario 1: sessions that the application refuses to resume */

static void not_resumable_scenario(int version, int answer, int on_ssl) {
  SSL_CTX *server_ctx = server_context(version, 1);
  SSL_CTX *client_ctx = client_context(version);
  SSL_SESSION *session = NULL;
  int reused, done, reason;

  not_resumable_calls = 0;
  not_resumable_answer = answer;
  if (on_ssl) {
    /* Only the SSL has the callback, which is set below. */
    SSL_CTX_set_not_resumable_session_callback(server_ctx, NULL);
  } else {
    SSL_CTX_set_not_resumable_session_callback(server_ctx, not_resumable_cb);
  }
  printf("not resumable: tls %s, answer %d, %s\n", version_name(version),
         answer, on_ssl ? "on the SSL" : "on the context");
  struct pair p = new_pair(client_ctx, server_ctx, NULL);
  if (on_ssl) {
    SSL_set_not_resumable_session_callback(p.server, not_resumable_cb);
  }
  reason = run_handshake(p, &done);
  printf("  first: done %d, reason %d, calls %d, forward secure %d\n", done,
         reason, not_resumable_calls, not_resumable_fs);
  if (done) {
    SSL_SESSION_free(session);
    session = SSL_get1_session(p.client);
    print_session("client session", session);
  }
  close_pair(p);
  if (version == TLS1_2_VERSION) {
    /* OpenSSL also caches TLS 1.3 sessions, which are not resumed from the
     * cache. */
    printf("  server cache: %ld\n", SSL_CTX_sess_number(server_ctx));
  }

  connect_once(client_ctx, server_ctx, &session, &reused, &done, &reason);
  printf("  second: done %d, reused %d, calls %d\n", done, reused,
         not_resumable_calls);

  SSL_SESSION_free(session);
  SSL_CTX_free(server_ctx);
  SSL_CTX_free(client_ctx);
}

/* Scenario 2: the application's data and the ticket callback */

static void ticket_scenario(int version, int answer) {
  SSL_CTX *server_ctx = server_context(version, 1);
  SSL_CTX *client_ctx = client_context(version);
  SSL_SESSION *session = NULL;
  int reused, done, reason;

  check(SSL_CTX_set_session_ticket_cb(server_ctx, gen_ticket, dec_ticket,
                                      NULL) == 1,
        "set ticket callbacks");
  gen_calls = dec_calls = 0;
  dec_answer = answer;
  printf("tickets: tls %s, decrypt answer %d\n", version_name(version), answer);

  connect_once(client_ctx, server_ctx, &session, &reused, &done, &reason);
  printf("  first: done %d, reused %d, generated %d, session seen %d, decrypt "
         "calls %d\n",
         done, reused, gen_calls, gen_session_seen, dec_calls);
  print_session("client session", session);

  connect_once(client_ctx, server_ctx, &session, &reused, &done, &reason);
  printf("  second: done %d, reason %d, reused %d, generated %d, decrypt "
         "calls %d\n",
         done, reason, reused, gen_calls, dec_calls);

  SSL_SESSION_free(session);
  SSL_CTX_free(server_ctx);
  SSL_CTX_free(client_ctx);
}

/* A ticket that a server with other keys cannot read */
static void other_keys_scenario(int version) {
  SSL_CTX *first = server_context(version, 1);
  SSL_CTX *other = server_context(version, 1);
  SSL_CTX *client_ctx = client_context(version);
  SSL_SESSION *session = NULL;
  int reused, done, reason;

  check(SSL_CTX_set_session_ticket_cb(other, gen_ticket, dec_ticket, NULL) == 1,
        "set ticket callbacks");
  dec_answer = SSL_TICKET_RETURN_IGNORE;
  connect_once(client_ctx, first, &session, &reused, &done, &reason);
  printf("other keys: tls %s, first done %d\n", version_name(version), done);
  connect_once(client_ctx, other, &session, &reused, &done, &reason);
  printf("  other: done %d, reused %d, decrypt calls %d\n", done, reused,
         dec_calls);

  SSL_SESSION_free(session);
  SSL_CTX_free(first);
  SSL_CTX_free(other);
  SSL_CTX_free(client_ctx);
}

/* Scenario 3: the session IDs that the application chooses (TLS 1.2 without
 * tickets) */

static void session_id_scenario(const char *what, int answer, int length,
                                int fixed) {
  SSL_CTX *server_ctx = server_context(TLS1_2_VERSION, 0);
  SSL_CTX *client_ctx = client_context(TLS1_2_VERSION);
  SSL_SESSION *session = NULL;
  int reused, done, reason;

  check(SSL_CTX_set_generate_session_id(server_ctx, gen_id) == 1, "set id");
  id_calls = 0;
  id_answer = answer;
  id_length = length;
  id_fixed = fixed;
  printf("session id: %s\n", what);
  connect_once(client_ctx, server_ctx, &session, &reused, &done, &reason);
  printf("  first: done %d, reason %d, calls %d, matches %d\n", done, reason,
         id_calls, id_matches_seen);
  if (done && session != NULL) {
    unsigned int len = 0;
    const unsigned char *id = SSL_SESSION_get_id(session, &len);
    printf("  id: %u bytes, %02x%02x%02x\n", len, id[0], id[1], id[2]);
  }
  if (done) {
    /* The same ID again, which is in use now if `fixed` */
    SSL_SESSION_free(session);
    session = NULL;
    connect_once(client_ctx, server_ctx, &session, &reused, &done, &reason);
    printf("  second: done %d, reason %d, calls %d, matches %d\n", done, reason,
           id_calls, id_matches_seen);
  }
  SSL_SESSION_free(session);
  SSL_CTX_free(server_ctx);
  SSL_CTX_free(client_ctx);
}

int main(void) {
  /* not resumable, on the context and on the SSL */
  for (int version = TLS1_2_VERSION; version <= TLS1_3_VERSION; version++) {
    for (int answer = 0; answer <= 1; answer++) {
      not_resumable_scenario(version, answer, 0);
    }
  }
  not_resumable_scenario(TLS1_2_VERSION, 1, 1);

  /* tickets, with the callbacks */
  ticket_scenario(TLS1_2_VERSION, SSL_TICKET_RETURN_USE);
  strict_failures = 1;
  ticket_scenario(TLS1_2_VERSION, SSL_TICKET_RETURN_USE);
  strict_failures = 0;
  ticket_scenario(TLS1_2_VERSION, SSL_TICKET_RETURN_IGNORE);
  ticket_scenario(TLS1_2_VERSION, SSL_TICKET_RETURN_IGNORE_RENEW);
  ticket_scenario(TLS1_2_VERSION, SSL_TICKET_RETURN_USE_RENEW);
  ticket_scenario(TLS1_2_VERSION, SSL_TICKET_RETURN_ABORT);
  ticket_scenario(TLS1_2_VERSION, 9);
  ticket_scenario(TLS1_3_VERSION, SSL_TICKET_RETURN_USE);
  ticket_scenario(TLS1_3_VERSION, SSL_TICKET_RETURN_IGNORE);
  ticket_scenario(TLS1_3_VERSION, SSL_TICKET_RETURN_USE_RENEW);
  ticket_scenario(TLS1_3_VERSION, SSL_TICKET_RETURN_ABORT);
  other_keys_scenario(TLS1_2_VERSION);
  other_keys_scenario(TLS1_3_VERSION);

  /* a generate callback that fails */
  {
    SSL_CTX *server_ctx = server_context(TLS1_2_VERSION, 1);
    SSL_CTX *client_ctx = client_context(TLS1_2_VERSION);
    SSL_SESSION *session = NULL;
    int reused, done, reason;
    check(SSL_CTX_set_session_ticket_cb(server_ctx, gen_ticket, NULL, NULL) ==
              1,
          "set ticket callbacks");
    gen_answer = 0;
    gen_calls = 0;
    connect_once(client_ctx, server_ctx, &session, &reused, &done, &reason);
    printf("generate fails: done %d, reason %d, calls %d\n", done, reason,
           gen_calls);
    gen_answer = 1;
    SSL_SESSION_free(session);
    SSL_CTX_free(server_ctx);
    SSL_CTX_free(client_ctx);
  }

  /* session IDs */
  session_id_scenario("callback chooses 16 bytes", 1, 16, 0);
  session_id_scenario("callback fails", 0, 16, 0);
  session_id_scenario("zero length", 1, 0, 0);
  session_id_scenario("length 33", 1, 33, 0);
  session_id_scenario("same ID twice", 1, 16, 1);
  {
    /* An SSL's callback is used, not the context's */
    SSL_CTX *server_ctx = server_context(TLS1_2_VERSION, 0);
    SSL_CTX *client_ctx = client_context(TLS1_2_VERSION);
    SSL_SESSION *session = NULL;
    struct pair p;
    int reused, done, reason;
    check(SSL_CTX_set_generate_session_id(server_ctx, gen_id) == 1, "set id");
    p = new_pair(client_ctx, server_ctx, NULL);
    check(SSL_set_generate_session_id(p.server, gen_other_id) == 1, "set id");
    reason = run_handshake(p, &done);
    printf("ssl callback: done %d, reason %d, context calls %d, ssl calls %d\n",
           done, reason, id_calls, other_id_calls);
    if (done) {
      session = SSL_get1_session(p.client);
      unsigned int len = 0;
      SSL_SESSION_get_id(session, &len);
      printf("  id length %u\n", len);
      SSL_SESSION_free(session);
    }
    reused = 0;
    (void)reused;
    close_pair(p);
    SSL_CTX_free(server_ctx);
    SSL_CTX_free(client_ctx);
  }
  {
    /* With tickets, no session ID is chosen, so the callback is not called. */
    SSL_CTX *server_ctx = server_context(TLS1_2_VERSION, 1);
    SSL_CTX *client_ctx = client_context(TLS1_2_VERSION);
    SSL_SESSION *session = NULL;
    int reused, done, reason;
    check(SSL_CTX_set_generate_session_id(server_ctx, gen_id) == 1, "set id");
    id_calls = 0;
    id_answer = 1;
    id_length = 16;
    id_fixed = 0;
    connect_once(client_ctx, server_ctx, &session, &reused, &done, &reason);
    printf("tickets and ids: done %d, calls %d\n", done, id_calls);
    SSL_SESSION_free(session);
    SSL_CTX_free(server_ctx);
    SSL_CTX_free(client_ctx);
  }

  /* the application's data of a session */
  {
    SSL_SESSION *session = SSL_SESSION_new();
    void *data = (void *)1;
    size_t len = 99;
    check(session != NULL, "SSL_SESSION_new");
    int fresh = SSL_SESSION_get0_ticket_appdata(session, &data, &len);
    printf("appdata: fresh %d, data %s, len %zu\n", fresh,
           data == NULL ? "null" : "set", len);
    check(SSL_SESSION_set1_ticket_appdata(session, "abc", 3) == 1, "set");
    data = NULL;
    len = 0;
    check(SSL_SESSION_get0_ticket_appdata(session, &data, &len) == 1, "get");
    printf("  set: %.*s\n", (int)len, (const char *)data);
    SSL_SESSION *copy = SSL_SESSION_dup(session);
    check(copy != NULL, "dup");
    data = NULL;
    len = 0;
    check(SSL_SESSION_get0_ticket_appdata(copy, &data, &len) == 1, "get copy");
    printf("  copy: %.*s\n", (int)len, data != NULL ? (const char *)data : "");
    check(SSL_SESSION_set1_ticket_appdata(session, NULL, 5) == 1, "clear");
    data = (void *)1;
    len = 9;
    check(SSL_SESSION_get0_ticket_appdata(session, &data, &len) == 1, "get");
    printf("  cleared: data %s, len %zu\n", data == NULL ? "null" : "set", len);
    check(SSL_SESSION_set1_ticket_appdata(session, "", 0) == 1, "empty");
    check(SSL_SESSION_get0_ticket_appdata(session, &data, &len) == 1, "get");
    printf("  empty: data %s, len %zu\n", data == NULL ? "null" : "set", len);
    SSL_SESSION_free(copy);
    SSL_SESSION_free(session);
  }

  printf("done\n");
  return 0;
}
