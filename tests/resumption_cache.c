/**
 * The session cache and the tickets in detail: what a resumption leaves for
 * the next connection, session IDs with the cache and the tickets on or off,
 * sessions with the same ID, reuse of a ticket, and what the server keeps.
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

/* Callbacks */

static int tenant_set, gen_calls, gen_fail_at, dec_calls;
/* Printed before each callback line, so that the lines of a connection are
 * unambiguous. */
static const char *tag = "";

static int gen_ticket(SSL *ssl, void *arg) {
  SSL_SESSION *session;
  void *data = NULL;
  size_t len = 0;
  (void)arg;
  gen_calls++;
  if (gen_fail_at != 0 && gen_calls == gen_fail_at) {
    return 0;
  }
  session = SSL_get_session(ssl);
  if (tenant_set && session != NULL) {
    check(SSL_SESSION_set1_ticket_appdata(session, "tenant A", 8) == 1, "set");
  }
  if (session != NULL) {
    check(SSL_SESSION_get0_ticket_appdata(session, &data, &len) == 1, "get");
  }
  printf("%s  generate: session %s, appdata %.*s\n", tag,
         session != NULL ? "given" : "none", (int)len,
         data != NULL ? (const char *)data : "");
  return 1;
}

static SSL_TICKET_RETURN dec_ticket(SSL *ssl, SSL_SESSION *session,
                                    const unsigned char *name, size_t name_len,
                                    SSL_TICKET_STATUS status, void *arg) {
  void *data = NULL;
  size_t len = 0;
  (void)ssl;
  (void)name;
  (void)name_len;
  (void)arg;
  dec_calls++;
  if (session != NULL) {
    check(SSL_SESSION_get0_ticket_appdata(session, &data, &len) == 1, "get");
  }
  printf("%s  decrypt: status %d, session %s, appdata %.*s\n", tag, status,
         session != NULL ? "given" : "none", (int)len,
         data != NULL ? (const char *)data : "");
  /* An empty ticket is ignored, as it is for a client without a ticket. */
  if (status == SSL_TICKET_EMPTY || status == SSL_TICKET_NO_DECRYPT) {
    return SSL_TICKET_RETURN_IGNORE;
  }
  return SSL_TICKET_RETURN_USE;
}

static int id_calls;

static int simple_id(SSL *ssl, unsigned char *id, unsigned int *len) {
  (void)ssl;
  id_calls++;
  memset(id, 'x', 16);
  *len = 16;
  return 1;
}

static int refuse(SSL *ssl, int forward_secure) {
  (void)ssl;
  (void)forward_secure;
  return 1;
}

/* Contexts and connections */

static SSL_CTX *server_context(int version, int tickets) {
  SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
  check(ctx != NULL, "SSL_CTX_new");
  check(SSL_CTX_use_certificate_chain_file(ctx, "test-ca/rsa/server.cert"),
        "certificate");
  check(SSL_CTX_use_PrivateKey_file(ctx, "test-ca/rsa/server.key",
                                    SSL_FILETYPE_PEM),
        "key");
  SSL_CTX_set_max_proto_version(ctx, version);
  if (!tickets) {
    SSL_CTX_set_options(ctx, SSL_OP_NO_TICKET);
  }
  return ctx;
}

static SSL_CTX *client_context(int version) {
  SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
  check(ctx != NULL, "SSL_CTX_new");
  SSL_CTX_set_max_proto_version(ctx, version);
  SSL_CTX_set_min_proto_version(ctx, version);
  SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
  return ctx;
}

static struct pair new_pair(SSL_CTX *client_ctx, SSL_CTX *server_ctx,
                            SSL_SESSION *session, const char *host) {
  struct pair p = {SSL_new(client_ctx), SSL_new(server_ctx)};
  BIO *client_bio, *server_bio;
  check(p.client && p.server, "SSL_new");
  check(BIO_new_bio_pair(&client_bio, 0, &server_bio, 0), "BIO pair");
  SSL_set_bio(p.client, client_bio, client_bio);
  SSL_set_bio(p.server, server_bio, server_bio);
  SSL_set_connect_state(p.client);
  SSL_set_accept_state(p.server);
  check(SSL_set_tlsext_host_name(p.client, host), "host name");
  if (session != NULL) {
    check(SSL_set_session(p.client, session), "SSL_set_session");
  }
  return p;
}

static int run_handshake(struct pair p, int *reason) {
  int client_done = 0, server_done = 0;
  *reason = 0;
  for (int i = 0; i < 10 && !(client_done && server_done); i++) {
    client_done = client_done || SSL_do_handshake(p.client) == 1;
    ERR_clear_error();
    server_done = server_done || SSL_do_handshake(p.server) == 1;
    if (*reason == 0) {
      *reason = ERR_GET_REASON(ERR_peek_error());
    }
    ERR_clear_error();
  }
  return client_done && server_done;
}

/**
 * Connect, offering `*session`, then exchange data so that the client reads
 * the tickets. Returns whether the server resumed, and replaces `*session`
 * with what the client has.
 */
static int connect_once(SSL_CTX *client_ctx, SSL_CTX *server_ctx,
                        SSL_SESSION **session, const char *host, int *done,
                        int *reason) {
  struct pair p = new_pair(client_ctx, server_ctx, *session, host);
  int reused = 0;
  char buffer[8] = {0};
  *done = run_handshake(p, reason);
  if (*done) {
    check(SSL_write(p.client, "ping", 4) == 4, "write");
    check(SSL_read(p.server, buffer, sizeof(buffer)) == 4, "read");
    check(SSL_write(p.server, "pong", 4) == 4, "write back");
    check(SSL_read(p.client, buffer, sizeof(buffer)) == 4, "read back");
    reused = SSL_session_reused(p.server);
    SSL_SESSION_free(*session);
    *session = SSL_get1_session(p.client);
  }
  SSL_shutdown(p.client);
  SSL_shutdown(p.server);
  SSL_free(p.client);
  SSL_free(p.server);
  ERR_clear_error();
  return reused;
}

/* Scenario 1: what a ticket gives to a connection that the server refuses.
 * mode 0 changes the name, mode 1 changes the cipher suite. */

static void leak_scenario(int version, int mode) {
  SSL_CTX *server_ctx = server_context(version, 1);
  SSL_CTX *client_ctx = client_context(version);
  SSL_SESSION *session = NULL;
  int reused, done, reason;
  const char *second_host = mode == 0 ? "b.example" : "a.example";
  const char *version_text = version == TLS1_2_VERSION ? "1.2" : "1.3";

  printf("leak: tls %s, changed %s\n", version_text,
         mode == 0 ? "name" : "cipher");
  /* A TLS 1.2 client without a ticket sends an empty one, which the
   * callback must ignore, so the callback is set after the first handshake. */
  check(SSL_CTX_set_session_ticket_cb(server_ctx, gen_ticket, NULL, NULL) == 1,
        "callbacks");
  if (version == TLS1_2_VERSION) {
    SSL_CTX_set_cipher_list(client_ctx, "ECDHE-RSA-AES128-GCM-SHA256");
  } else {
    SSL_CTX_set_ciphersuites(client_ctx, "TLS_AES_128_GCM_SHA256");
  }
  tenant_set = 1;
  tag = "[1]";
  reused = connect_once(client_ctx, server_ctx, &session, "a.example", &done,
                        &reason);
  printf(" first: done %d, reused %d\n", done, reused);
  check(SSL_CTX_set_session_ticket_cb(server_ctx, gen_ticket, dec_ticket,
                                      NULL) == 1,
        "callbacks");

  tenant_set = 0;
  if (mode == 1) {
    if (version == TLS1_2_VERSION) {
      SSL_CTX_set_cipher_list(client_ctx, "ECDHE-RSA-AES256-GCM-SHA384");
    } else {
      SSL_CTX_set_ciphersuites(client_ctx, "TLS_AES_256_GCM_SHA384");
    }
  }
  tag = "[2]";
  reused = connect_once(client_ctx, server_ctx, &session, second_host, &done,
                        &reason);
  printf(" second: done %d, reused %d\n", done, reused);

  tag = "[3]";
  reused = connect_once(client_ctx, server_ctx, &session, second_host, &done,
                        &reason);
  printf(" third: done %d, reused %d\n", done, reused);
  tag = "";

  SSL_SESSION_free(session);
  SSL_CTX_free(server_ctx);
  SSL_CTX_free(client_ctx);
}

/* Scenario 2: session IDs, with the cache and the tickets on or off */

static void id_scenario(void) {
  for (int tickets = 0; tickets <= 1; tickets++) {
    for (int cache = 0; cache <= 1; cache++) {
      for (int callback = 0; callback <= 1; callback++) {
        SSL_CTX *server_ctx = server_context(TLS1_2_VERSION, tickets);
        SSL_CTX *client_ctx = client_context(TLS1_2_VERSION);
        SSL_SESSION *session = NULL;
        int done, reason;
        unsigned int len = 0;
        SSL_CTX_set_session_cache_mode(server_ctx, cache ? SSL_SESS_CACHE_SERVER
                                                         : SSL_SESS_CACHE_OFF);
        if (callback) {
          check(SSL_CTX_set_generate_session_id(server_ctx, simple_id) == 1,
                "id");
        }
        id_calls = 0;
        connect_once(client_ctx, server_ctx, &session, "a.example", &done,
                     &reason);
        if (done) {
          SSL_SESSION_get_id(session, &len);
        }
        printf("ids: tickets %d, cache %d, callback %d: done %d, id length "
               "%u, calls %d\n",
               tickets, cache, callback, done, len, id_calls);
        SSL_SESSION_free(session);
        SSL_CTX_free(server_ctx);
        SSL_CTX_free(client_ctx);
      }
    }
  }
}

/* Scenario 3: two sessions with one ID */

static void duplicate_scenario(void) {
  SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
  SSL_SESSION *first = SSL_SESSION_new(), *second = SSL_SESSION_new();
  SSL_SESSION *other = SSL_SESSION_new();
  check(ctx && first && second && other, "new");
  check(SSL_SESSION_set1_id(first, (const unsigned char *)"dup", 3) == 1, "id");
  check(SSL_SESSION_set1_id(second, (const unsigned char *)"dup", 3) == 1,
        "id");
  check(SSL_SESSION_set1_id(other, (const unsigned char *)"dup", 3) == 1, "id");
  check(SSL_SESSION_set_protocol_version(first, TLS1_2_VERSION) == 1, "v");
  check(SSL_SESSION_set_protocol_version(second, TLS1_2_VERSION) == 1, "v");
  check(SSL_SESSION_set_protocol_version(other, TLS1_3_VERSION) == 1, "v");
  printf("duplicates: add first %d, sessions %ld\n",
         SSL_CTX_add_session(ctx, first), SSL_CTX_sess_number(ctx));
  printf("  add second %d, sessions %ld\n", SSL_CTX_add_session(ctx, second),
         SSL_CTX_sess_number(ctx));
  printf("  add second again %d, sessions %ld\n",
         SSL_CTX_add_session(ctx, second), SSL_CTX_sess_number(ctx));
  printf("  add other version %d, sessions %ld\n",
         SSL_CTX_add_session(ctx, other), SSL_CTX_sess_number(ctx));
  printf("  remove first %d, sessions %ld\n",
         SSL_CTX_remove_session(ctx, first), SSL_CTX_sess_number(ctx));
  printf("  first resumable %d\n", SSL_SESSION_is_resumable(first));
  SSL_SESSION_free(first);
  SSL_SESSION_free(second);
  SSL_SESSION_free(other);
  SSL_CTX_free(ctx);
}

/* Scenario 4: a TLS 1.3 ticket used twice by one client */

static void reuse_scenario(void) {
  SSL_CTX *server_ctx = server_context(TLS1_3_VERSION, 1);
  SSL_CTX *client_ctx = client_context(TLS1_3_VERSION);
  SSL_SESSION *session = NULL, *kept;
  int reused, done, reason;
  reused = connect_once(client_ctx, server_ctx, &session, "a.example", &done,
                        &reason);
  printf("reuse: first done %d, reused %d\n", done, reused);
  kept = session;
  session = NULL;
  for (int i = 0; i < 2; i++) {
    SSL *client;
    struct pair p;
    SSL_SESSION *offered = kept;
    p = new_pair(client_ctx, server_ctx, offered, "a.example");
    client = p.client;
    reused = run_handshake(p, &reason);
    printf(" again %d: done %d, reason %d", i, reused, reason);
    if (reused) {
      printf(", server reused %d", SSL_session_reused(p.server));
    }
    printf("\n");
    SSL_free(client);
    SSL_free(p.server);
    ERR_clear_error();
  }
  SSL_SESSION_free(kept);
  SSL_CTX_free(server_ctx);
  SSL_CTX_free(client_ctx);
}

/* Scenario 5: what SSL_get_session gives for a refused session, and the cache
 * count */

static void refused_scenario(int version) {
  SSL_CTX *server_ctx = server_context(version, 1);
  SSL_CTX *client_ctx = client_context(version);
  SSL_SESSION *session = NULL;
  struct pair p;
  int done, reason, reused;
  SSL_CTX_set_not_resumable_session_callback(server_ctx, refuse);
  p = new_pair(client_ctx, server_ctx, NULL, "a.example");
  done = run_handshake(p, &reason);
  printf("refused: tls %s, done %d\n",
         version == TLS1_2_VERSION ? "1.2" : "1.3", done);
  if (done) {
    SSL_SESSION *server = SSL_get_session(p.server);
    printf("  server session %s", server != NULL ? "given" : "none");
    if (server != NULL) {
      printf(", resumable %d", SSL_SESSION_is_resumable(server));
    }
    printf("\n");
  }
  SSL_free(p.client);
  SSL_free(p.server);
  ERR_clear_error();
  reused = connect_once(client_ctx, server_ctx, &session, "a.example", &done,
                        &reason);
  printf("  again: done %d, reused %d\n", done, reused);
  printf("  sessions in cache %ld\n", SSL_CTX_sess_number(server_ctx));
  SSL_SESSION_free(session);
  SSL_CTX_free(server_ctx);
  SSL_CTX_free(client_ctx);
}

/* Scenario 6: the cache and the application data, through i2d and d2i */

static void encode_scenario(void) {
  SSL_CTX *server_ctx = server_context(TLS1_3_VERSION, 1);
  SSL_CTX *client_ctx = client_context(TLS1_3_VERSION);
  struct pair p;
  int done, reason;
  SSL_SESSION *server, *read;
  unsigned char *der = NULL;
  const unsigned char *in;
  int len;
  void *data = NULL;
  size_t n = 0;

  check(SSL_CTX_set_session_ticket_cb(server_ctx, gen_ticket, NULL, NULL) == 1,
        "callbacks");
  tenant_set = 1;
  p = new_pair(client_ctx, server_ctx, NULL, "a.example");
  done = run_handshake(p, &reason);
  printf("encode: done %d\n", done);
  server = SSL_get1_session(p.server);
  check(server != NULL, "server session");
  check(SSL_SESSION_get0_ticket_appdata(server, &data, &n) == 1, "get");
  printf("  server session: appdata %.*s\n", (int)n,
         data != NULL ? (const char *)data : "");
  len = i2d_SSL_SESSION(server, &der);
  check(len > 0, "i2d");
  in = der;
  read = d2i_SSL_SESSION(NULL, &in, len);
  check(read != NULL, "d2i");
  data = NULL;
  n = 0;
  check(SSL_SESSION_get0_ticket_appdata(read, &data, &n) == 1, "get");
  printf("  read back: appdata %.*s\n", (int)n,
         data != NULL ? (const char *)data : "");
  SSL_SESSION_free(read);
  OPENSSL_free(der);
  SSL_SESSION_free(server);
  SSL_free(p.client);
  SSL_free(p.server);
  ERR_clear_error();
  tenant_set = 0;
  SSL_CTX_free(server_ctx);
  SSL_CTX_free(client_ctx);
}

/* Scenario 7: the cache count after a handshake, and a ticket that fails */

static void count_scenario(int version) {
  SSL_CTX *server_ctx = server_context(version, 1);
  SSL_CTX *client_ctx = client_context(version);
  SSL_SESSION *session = NULL;
  int done, reason, reused;
  reused = connect_once(client_ctx, server_ctx, &session, "a.example", &done,
                        &reason);
  printf("count: tls %s, done %d, reused %d, sessions %ld\n",
         version == TLS1_2_VERSION ? "1.2" : "1.3", done, reused,
         SSL_CTX_sess_number(server_ctx));
  SSL_SESSION_free(session);
  SSL_CTX_free(server_ctx);
  SSL_CTX_free(client_ctx);
}

static void failing_ticket_scenario(void) {
  SSL_CTX *server_ctx = server_context(TLS1_3_VERSION, 1);
  SSL_CTX *client_ctx = client_context(TLS1_3_VERSION);
  SSL_SESSION *session = NULL;
  struct pair p;
  int done, reason;
  check(SSL_CTX_set_session_ticket_cb(server_ctx, gen_ticket, NULL, NULL) == 1,
        "callbacks");
  gen_calls = 0;
  gen_fail_at = 2;
  p = new_pair(client_ctx, server_ctx, NULL, "a.example");
  done = run_handshake(p, &reason);
  printf(
      "ticket fails on the second: server done %d, reason %d, generated %d\n",
      done, reason, gen_calls);
  SSL_free(p.client);
  SSL_free(p.server);
  ERR_clear_error();
  gen_fail_at = 0;
  SSL_SESSION_free(session);
  SSL_CTX_free(server_ctx);
  SSL_CTX_free(client_ctx);
}

int main(int argc, char **argv) {
  if (argc > 1 && strcmp(argv[1], "other") == 0) {
    /* OpenSSL resumes across names, resumes a TLS 1.2 session with a suite
     * that the client did not offer, and 3.0 and 3.5 differ on tickets after
     * a TLS 1.3 session with another suite, so these run with ours only. */
    leak_scenario(TLS1_2_VERSION, 0);
    leak_scenario(TLS1_3_VERSION, 0);
    leak_scenario(TLS1_2_VERSION, 1);
    leak_scenario(TLS1_3_VERSION, 1);
    printf("done\n");
    return 0;
  }
  id_scenario();
  duplicate_scenario();
  reuse_scenario();
  refused_scenario(TLS1_2_VERSION);
  refused_scenario(TLS1_3_VERSION);
  encode_scenario();
  count_scenario(TLS1_2_VERSION);
  count_scenario(TLS1_3_VERSION);
  failing_ticket_scenario();
  printf("done\n");
  return 0;
}
