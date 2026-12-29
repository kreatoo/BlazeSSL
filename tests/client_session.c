/**
 * Client sessions: what a connection gives out, what it resumes, and the
 * `SSL_SESSION` object itself.
 *
 * The output must be the same with OpenSSL's libssl and with ours.
 *
 * With the argument "names" it shows where we are stricter than OpenSSL on
 * purpose, and is run with our library only.
 */

/* SSL_set1_host is deprecated from 4.0 on. */
#define OPENSSL_SUPPRESS_DEPRECATED

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <openssl/opensslv.h>
/* 3.3 added the `time_t` forms. Older releases have only the `long` ones. */
#if OPENSSL_VERSION_NUMBER < 0x30300000L
#define SSL_SESSION_get_time_ex SSL_SESSION_get_time
#define SSL_SESSION_set_time_ex SSL_SESSION_set_time
#endif
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

static void check(int ok, const char *what) {
  if (!ok) {
    printf("failed: %s\n", what);
    ERR_print_errors_fp(stdout);
    exit(1);
  }
}

/** Whether there was an error, which this also forgets. */
static int had_error(void) {
  int result = ERR_peek_error() != 0;
  ERR_clear_error();
  return result;
}

/** Print what a call returned, and then the reason for its error. */
static void report_reason(const char *what, long result) {
  int reason = ERR_GET_REASON(ERR_peek_error());
  printf("  %s: %ld, reason %d, errors %d\n", what, result, reason,
         had_error());
}

/** Print what a call returned, and then whether it left an error. */
static void report(const char *what, long result) {
  printf("  %s: %ld, errors %d\n", what, result, had_error());
}

/* Callbacks */

static int new_calls, remove_calls, verify_calls;
static int keep_sessions = 1;
static SSL_SESSION *newest;

static void forget_newest(void) {
  SSL_SESSION_free(newest);
  newest = NULL;
}

static int new_session(SSL *ssl, SSL_SESSION *session) {
  if (new_calls++ == 0) {
    printf("  new session: is the connection's %d, resumable %d, reused %d\n",
           SSL_get_session(ssl) == session, SSL_SESSION_is_resumable(session),
           SSL_session_reused(ssl));
  }
  if (!keep_sessions) {
    return 0;
  }
  forget_newest();
  newest = session;
  return 1;
}

static void remove_session(SSL_CTX *ctx, SSL_SESSION *session) {
  (void)ctx;
  unsigned int len;
  SSL_SESSION_get_id(session, &len);
  check(len > 0, "removed a session without an id");
  remove_calls++;
}

static int verify(int ok, X509_STORE_CTX *store) {
  (void)store;
  verify_calls++;
  return ok;
}

static int servername(SSL *ssl, int *alert, void *arg) {
  (void)ssl;
  (void)alert;
  (void)arg;
  return SSL_TLSEXT_ERR_OK;
}

static int alpn(SSL *ssl, const unsigned char **out, unsigned char *out_len,
                const unsigned char *in, unsigned int in_len, void *arg) {
  (void)ssl;
  (void)in_len;
  (void)arg;
  *out = in + 1;
  *out_len = in[0];
  return SSL_TLSEXT_ERR_OK;
}

/* Contexts and connections */

static SSL_CTX *server_context(void) {
  SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
  check(ctx != NULL, "SSL_CTX_new");
  check(SSL_CTX_use_certificate_chain_file(ctx, "test-ca/rsa/server.cert"),
        "certificate");
  check(SSL_CTX_use_PrivateKey_file(ctx, "test-ca/rsa/server.key",
                                    SSL_FILETYPE_PEM),
        "key");
  check(SSL_CTX_load_verify_locations(ctx, "test-ca/rsa/ca.cert", NULL), "CA");
  SSL_CTX_set_tlsext_servername_callback(ctx, servername);
  SSL_CTX_set_alpn_select_cb(ctx, alpn, NULL);
  check(SSL_CTX_set_session_id_context(ctx, (const unsigned char *)"test", 4),
        "session id context");
  return ctx;
}

static SSL_CTX *client_context(int version, int cache_mode, int trusted) {
  SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
  check(ctx != NULL, "SSL_CTX_new");
  if (version != 0) {
    SSL_CTX_set_min_proto_version(ctx, version);
    SSL_CTX_set_max_proto_version(ctx, version);
  }
  if (trusted) {
    check(SSL_CTX_load_verify_locations(ctx, "test-ca/rsa/ca.cert", NULL),
          "CA");
  }
  SSL_CTX_set_verify(ctx, trusted ? SSL_VERIFY_PEER : SSL_VERIFY_NONE, verify);
  SSL_CTX_set_session_cache_mode(ctx, cache_mode);
  SSL_CTX_sess_set_new_cb(ctx, new_session);
  SSL_CTX_sess_set_remove_cb(ctx, remove_session);
  return ctx;
}

struct pair {
  SSL *client, *server;
};

static struct pair new_pair(SSL_CTX *client_ctx, SSL_CTX *server_ctx,
                            const char *host) {
  struct pair p = {SSL_new(client_ctx), SSL_new(server_ctx)};
  BIO *client_bio, *server_bio;
  check(p.client && p.server, "SSL_new");
  check(BIO_new_bio_pair(&client_bio, 0, &server_bio, 0), "BIO pair");
  SSL_set_bio(p.client, client_bio, client_bio);
  SSL_set_bio(p.server, server_bio, server_bio);
  SSL_set_connect_state(p.client);
  SSL_set_accept_state(p.server);
  if (host != NULL) {
    check(SSL_set_tlsext_host_name(p.client, host), "host name");
  }
  return p;
}

static int handshake(struct pair p) {
  int client_done = 0, server_done = 0;
  for (int i = 0; i < 10 && !(client_done && server_done); i++) {
    client_done = client_done || SSL_do_handshake(p.client) == 1;
    server_done = server_done || SSL_do_handshake(p.server) == 1;
  }
  ERR_clear_error();
  return client_done && server_done;
}

/** Send data both ways. The client gets TLS1.3 tickets on the way. */
static int exchange(struct pair p) {
  char buffer[8] = {0};
  int ok = SSL_write(p.client, "ping", 4) == 4 &&
           SSL_read(p.server, buffer, sizeof(buffer)) == 4 &&
           SSL_write(p.server, "pong", 4) == 4 &&
           SSL_read(p.client, buffer, sizeof(buffer)) == 4 &&
           SSL_read(p.client, buffer, sizeof(buffer)) <= 0;
  ERR_clear_error();
  return ok;
}

static void close_pair(struct pair p) {
  SSL_shutdown(p.client);
  SSL_shutdown(p.server);
  SSL_shutdown(p.client);
  SSL_free(p.client);
  SSL_free(p.server);
  ERR_clear_error();
}

/** Connect, offering `session`, and return whether it was resumed. */
static int resumes(SSL_CTX *client_ctx, SSL_CTX *server_ctx, const char *host,
                   SSL_SESSION *session) {
  struct pair p = new_pair(client_ctx, server_ctx, host);
  check(SSL_set_session(p.client, session), "SSL_set_session");
  check(handshake(p) && exchange(p), "handshake");
  int reused = SSL_session_reused(p.client);
  check(reused == SSL_session_reused(p.server), "both sides agree");
  close_pair(p);
  return reused;
}

/** Connect and return the session to resume with. */
static SSL_SESSION *make_session(SSL_CTX *client_ctx, SSL_CTX *server_ctx,
                                 const char *host) {
  struct pair p = new_pair(client_ctx, server_ctx, host);
  check(handshake(p) && exchange(p), "handshake");
  SSL_SESSION *session = SSL_get1_session(p.client);
  check(session != NULL, "SSL_get1_session");
  close_pair(p);
  return session;
}

/* What a session says */

static void describe(const char *name, SSL *ssl, SSL_SESSION *session) {
  unsigned int id_len = 99, context_len = 99;
  const unsigned char *id, *context, *selected, *ticket;
  size_t selected_len = 99, ticket_len = 99;

  if (session == NULL) {
    printf("  %s: none\n", name);
    return;
  }
  id = SSL_SESSION_get_id(session, &id_len);
  context = SSL_SESSION_get0_id_context(session, &context_len);
  SSL_SESSION_get0_alpn_selected(session, &selected, &selected_len);
  SSL_SESSION_get0_ticket(session, &ticket, &ticket_len);
  printf("  %s: version %x, resumable %d, id %u, context %u, ticket %d/%d, "
         "hint %d\n",
         name, (unsigned)SSL_SESSION_get_protocol_version(session),
         SSL_SESSION_is_resumable(session), id_len, context_len,
         SSL_SESSION_has_ticket(session), ticket_len > 0,
         SSL_SESSION_get_ticket_lifetime_hint(session) > 0);
  printf("    host %s, alpn %.*s, peer %d, timeout %ld, early data %u\n",
         SSL_SESSION_get0_hostname(session) ? SSL_SESSION_get0_hostname(session)
                                            : "(none)",
         (int)selected_len, selected ? (const char *)selected : "",
         SSL_SESSION_get0_peer(session) != NULL,
         SSL_SESSION_get_timeout(session),
         SSL_SESSION_get_max_early_data(session));
  check(id != NULL && context != NULL, "pointers");
  long age = (long)time(NULL) - (long)SSL_SESSION_get_time_ex(session);
  /* time() can lag the clock the session was stamped with by a second */
  check(age >= -1 && age < 100, "time");
  if (ssl != NULL && SSL_SESSION_get0_cipher(session) != NULL) {
    printf("    cipher of the connection: %d\n",
           SSL_SESSION_get0_cipher(session) == SSL_get_current_cipher(ssl));
  }
}

static void describe_ssl(const char *name, SSL *ssl) {
  X509 *peer = SSL_get1_peer_certificate(ssl);
  printf("  %s: reused %d, verify result %ld, peer %d, errors %d\n", name,
         SSL_session_reused(ssl), SSL_get_verify_result(ssl), peer != NULL,
         had_error());
  X509_free(peer);
}

/* Scenarios */

static void one_session(int version) {
  printf("one session (%s)\n", version == TLS1_3_VERSION ? "1.3" : "1.2");
  SSL_CTX *server_ctx = server_context();
  SSL_CTX *client_ctx = client_context(version, SSL_SESS_CACHE_CLIENT, 1);
  if (version == TLS1_2_VERSION) {
    SSL_CTX_set_options(server_ctx, SSL_OP_NO_TICKET);
  }
  new_calls = remove_calls = verify_calls = 0;

  struct pair p = new_pair(client_ctx, server_ctx, "localhost");
  check(SSL_set_alpn_protos(p.client, (const unsigned char *)"\x02h2", 3) == 0,
        "ALPN");
  printf("  before: session %d/%d, reused %d\n",
         SSL_get_session(p.client) != NULL, SSL_get1_session(p.client) != NULL,
         SSL_session_reused(p.client));
  SSL_do_handshake(p.client);
  ERR_clear_error();
  SSL_SESSION *early = SSL_get1_session(p.client);
  printf("  under way: session %d, resumable %d, reused %d\n", early != NULL,
         SSL_SESSION_is_resumable(early), SSL_session_reused(p.client));
  check(handshake(p), "handshake");
  printf("  connected: new %d, the same object %d\n", new_calls > 0,
         SSL_get_session(p.client) == early);
  SSL_SESSION_free(early);
  describe_ssl("client", p.client);
  describe("client session", p.client, SSL_get_session(p.client));
  check(exchange(p), "exchange");
  printf("  after data: new %d, newest is the connection's %d\n", new_calls > 0,
         SSL_get_session(p.client) == newest);
  describe("client session", p.client, SSL_get_session(p.client));
  describe("server session", p.server, SSL_get_session(p.server));
  SSL_SESSION *first = SSL_get1_session(p.client);
  printf("  verified by callback: %d\n", verify_calls > 0);
  close_pair(p);
  printf("  freed: resumable %d, removed %d\n", SSL_SESSION_is_resumable(first),
         remove_calls);

  for (int attempt = 1; attempt <= 2; attempt++) {
    new_calls = verify_calls = remove_calls = 0;
    p = new_pair(client_ctx, server_ctx, "localhost");
    check(SSL_set_alpn_protos(p.client, (const unsigned char *)"\x02h2", 3) ==
              0,
          "ALPN");
    printf("  attempt %d: set %d, ", attempt, SSL_set_session(p.client, first));
    printf("is the connection's %d, reused %d, verify result %ld\n",
           SSL_get_session(p.client) == first, SSL_session_reused(p.client),
           SSL_get_verify_result(p.client));
    check(handshake(p) && exchange(p), "handshake");
    describe_ssl("client", p.client);
    describe_ssl("server", p.server);
    printf("  callbacks: verify %d, new %d, removed %d\n", verify_calls > 0,
           new_calls > 0, remove_calls);
    printf("  the same session %d, offered one still resumable %d\n",
           SSL_get_session(p.client) == first, SSL_SESSION_is_resumable(first));
    describe("client session", p.client, SSL_get_session(p.client));
    close_pair(p);
  }

  printf("  the newest one resumes: %d\n",
         resumes(client_ctx, server_ctx, "localhost", newest));

  SSL_SESSION_free(first);
  forget_newest();
  remove_calls = 0;
  SSL_CTX_free(client_ctx);
  printf("  freeing the context removes sessions: %d\n", remove_calls > 0);
  SSL_CTX_free(server_ctx);
}

static void freed(int version) {
  printf("freed things (%s)\n", version == TLS1_3_VERSION ? "1.3" : "1.2");
  SSL_CTX *server_ctx = server_context();
  new_calls = 1;

  const int modes[] = {SSL_SESS_CACHE_CLIENT,
                       SSL_SESS_CACHE_CLIENT | SSL_SESS_CACHE_NO_INTERNAL_STORE,
                       SSL_SESS_CACHE_OFF};
  for (int i = 0; i < 3; i++) {
    SSL_CTX *first_ctx = client_context(version, modes[i], 1);
    new_calls = 0;
    SSL_SESSION *session = make_session(first_ctx, server_ctx, "localhost");
    printf("  mode %x: new %d, resumable %d\n", (unsigned)modes[i],
           new_calls > 0, SSL_SESSION_is_resumable(session));
    forget_newest();
    SSL_CTX_free(first_ctx);
    printf("  context freed: resumable %d\n",
           SSL_SESSION_is_resumable(session));
    SSL_CTX *second_ctx = client_context(version, modes[i], 1);
    new_calls = 1;
    printf("  resumed on another context: %d\n",
           resumes(second_ctx, server_ctx, "localhost", session));
    forget_newest();
    SSL_SESSION_free(session);
    SSL_CTX_free(second_ctx);
  }

  /* A connection that is not shut down spoils its session. */
  SSL_CTX *client_ctx = client_context(version, SSL_SESS_CACHE_OFF, 1);
  struct pair p = new_pair(client_ctx, server_ctx, "localhost");
  check(handshake(p) && exchange(p), "handshake");
  SSL_SESSION *session = SSL_get1_session(p.client);
  SSL_free(p.client);
  SSL_free(p.server);
  printf("  not shut down: resumable %d\n", SSL_SESSION_is_resumable(session));
  report("resumed", resumes(client_ctx, server_ctx, "localhost", session));
  SSL_SESSION_free(session);

  /* The copy of a connected client. */
  p = new_pair(client_ctx, server_ctx, "localhost");
  check(handshake(p) && exchange(p), "handshake");
  struct pair q = new_pair(client_ctx, server_ctx, "localhost");
  printf("  copied: %d\n", SSL_copy_session_id(q.client, p.client));
  check(handshake(q) && exchange(q), "handshake");
  printf("  resumed: %d\n", SSL_session_reused(q.client));
  close_pair(q);
  close_pair(p);

  /* Taking the session away again. */
  session = make_session(client_ctx, server_ctx, "localhost");
  p = new_pair(client_ctx, server_ctx, "localhost");
  check(SSL_set_session(p.client, session), "set");
  printf("  set NULL: %d, ", SSL_set_session(p.client, NULL));
  printf("session %d\n", SSL_get_session(p.client) != NULL);
  check(handshake(p) && exchange(p), "handshake");
  printf("  resumed: %d\n", SSL_session_reused(p.client));
  close_pair(p);
  SSL_SESSION_free(session);

  SSL_CTX_free(client_ctx);
  SSL_CTX_free(server_ctx);
}

static void versions(void) {
  printf("versions\n");
  SSL_CTX *server_ctx = server_context();
  SSL_CTX *any = client_context(0, SSL_SESS_CACHE_OFF, 1);
  SSL_CTX *old = client_context(TLS1_2_VERSION, SSL_SESS_CACHE_OFF, 1);
  SSL_CTX *new = client_context(TLS1_3_VERSION, SSL_SESS_CACHE_OFF, 1);
  SSL_SESSION *old_session = make_session(old, server_ctx, "localhost");
  SSL_SESSION *new_session_ = make_session(new, server_ctx, "localhost");
  printf("  1.2 session, any version: %d\n",
         resumes(any, server_ctx, "localhost", old_session));
  printf("  1.2 session, 1.3 only: %d\n",
         resumes(new, server_ctx, "localhost", old_session));
  printf("  1.3 session, 1.2 only: %d\n",
         resumes(old, server_ctx, "localhost", new_session_));
  printf("  1.3 session, any version: %d\n",
         resumes(any, server_ctx, "localhost", new_session_));
  printf("  errors %d\n", had_error());
  SSL_SESSION_free(old_session);
  SSL_SESSION_free(new_session_);
  SSL_CTX_free(any);
  SSL_CTX_free(old);
  SSL_CTX_free(new);
  SSL_CTX_free(server_ctx);
}

/**
 * A resumed connection does not check the certificate. It reports what the
 * first one found.
 */
static void verification(int version) {
  printf("verification (%s)\n", version == TLS1_3_VERSION ? "1.3" : "1.2");
  SSL_CTX *server_ctx = server_context();
  for (int first_trusted = 0; first_trusted <= 1; first_trusted++) {
    SSL_CTX *first_ctx =
        client_context(version, SSL_SESS_CACHE_OFF, first_trusted);
    SSL_CTX *second_ctx =
        client_context(version, SSL_SESS_CACHE_OFF, !first_trusted);
    SSL_SESSION *session = make_session(first_ctx, server_ctx, "localhost");
    struct pair p = new_pair(second_ctx, server_ctx, "localhost");
    verify_calls = 0;
    check(SSL_set_session(p.client, session), "set");
    printf("  before: verify result %ld\n", SSL_get_verify_result(p.client));
    printf("  connected: %d\n", handshake(p) && exchange(p));
    describe_ssl("client", p.client);
    printf("  verify callback: %d\n", verify_calls > 0);
    close_pair(p);
    SSL_SESSION_free(session);
    SSL_CTX_free(first_ctx);
    SSL_CTX_free(second_ctx);
  }
  SSL_CTX_free(server_ctx);
}

static void client_certificate(int version) {
  printf("client certificate (%s)\n",
         version == TLS1_3_VERSION ? "1.3" : "1.2");
  SSL_CTX *server_ctx = server_context();
  SSL_CTX_set_verify(server_ctx,
                     SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, verify);
  SSL_CTX *client_ctx = client_context(version, SSL_SESS_CACHE_OFF, 1);
  check(
      SSL_CTX_use_certificate_chain_file(client_ctx, "test-ca/rsa/client.cert"),
      "certificate");
  check(SSL_CTX_use_PrivateKey_file(client_ctx, "test-ca/rsa/client.key",
                                    SSL_FILETYPE_PEM),
        "key");
  SSL_SESSION *session = NULL;
  for (int i = 0; i < 2; i++) {
    struct pair p = new_pair(client_ctx, server_ctx, "localhost");
    verify_calls = 0;
    check(SSL_set_session(p.client, session), "set");
    check(handshake(p) && exchange(p), "handshake");
    describe_ssl("client", p.client);
    describe_ssl("server", p.server);
    printf("  verify callbacks: %d\n", verify_calls > 0);
    printf("  server session has the client: %d\n",
           SSL_SESSION_get0_peer(SSL_get_session(p.server)) != NULL);
    SSL_SESSION_free(session);
    session = SSL_get1_session(p.client);
    close_pair(p);
  }
  SSL_SESSION_free(session);
  SSL_CTX_free(client_ctx);
  SSL_CTX_free(server_ctx);
}

/* Threads */

enum { THREADS = 8, CONNECTIONS = 20 };

struct shared {
  SSL_CTX *client_ctx, *server_ctx;
  SSL_SESSION *session;
};

struct worker {
  struct shared *shared;
  int connected, resumed;
};

static void *run_thread(void *arg) {
  struct worker *worker = arg;
  struct shared *shared = worker->shared;
  for (int i = 0; i < CONNECTIONS; i++) {
    struct pair p =
        new_pair(shared->client_ctx, shared->server_ctx, "localhost");
    SSL_set_session(p.client, shared->session);
    worker->connected += handshake(p) && exchange(p);
    worker->resumed += SSL_session_reused(p.client);
    close_pair(p);
  }
  return NULL;
}

static void threads(int version) {
  struct shared shared;
  shared.server_ctx = server_context();
  shared.client_ctx = client_context(version, SSL_SESS_CACHE_OFF, 1);
  shared.session =
      make_session(shared.client_ctx, shared.server_ctx, "localhost");

  pthread_t thread[THREADS];
  struct worker worker[THREADS];
  int connected = 0, resumed = 0;
  for (int i = 0; i < THREADS; i++) {
    worker[i] = (struct worker){&shared, 0, 0};
    check(pthread_create(&thread[i], NULL, run_thread, &worker[i]) == 0,
          "thread");
  }
  for (int i = 0; i < THREADS; i++) {
    pthread_join(thread[i], NULL);
    connected += worker[i].connected;
    resumed += worker[i].resumed;
  }
  printf("shared by threads (%s): connected %d\n",
         version == TLS1_3_VERSION ? "1.3" : "1.2", connected);
  /* A TLS1.3 ticket is used once by us. */
  if (version == TLS1_2_VERSION) {
    printf("  resumed %d\n", resumed);
  }

  SSL_SESSION_free(shared.session);
  SSL_CTX_free(shared.client_ctx);
  SSL_CTX_free(shared.server_ctx);
}

/* The object */

static int data_new, data_free, data_dup;

static void ex_new(void *parent, void *ptr, CRYPTO_EX_DATA *ad, int idx,
                   long argl, void *argp) {
  (void)parent;
  (void)ptr;
  (void)ad;
  (void)idx;
  (void)argl;
  (void)argp;
  data_new++;
}

static void ex_free(void *parent, void *ptr, CRYPTO_EX_DATA *ad, int idx,
                    long argl, void *argp) {
  (void)parent;
  (void)ptr;
  (void)ad;
  (void)idx;
  (void)argl;
  (void)argp;
  data_free++;
}

static int ex_dup(CRYPTO_EX_DATA *to, const CRYPTO_EX_DATA *from, void **from_d,
                  int idx, long argl, void *argp) {
  (void)to;
  (void)from;
  (void)from_d;
  (void)idx;
  (void)argl;
  (void)argp;
  data_dup++;
  return 1;
}

static void object(int index) {
  printf("object\n");
  data_new = data_free = data_dup = 0;
  SSL_SESSION *session = SSL_SESSION_new();
  check(session != NULL, "SSL_SESSION_new");
  describe("new", NULL, session);
  printf("  cipher %d\n", SSL_SESSION_get0_cipher(session) != NULL);

  unsigned char id[40];
  unsigned int len;
  memset(id, 'a', sizeof(id));
  report("set id", SSL_SESSION_set1_id(session, id, 32));
  report_reason("too long", SSL_SESSION_set1_id(session, id, 33));
  SSL_SESSION_get_id(session, &len);
  printf("  id %u, resumable %d\n", len, SSL_SESSION_is_resumable(session));
  report("set context", SSL_SESSION_set1_id_context(session, id, 32));
  report_reason("too long", SSL_SESSION_set1_id_context(session, id, 33));
  SSL_SESSION_get0_id_context(session, &len);
  printf("  context %u\n", len);

  printf("  host: %d", SSL_SESSION_set1_hostname(session, "example.com"));
  printf(" %s", SSL_SESSION_get0_hostname(session));
  printf(" %d", SSL_SESSION_set1_hostname(session, NULL));
  printf(" %d\n", SSL_SESSION_get0_hostname(session) != NULL);
  printf(
      "  alpn: %d, early data: %d, version: %d\n",
      SSL_SESSION_set1_alpn_selected(session, (const unsigned char *)"h2", 2),
      SSL_SESSION_set_max_early_data(session, 100),
      SSL_SESSION_set_protocol_version(session, TLS1_2_VERSION));

  printf("  time: %ld", (long)SSL_SESSION_set_time_ex(session, 1000));
  printf(" %ld", (long)SSL_SESSION_get_time_ex(session));
  printf(" %ld", SSL_SESSION_set_timeout(session, 50));
  printf(" %ld", SSL_SESSION_get_timeout(session));
  printf(" %ld", SSL_SESSION_set_timeout(session, -1));
  printf(" %ld\n", SSL_SESSION_get_timeout(session));
  report("get_timeout(NULL)", SSL_SESSION_get_timeout(NULL));
  report("set_timeout(NULL)", SSL_SESSION_set_timeout(NULL, 1));
  report("get_time(NULL)", (long)SSL_SESSION_get_time_ex(NULL));
  report("set_time(NULL)", (long)SSL_SESSION_set_time_ex(NULL, 1));
  SSL_SESSION_free(NULL);

  printf("  data: %d", SSL_SESSION_set_ex_data(session, index, "mine"));
  printf(" %s, made %d\n",
         (const char *)SSL_SESSION_get_ex_data(session, index), data_new);
  SSL_SESSION *copy = SSL_SESSION_dup(session);
  check(copy != NULL && copy != session, "dup");
  SSL_SESSION_get_id(copy, &len);
  printf(
      "  copy: id %u, time %ld, timeout %ld, data %s, made %d, copied %d\n",
      len, (long)SSL_SESSION_get_time_ex(copy), SSL_SESSION_get_timeout(copy),
      (const char *)SSL_SESSION_get_ex_data(copy, index), data_new, data_dup);
  SSL_SESSION_free(copy);
  printf("  freed %d\n", data_free);
  printf("  up_ref: %d\n", SSL_SESSION_up_ref(session));
  SSL_SESSION_free(session);
  printf("  freed %d\n", data_free);
  SSL_SESSION_free(session);
  printf("  freed %d\n", data_free);

  unsigned char junk[16] = "not a session!!";
  const unsigned char *from = junk;
  printf("  junk: %d", d2i_SSL_SESSION(NULL, &from, sizeof(junk)) != NULL);
  printf(", errors %d, moved %d\n", had_error(), from != junk);
  printf("  nothing to encode: %d", i2d_SSL_SESSION(NULL, NULL));
  session = SSL_SESSION_new();
  printf(" %d\n", i2d_SSL_SESSION(session, NULL));
  SSL_SESSION_free(session);
  ERR_clear_error();
}

/** The cache of a context, filled by hand. */
static void cache(void) {
  printf("cache\n");
  SSL_CTX *ctx = client_context(0, SSL_SESS_CACHE_CLIENT, 0);
  printf("  timeout %ld", SSL_CTX_get_timeout(ctx));
  printf(", was %ld", SSL_CTX_set_timeout(ctx, 100));
  printf(", now %ld\n", SSL_CTX_get_timeout(ctx));
  printf("  callbacks: %d %d %d\n", SSL_CTX_sess_get_new_cb(ctx) == new_session,
         SSL_CTX_sess_get_remove_cb(ctx) == remove_session,
         SSL_CTX_sess_get_get_cb(ctx) != NULL);

  SSL_SESSION *sessions[3];
  for (int i = 0; i < 3; i++) {
    unsigned char id[1] = {(unsigned char)i};
    sessions[i] = SSL_SESSION_new();
    check(SSL_SESSION_set1_id(sessions[i], id, 1), "id");
    SSL_SESSION_set_time_ex(sessions[i], 1000 * (i + 1));
    SSL_SESSION_set_timeout(sessions[i], 10);
  }
  remove_calls = 0;
  printf("  add: %d", SSL_CTX_add_session(ctx, sessions[0]));
  printf(" again: %d\n", SSL_CTX_add_session(ctx, sessions[0]));
  report("remove", SSL_CTX_remove_session(ctx, sessions[0]));
  printf("    resumable %d, told %d\n", SSL_SESSION_is_resumable(sessions[0]),
         remove_calls);
  report("remove again", SSL_CTX_remove_session(ctx, sessions[0]));
  printf("    told %d\n", remove_calls);
  printf("  remove NULL: %d\n", SSL_CTX_remove_session(ctx, NULL));
  for (int i = 0; i < 3; i++) {
    SSL_CTX_add_session(ctx, sessions[i]);
  }
  remove_calls = 0;
#if OPENSSL_VERSION_NUMBER >= 0x30400000L
  SSL_CTX_flush_sessions_ex(ctx, 2000);
#else
  SSL_CTX_flush_sessions(ctx, 2000);
#endif
  printf("  flushed to 2000: %d\n", remove_calls);
#if OPENSSL_VERSION_NUMBER >= 0x30400000L
  SSL_CTX_flush_sessions_ex(ctx, 2011);
#else
  SSL_CTX_flush_sessions(ctx, 2011);
#endif
  printf("  flushed to 2011: %d\n", remove_calls);
#if OPENSSL_VERSION_NUMBER >= 0x30400000L
  SSL_CTX_flush_sessions_ex(ctx, 0);
#else
  SSL_CTX_flush_sessions(ctx, 0);
#endif
  printf("  flushed: %d, errors %d\n", remove_calls, had_error());
  for (int i = 0; i < 3; i++) {
    SSL_SESSION_free(sessions[i]);
  }

  unsigned char context[33] = {0};
  report("context", SSL_CTX_set_session_id_context(ctx, context, 32));
  report_reason("too long", SSL_CTX_set_session_id_context(ctx, context, 33));
  SSL *ssl = SSL_new(ctx);
  report("of the SSL", SSL_set_session_id_context(ssl, context, 32));
  report_reason("too long", SSL_set_session_id_context(ssl, context, 33));
  SSL_free(ssl);
  SSL_CTX_free(ctx);
}

/** A server's session can be stored and read back. */
static void stored(void) {
  printf("stored\n");
  SSL_CTX *server_ctx = server_context();
  SSL_CTX_set_options(server_ctx, SSL_OP_NO_TICKET);
  SSL_CTX *client_ctx = client_context(TLS1_2_VERSION, SSL_SESS_CACHE_OFF, 1);
  struct pair p = new_pair(client_ctx, server_ctx, "localhost");
  check(handshake(p) && exchange(p), "handshake");
  SSL_SESSION *session = SSL_get_session(p.server);
  int len = i2d_SSL_SESSION(session, NULL);
  unsigned char *encoded = NULL, buffer[8192];
  unsigned char *to = buffer;
  check(len > 0 && len < (int)sizeof(buffer), "length");
  printf("  allocated: %d\n", i2d_SSL_SESSION(session, &encoded) == len);
  printf("  written: %d", i2d_SSL_SESSION(session, &to) == len);
  printf(", moved %d, same %d\n", to - buffer == len,
         memcmp(buffer, encoded, len) == 0);
  const unsigned char *from = encoded;
  SSL_SESSION *read = d2i_SSL_SESSION(NULL, &from, len);
  check(read != NULL, "d2i");
  unsigned int id_len, read_len;
  const unsigned char *id = SSL_SESSION_get_id(session, &id_len);
  const unsigned char *read_id = SSL_SESSION_get_id(read, &read_len);
  printf("  read: moved %d, id %d, version %d, cipher %d\n",
         from - encoded == len,
         id_len == read_len && memcmp(id, read_id, id_len) == 0,
         SSL_SESSION_get_protocol_version(read) ==
             SSL_SESSION_get_protocol_version(session),
         SSL_SESSION_get0_cipher(read) == SSL_SESSION_get0_cipher(session));
  SSL_SESSION_free(read);
  OPENSSL_free(encoded);
  close_pair(p);
  SSL_CTX_free(client_ctx);
  SSL_CTX_free(server_ctx);
}

/**
 * We offer a session only for the names it was made for, because nobody checks
 * the certificate again. OpenSSL leaves that to the application and the server.
 */
static void names(int version) {
  printf("names (%s)\n", version == TLS1_3_VERSION ? "1.3" : "1.2");
  SSL_CTX *server_ctx = server_context();
  SSL_CTX *client_ctx = client_context(version, SSL_SESS_CACHE_OFF, 1);
  new_calls = 1;
  const char *others[] = {"other.localhost", NULL, "localhost"};
  for (int i = 0; i < 3; i++) {
    SSL_SESSION *session = make_session(client_ctx, server_ctx, "localhost");
    printf("  host %s: %d\n", others[i] ? others[i] : "(none)",
           resumes(client_ctx, server_ctx, others[i], session));
    SSL_SESSION_free(session);
  }

  /* The name the certificate must have. */
  SSL_SESSION *session = make_session(client_ctx, server_ctx, "localhost");
  struct pair p = new_pair(client_ctx, server_ctx, "localhost");
  check(SSL_set1_host(p.client, "testserver.com"), "SSL_set1_host");
  check(SSL_set_session(p.client, session), "set");
  check(handshake(p), "handshake");
  printf("  another expected name: %d, verify result %ld\n",
         SSL_session_reused(p.client), SSL_get_verify_result(p.client));
  close_pair(p);
  SSL_SESSION_free(session);

  /* The names that count are those at the time the certificate is checked. */
  p = new_pair(client_ctx, server_ctx, "localhost");
  SSL_do_handshake(p.client);
  ERR_clear_error();
  X509_VERIFY_PARAM *param = SSL_get0_param(p.client);
  check(X509_VERIFY_PARAM_set1_host(param, "localhost", 0), "set1_host");
  check(handshake(p) && exchange(p), "handshake");
  session = SSL_get1_session(p.client);
  close_pair(p);
  printf("  set during the handshake, not expected: %d\n",
         resumes(client_ctx, server_ctx, "localhost", session));
  p = new_pair(client_ctx, server_ctx, "localhost");
  check(SSL_set1_host(p.client, "localhost"), "SSL_set1_host");
  check(SSL_set_session(p.client, session), "set");
  check(handshake(p), "handshake");
  printf("  expected: %d\n", SSL_session_reused(p.client));
  close_pair(p);
  SSL_SESSION_free(session);

  /* So do the flags, and an email address. */
  for (int what = 0; what < 2; what++) {
    session = make_session(client_ctx, server_ctx, "localhost");
    p = new_pair(client_ctx, server_ctx, "localhost");
    if (what == 0) {
      SSL_set_hostflags(p.client, X509_CHECK_FLAG_NO_WILDCARDS);
    } else {
      X509_VERIFY_PARAM *email = SSL_get0_param(p.client);
      check(X509_VERIFY_PARAM_set1_email(email, "a@localhost", 0), "email");
    }
    check(SSL_set_session(p.client, session), "set");
    handshake(p);
    printf("  %s: %d\n", what == 0 ? "other flags" : "an email",
           SSL_session_reused(p.client));
    close_pair(p);
    SSL_SESSION_free(session);
  }

  /* A ticket that arrives late belongs to the connection, not to a session
   * that was given to it since. */
  SSL_SESSION *other = make_session(client_ctx, server_ctx, "other.localhost");
  p = new_pair(client_ctx, server_ctx, "localhost");
  check(handshake(p), "handshake");
  check(SSL_set_session(p.client, other), "set");
  check(exchange(p), "exchange");
  printf("  after a late ticket: host %s\n",
         SSL_SESSION_get0_hostname(SSL_get_session(p.client)));
  close_pair(p);
  SSL_SESSION_free(other);
  forget_newest();
  SSL_CTX_free(client_ctx);
  SSL_CTX_free(server_ctx);
}

int main(int argc, char **argv) {
  int index = SSL_SESSION_get_ex_new_index(0, NULL, ex_new, ex_dup, ex_free);
  check(index >= 0, "index");
  setvbuf(stdout, NULL, _IONBF, 0);

  if (argc > 1 && strcmp(argv[1], "names") == 0) {
    names(TLS1_2_VERSION);
    names(TLS1_3_VERSION);
    return 0;
  }

  const int all[] = {TLS1_2_VERSION, TLS1_3_VERSION};
  for (int i = 0; i < 2; i++) {
    one_session(all[i]);
    freed(all[i]);
    verification(all[i]);
    client_certificate(all[i]);
    threads(all[i]);
  }
  versions();
  object(index);
  cache();
  stored();
  forget_newest();
  return 0;
}
