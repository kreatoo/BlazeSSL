/**
 * Post-handshake client authentication (RFC 8446, section 4.6.2), as a program.
 *
 * It calls SSL_verify_client_post_handshake in each case that it can fail, and
 * then runs the authentication with each way of starting it and with each
 * result. It prints the return values, the error reasons, the state that the
 * peer and the handshake report at each step, the callbacks, the sessions and
 * tickets, the messages on the wire and the settings of SSL_CONF_cmd.
 *
 * The output must be the same with OpenSSL's libssl and with ours. It prints no
 * addresses, keys, random bytes, signatures or message lengths, since those
 * change between runs.
 */

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "certs.h"

/* Which certificate the client has. */
enum { NO_CERT, GOOD_CERT, STRANGER_CERT };

/* The settings of one connection. A mode or a flag of -1 is left as it is. */
struct config {
  int version;
  int client_cert;
  int pha;
  int mode;
  int cas;
  const char *sigalgs;
};

struct pair {
  SSL_CTX *cctx, *sctx;
  SSL *client, *server;
};

static struct identity ca, other_ca, server_id, client_id, stranger_id;

static int verify_calls, cert_calls, new_sessions;
static int report_state;
/* The message callback prints only while this is set. */
static int printing;
/* The signature algorithms that both libraries have, on both sides. */
#define SIGALGS "RSA-PSS+SHA256:RSA+SHA256:ECDSA+SHA256"
static SSL_SESSION *last_session;

#define PHA_MODE (SSL_VERIFY_PEER | SSL_VERIFY_POST_HANDSHAKE)
#define PHA_FAIL_MODE                                                          \
  (SSL_VERIFY_PEER | SSL_VERIFY_POST_HANDSHAKE |                               \
   SSL_VERIFY_FAIL_IF_NO_PEER_CERT)

static const char *side(const SSL *ssl) {
  return SSL_is_server(ssl) ? "server" : "client";
}

static void print_errors(const char *label) {
  unsigned long error;
  while ((error = ERR_get_error()) != 0) {
    printf("  %s error: %s: %s\n", label, ERR_lib_error_string(error),
           ERR_reason_error_string(error));
  }
}

/* The result of a call that returns 1 or 0, with the errors it queued. */
static void result(const char *label, int ret) {
  printf("%s: %d\n", label, ret);
  print_errors(label);
}

/* An SSL call: its return value, the SSL error and the errors it queued. */
static void report(const char *label, SSL *ssl, int ret) {
  printf("%s: %d, error %d\n", label, ret, SSL_get_error(ssl, ret));
  print_errors(label);
}

static void verify_request(const char *label, SSL *ssl) {
  ERR_clear_error();
  result(label, SSL_verify_client_post_handshake(ssl));
}

static int count(STACK_OF(X509) * chain) {
  return chain == NULL ? -1 : sk_X509_num(chain);
}

/* What the peer shows: the certificate, the chains, the verify result, state.
 */
static void show(const char *label, SSL *ssl) {
  printf("  %s %s: peer %d, chain %d, verified %d, verify %ld, init %d, "
         "finished %d, state %d, want %d\n",
         side(ssl), label, SSL_get0_peer_certificate(ssl) != NULL,
         count(SSL_get_peer_cert_chain(ssl)),
         count(SSL_get0_verified_chain(ssl)), SSL_get_verify_result(ssl),
         SSL_in_init(ssl), SSL_is_init_finished(ssl), SSL_get_state(ssl),
         SSL_want(ssl));
}

/* The verify callback prints nothing while this is set. */
static int quiet;

static int verify_cb(int ok, X509_STORE_CTX *store) {
  if (quiet) {
    return ok;
  }
  verify_calls++;
  X509 *cert = X509_STORE_CTX_get_current_cert(store);
  char *subject = cert == NULL
                      ? NULL
                      : X509_NAME_oneline(X509_get_subject_name(cert), NULL, 0);
  printf("  verify callback: ok %d, depth %d, error '%s', subject %s\n", ok,
         X509_STORE_CTX_get_error_depth(store),
         X509_verify_cert_error_string(X509_STORE_CTX_get_error(store)),
         subject == NULL ? "(none)" : subject);
  free(subject);
  return ok;
}

/* Prints the CA names and the signature algorithms of the request. Then it
 * answers with the certificate on the context. */
static int cert_cb(SSL *ssl, void *arg) {
  cert_calls++;
  const STACK_OF(X509_NAME) *names = SSL_get0_peer_CA_list(ssl);
  printf(
      "  client certificate callback (%s): %d CA names, has certificate %d\n",
      (const char *)arg, names == NULL ? -1 : sk_X509_NAME_num(names),
      SSL_get_certificate(ssl) != NULL);
  if (report_state) {
    printf("    in init %d, init finished %d, state %d\n", SSL_in_init(ssl),
           SSL_is_init_finished(ssl), SSL_get_state(ssl));
  }
  for (int i = 0; names != NULL && i < sk_X509_NAME_num(names); i++) {
    char *name = X509_NAME_oneline(sk_X509_NAME_value(names, i), NULL, 0);
    printf("    CA name %s\n", name);
    free(name);
  }
  int count_sigalgs = SSL_get_sigalgs(ssl, -1, NULL, NULL, NULL, NULL, NULL);
  printf("    %d signature algorithms in the request:", count_sigalgs);
  for (int i = 0; i < count_sigalgs; i++) {
    unsigned char sig = 0, hash = 0;
    SSL_get_sigalgs(ssl, i, NULL, NULL, NULL, &sig, &hash);
    printf(" %02x%02x", hash, sig);
  }
  printf("\n");
  return 1;
}

static int new_session(SSL *ssl, SSL_SESSION *session) {
  (void)ssl;
  new_sessions++;
  check(SSL_SESSION_up_ref(session) == 1, "session reference");
  SSL_SESSION_free(last_session);
  last_session = session;
  return 0;
}

static const char *handshake_name(int type) {
  switch (type) {
  case 1:
    return "client hello";
  case 2:
    return "server hello";
  case 4:
    return "new session ticket";
  case 8:
    return "encrypted extensions";
  case 11:
    return "certificate";
  case 13:
    return "certificate request";
  case 15:
    return "certificate verify";
  case 20:
    return "finished";
  case 24:
    return "key update";
  default:
    return "other handshake message";
  }
}

/* Set to leave out the events of record headers. */
static int no_headers;

static void msg_cb(int write_p, int version, int content_type, const void *buf,
                   size_t len, SSL *ssl, void *arg) {
  if (!printing ||
      (no_headers && (content_type == 256 || content_type == 257))) {
    return;
  }
  (void)version;
  (void)arg;
  const unsigned char *bytes = buf;
  const char *what = "other record";
  if (content_type == SSL3_RT_HANDSHAKE && len > 0) {
    what = handshake_name(bytes[0]);
  } else if (content_type == SSL3_RT_ALERT) {
    what = "alert";
  } else if (content_type == SSL3_RT_APPLICATION_DATA) {
    what = "application data";
  }
  printf("  message %s %s: %s, type %d\n", side(ssl),
         write_p ? "sends" : "receives", what, content_type);
}

static void check_handshake_step(SSL *ssl, int *done) {
  if (*done) {
    return;
  }
  int ret = SSL_do_handshake(ssl);
  if (ret == 1) {
    *done = 1;
  } else {
    int error = SSL_get_error(ssl, ret);
    check(error == SSL_ERROR_WANT_READ || error == SSL_ERROR_WANT_WRITE,
          "handshake step");
  }
}

static void handshake(struct pair *p) {
  int client_done = 0, server_done = 0;
  for (int i = 0; i < 20 && !(client_done && server_done); i++) {
    check_handshake_step(p->client, &client_done);
    check_handshake_step(p->server, &server_done);
  }
  ERR_clear_error();
  check(client_done && server_done, "handshake");
}

static void pair_bios(struct pair *p) {
  BIO *client_bio, *server_bio;
  check(BIO_new_bio_pair(&client_bio, 0, &server_bio, 0) == 1, "BIO pair");
  SSL_set_bio(p->client, client_bio, client_bio);
  SSL_set_bio(p->server, server_bio, server_bio);
}

static int server_sessions;

static int server_session(SSL *ssl, SSL_SESSION *session) {
  (void)ssl;
  (void)session;
  server_sessions++;
  return 0;
}

static void make_contexts(struct pair *p, const struct config *c) {
  p->cctx = SSL_CTX_new(TLS_client_method());
  p->sctx = SSL_CTX_new(TLS_server_method());
  check(p->cctx != NULL && p->sctx != NULL, "SSL_CTX_new");
  check(SSL_CTX_set_min_proto_version(p->cctx, c->version) == 1 &&
            SSL_CTX_set_max_proto_version(p->cctx, c->version) == 1,
        "client version");
  check(SSL_CTX_set_min_proto_version(p->sctx, c->version) == 1 &&
            SSL_CTX_set_max_proto_version(p->sctx, c->version) == 1,
        "server version");
  check(SSL_CTX_use_certificate(p->sctx, server_id.cert) == 1 &&
            SSL_CTX_use_PrivateKey(p->sctx, server_id.key) == 1,
        "server certificate");
  check(X509_STORE_add_cert(SSL_CTX_get_cert_store(p->sctx), ca.cert) == 1,
        "server store");
  check(X509_STORE_add_cert(SSL_CTX_get_cert_store(p->cctx), ca.cert) == 1,
        "client store");
  check(SSL_CTX_set1_sigalgs_list(p->cctx, SIGALGS) == 1 &&
            SSL_CTX_set1_sigalgs_list(p->sctx, SIGALGS) == 1,
        "signature algorithms");
  SSL_CTX_set_verify(p->cctx, SSL_VERIFY_PEER, NULL);
  SSL_CTX_set_cert_cb(p->cctx, cert_cb, "context");
  SSL_CTX_set_session_cache_mode(p->cctx, SSL_SESS_CACHE_CLIENT);
  SSL_CTX_sess_set_new_cb(p->cctx, new_session);
  SSL_CTX_sess_set_new_cb(p->sctx, server_session);
  check(SSL_CTX_set_session_id_context(p->sctx, (const unsigned char *)"pha",
                                       3) == 1,
        "session id context");
  if (c->client_cert == GOOD_CERT) {
    check(SSL_CTX_use_certificate(p->cctx, client_id.cert) == 1 &&
              SSL_CTX_use_PrivateKey(p->cctx, client_id.key) == 1,
          "client certificate");
  } else if (c->client_cert == STRANGER_CERT) {
    check(SSL_CTX_use_certificate(p->cctx, stranger_id.cert) == 1 &&
              SSL_CTX_use_PrivateKey(p->cctx, stranger_id.key) == 1,
          "stranger certificate");
  }
  if (c->cas) {
    check(SSL_CTX_add_client_CA(p->sctx, ca.cert) == 1 &&
              SSL_CTX_add_client_CA(p->sctx, other_ca.cert) == 1,
          "client CAs");
  }
  if (c->sigalgs != NULL) {
    check(SSL_CTX_set1_sigalgs_list(p->sctx, c->sigalgs) == 1, "sigalgs");
  }
}

static void verify_cb_on(SSL *ssl) {
  SSL_set_verify(ssl, SSL_get_verify_mode(ssl), verify_cb);
}

/* New SSL objects on the contexts, with the settings of the connection. */
static void new_ssl(struct pair *p, const struct config *c) {
  p->client = SSL_new(p->cctx);
  p->server = SSL_new(p->sctx);
  check(p->client != NULL && p->server != NULL, "SSL_new");
  if (c->pha >= 0) {
    SSL_set_post_handshake_auth(p->client, c->pha);
  }
  if (c->mode >= 0) {
    SSL_set_verify(p->server, c->mode, verify_cb);
  } else {
    verify_cb_on(p->server);
  }
  pair_bios(p);
  SSL_set_connect_state(p->client);
  SSL_set_accept_state(p->server);
}

static void make_pair(struct pair *p, const struct config *c) {
  make_contexts(p, c);
  new_ssl(p, c);
}

static void free_pair(struct pair *p) {
  SSL_free(p->client);
  SSL_free(p->server);
  SSL_CTX_free(p->cctx);
  SSL_CTX_free(p->sctx);
}

/* Reads on both sides a few times. It stops at an error and prints it. */
static void settle(struct pair *p, int rounds) {
  for (int i = 0; i < rounds; i++) {
    char buf[128];
    ERR_clear_error();
    int r = SSL_read(p->client, buf, sizeof buf);
    if (r > 0) {
      printf("  client reads '%.*s'\n", r, buf);
    } else if (SSL_get_error(p->client, r) != SSL_ERROR_WANT_READ) {
      report("  client SSL_read", p->client, r);
      return;
    }
    ERR_clear_error();
    r = SSL_read(p->server, buf, sizeof buf);
    if (r > 0) {
      printf("  server reads '%.*s'\n", r, buf);
    } else if (SSL_get_error(p->server, r) != SSL_ERROR_WANT_READ) {
      report("  server SSL_read", p->server, r);
      return;
    }
  }
}

static void reset_counts(void) {
  verify_calls = 0;
  cert_calls = 0;
  new_sessions = 0;
  server_sessions = 0;
}

/* One authentication. The request is sent by the call `how`. */
enum trigger { BY_HANDSHAKE, BY_WRITE, BY_READ };
static const char *trigger_names[] = {"SSL_do_handshake", "SSL_write",
                                      "SSL_read"};

static void flow(const char *label, const struct config *c, enum trigger how) {
  printf("flow %s, TLS 1.3, certificate %d, mode %d, sent by %s\n", label,
         c->client_cert, c->mode, trigger_names[how]);
  reset_counts();
  struct pair p;
  make_pair(&p, c);
  handshake(&p);
  show("after handshake", p.server);
  show("after handshake", p.client);
  verify_request("  server verify request", p.server);
  show("after verify request", p.server);
  char buf[64];
  ERR_clear_error();
  int r;
  if (how == BY_HANDSHAKE) {
    r = SSL_do_handshake(p.server);
    report("  server SSL_do_handshake", p.server, r);
  } else if (how == BY_WRITE) {
    r = SSL_write(p.server, "s1", 2);
    report("  server SSL_write", p.server, r);
  } else {
    r = SSL_read(p.server, buf, sizeof buf);
    report("  server SSL_read", p.server, r);
  }
  show("after request", p.server);
  printf("  request waiting for client: %d\n",
         BIO_ctrl_pending(SSL_get_rbio(p.client)) > 0);
  printf("  answer waiting for server before client read: %d\n",
         BIO_ctrl_pending(SSL_get_rbio(p.server)) > 0);
  ERR_clear_error();
  r = SSL_read(p.client, buf, sizeof buf);
  report("  client SSL_read", p.client, r);
  printf("  answer waiting for server after client read: %d\n",
         BIO_ctrl_pending(SSL_get_rbio(p.server)) > 0);
  show("after client read", p.client);
  settle(&p, 3);
  show("after answer", p.server);
  show("after answer", p.client);
  printf("  verify calls %d, certificate callback calls %d, sessions %d\n",
         verify_calls, cert_calls, new_sessions);
  printf("  server sessions %d\n", server_sessions);
  free_pair(&p);
}

/* The errors of SSL_verify_client_post_handshake, in TLS 1.2 and in 1.3. */
static void errors_tls12(void) {
  printf("errors, TLS 1.2\n");
  struct config c = {TLS1_2_VERSION, GOOD_CERT, 1, PHA_MODE, 0, NULL};
  struct pair p;
  make_pair(&p, &c);
  handshake(&p);
  verify_request("server", p.server);
  verify_request("client", p.client);
  free_pair(&p);
}

static void errors_tls13(void) {
  printf("errors, TLS 1.3\n");
  struct config c = {TLS1_3_VERSION, GOOD_CERT, 1, PHA_MODE, 0, NULL};
  struct pair p;
  make_pair(&p, &c);
  verify_request("server, before the handshake", p.server);
  verify_request("client, before the handshake", p.client);
  ERR_clear_error();
  report("  client SSL_do_handshake", p.client, SSL_do_handshake(p.client));
  report("  server SSL_do_handshake", p.server, SSL_do_handshake(p.server));
  verify_request("server, in the handshake", p.server);
  verify_request("client, in the handshake", p.client);
  handshake(&p);
  verify_request("client, after the handshake", p.client);
  verify_request("server, after the handshake", p.server);
  verify_request("server, request pending", p.server);
  report("  server SSL_do_handshake", p.server, SSL_do_handshake(p.server));
  verify_request("server, request sent", p.server);
  settle(&p, 3);
  verify_request("server, after the answer", p.server);
  free_pair(&p);
}

/* The extension: the flag on the context, before or after SSL_new, and on the
 * SSL. */
static void extension(const char *label, int before_ssl, int after_ssl,
                      int ssl_value) {
  printf("extension, %s\n", label);
  struct config c = {TLS1_3_VERSION, GOOD_CERT, -1, PHA_MODE, 0, NULL};
  struct pair p;
  make_contexts(&p, &c);
  SSL_CTX_set_post_handshake_auth(p.cctx, before_ssl);
  c.pha = ssl_value;
  new_ssl(&p, &c);
  SSL_CTX_set_post_handshake_auth(p.cctx, after_ssl);
  handshake(&p);
  verify_request("  server", p.server);
  free_pair(&p);
}

/* A mode that cannot ask for a certificate. The request is refused, and works
 * once the mode is set to one that can. */
static void wrong_mode(const char *label, int mode) {
  printf("wrong mode, %s, mode %d\n", label, mode);
  struct config c = {TLS1_3_VERSION, GOOD_CERT, 1, mode, 0, NULL};
  struct pair p;
  make_pair(&p, &c);
  handshake(&p);
  verify_request("  server, mode as set", p.server);
  SSL_set_verify(p.server, PHA_MODE, verify_cb);
  verify_request("  server, mode set to request", p.server);
  report("  server SSL_do_handshake", p.server, SSL_do_handshake(p.server));
  settle(&p, 3);
  show("after answer", p.server);
  free_pair(&p);
}

/* Authentications in a row, on one connection. */
static void two_in_a_row(void) {
  printf("two authentications in a row\n");
  reset_counts();
  struct config c = {TLS1_3_VERSION, GOOD_CERT, 1, PHA_MODE, 0, NULL};
  struct pair p;
  make_pair(&p, &c);
  handshake(&p);
  for (int i = 0; i < 2; i++) {
    printf("  round %d\n", i + 1);
    verify_request("  server", p.server);
    report("  server SSL_do_handshake", p.server, SSL_do_handshake(p.server));
    settle(&p, 3);
    show("after round", p.server);
    printf("  verify calls %d, certificate callback calls %d, sessions %d\n",
           verify_calls, cert_calls, new_sessions);
  }
  free_pair(&p);
}

/* A key update between the request and the answer, from either side. */
static void key_update(int by_client) {
  printf("key update by %s between request and answer\n",
         by_client ? "client" : "server");
  struct config c = {TLS1_3_VERSION, GOOD_CERT, 1, PHA_MODE, 0, NULL};
  struct pair p;
  make_pair(&p, &c);
  handshake(&p);
  verify_request("  server", p.server);
  report("  server SSL_do_handshake", p.server, SSL_do_handshake(p.server));
  if (by_client) {
    report("  client SSL_key_update", p.client,
           SSL_key_update(p.client, SSL_KEY_UPDATE_REQUESTED));
  } else {
    report("  server SSL_key_update", p.server,
           SSL_key_update(p.server, SSL_KEY_UPDATE_REQUESTED));
  }
  settle(&p, 3);
  show("after answer", p.server);
  show("after answer", p.client);
  free_pair(&p);
}

/* Application data on both sides while the request is pending. */
static void in_flight(void) {
  printf("application data in flight\n");
  struct config c = {TLS1_3_VERSION, GOOD_CERT, 1, PHA_MODE, 0, NULL};
  struct pair p;
  make_pair(&p, &c);
  handshake(&p);
  verify_request("  server", p.server);
  report("  server SSL_do_handshake", p.server, SSL_do_handshake(p.server));
  report("  client SSL_write", p.client, SSL_write(p.client, "c1", 2));
  report("  server SSL_write", p.server, SSL_write(p.server, "s1", 2));
  settle(&p, 4);
  show("after answer", p.server);
  show("after answer", p.client);
  free_pair(&p);
}

/* Sessions and tickets after an authentication, and resumption with them. */
/* Frees the SSL objects, with or without SSL_shutdown on the client first. */
static void resume(struct pair *p, const struct config *c, SSL_SESSION *session,
                   const char *label, int shutdown) {
  if (shutdown) {
    SSL_shutdown(p->client);
  }
  SSL_free(p->client);
  SSL_free(p->server);
  new_ssl(p, c);
  check(SSL_set_session(p->client, session) == 1, "SSL_set_session");
  handshake(p);
  printf("  resumed from %s: reused %d\n", label,
         SSL_session_reused(p->server));
  show("resumed", p->server);
  /* On a resumed connection, a client with 3.0.13 forgets the signature
   * algorithms of the request, and sends no certificate. 3.0.22 does not. */
  if (OpenSSL_version_num() < 0x30000160L) {
    return;
  }
  verify_request("  server, resumed", p->server);
  report("  server SSL_do_handshake", p->server, SSL_do_handshake(p->server));
  settle(p, 3);
  show("resumed, after answer", p->server);
}

static void sessions(int shutdown) {
  printf("sessions and tickets, SSL_shutdown before SSL_free %d\n", shutdown);
  reset_counts();
  struct config c = {TLS1_3_VERSION, GOOD_CERT, 1, PHA_MODE, 0, NULL};
  struct pair p;
  make_pair(&p, &c);
  handshake(&p);
  settle(&p, 3);
  printf("  sessions after handshake: %d\n", new_sessions);
  SSL_SESSION *before = last_session;
  check(SSL_SESSION_up_ref(before) == 1, "session reference");
  printf("  session before: peer %d\n", SSL_SESSION_get0_peer(before) != NULL);
  int after_handshake = new_sessions;
  verify_request("  server", p.server);
  report("  server SSL_do_handshake", p.server, SSL_do_handshake(p.server));
  settle(&p, 3);
  printf("  sessions after authentication: %d\n",
         new_sessions - after_handshake);
  SSL_SESSION *after = last_session;
  check(SSL_SESSION_up_ref(after) == 1, "session reference");
  printf("  session after: peer %d\n", SSL_SESSION_get0_peer(after) != NULL);
  resume(&p, &c, after, "the session after", shutdown);
  resume(&p, &c, before, "the session before", shutdown);
  SSL_SESSION_free(before);
  SSL_SESSION_free(after);
  free_pair(&p);
}

/* SSL_clear and reuse: what the clear keeps, and a new authentication. */
static void reuse(void) {
  printf("SSL_clear and reuse\n");
  struct config c = {TLS1_3_VERSION, GOOD_CERT, 1, PHA_MODE, 0, NULL};
  struct pair p;
  make_pair(&p, &c);
  handshake(&p);
  verify_request("  first, server", p.server);
  report("  first, server SSL_do_handshake", p.server,
         SSL_do_handshake(p.server));
  settle(&p, 3);
  show("first, after answer", p.server);
  for (int round = 0; round < 2; round++) {
    if (round == 1) {
      SSL_set_post_handshake_auth(p.client, 1);
    }
    check(SSL_clear(p.client) == 1 && SSL_clear(p.server) == 1, "SSL_clear");
    printf("  round %d: verify mode after SSL_clear %d\n", round,
           SSL_get_verify_mode(p.server));
    pair_bios(&p);
    SSL_set_connect_state(p.client);
    SSL_set_accept_state(p.server);
    handshake(&p);
    show("after handshake", p.server);
    verify_request("  server", p.server);
    report("  server SSL_do_handshake", p.server, SSL_do_handshake(p.server));
    settle(&p, 3);
    show("after answer", p.server);
  }
  free_pair(&p);
}

/* The message callback during an authentication, without the other callbacks:
 * BlazeSSL calls it after them, which is a documented difference. */
static void callbacks(int late) {
  printf("message callback, set %s the handshake\n", late ? "after" : "before");
  struct config c = {TLS1_3_VERSION, GOOD_CERT, 1, PHA_MODE, 0, NULL};
  struct pair p;
  make_pair(&p, &c);
  SSL_CTX_set_cert_cb(p.cctx, NULL, NULL);
  SSL_set_cert_cb(p.client, NULL, NULL);
  quiet = 1;
  /* Without a callback in the handshake, BlazeSSL sends both tickets in one
   * record. Only releases before 3.2 show that, with a callback set later. */
  no_headers = late;
  if (!late) {
    SSL_set_msg_callback(p.client, msg_cb);
    SSL_set_msg_callback(p.server, msg_cb);
  }
  handshake(&p);
  if (late) {
    SSL_set_msg_callback(p.client, msg_cb);
    SSL_set_msg_callback(p.server, msg_cb);
  }
  printing = 1;
  verify_request("  server", p.server);
  report("  server SSL_do_handshake", p.server, SSL_do_handshake(p.server));
  settle(&p, 3);
  printing = 0;
  quiet = 0;
  free_pair(&p);
}

/* The CA names and the signature algorithms of the request. */
static void request_contents(void) {
  printf("request with CA names and signature algorithms\n");
  struct config c = {
      TLS1_3_VERSION, GOOD_CERT, 1,
      PHA_MODE,       1,         "ECDSA+SHA256:RSA-PSS+SHA256:RSA+SHA256"};
  struct pair p;
  make_pair(&p, &c);
  handshake(&p);
  verify_request("  server", p.server);
  report("  server SSL_do_handshake", p.server, SSL_do_handshake(p.server));
  settle(&p, 3);
  show("after answer", p.server);
  free_pair(&p);
}

/* SSL_CONF_cmd VerifyMode on a context, then an authentication with it. */
static void conf(const char *value, int client_cert) {
  printf("SSL_CONF_cmd VerifyMode %s, certificate %d\n", value, client_cert);
  struct config c = {TLS1_3_VERSION, client_cert, 1, -1, 0, NULL};
  struct pair p;
  make_contexts(&p, &c);
  SSL_CONF_CTX *cctx = SSL_CONF_CTX_new();
  SSL_CONF_CTX_set_flags(cctx, SSL_CONF_FLAG_FILE | SSL_CONF_FLAG_SERVER);
  SSL_CONF_CTX_set_ssl_ctx(cctx, p.sctx);
  int ret = SSL_CONF_cmd(cctx, "VerifyMode", value);
  printf("  context: %d, verify mode %d\n", ret,
         SSL_CTX_get_verify_mode(p.sctx));
  SSL_CONF_CTX_free(cctx);
  new_ssl(&p, &c);
  handshake(&p);
  verify_request("  server", p.server);
  report("  server SSL_do_handshake", p.server, SSL_do_handshake(p.server));
  settle(&p, 3);
  show("after answer", p.server);
  free_pair(&p);
}

static void conf_ssl(const char *value) {
  printf("SSL_CONF_cmd VerifyMode %s on an SSL\n", value);
  struct config c = {TLS1_3_VERSION, GOOD_CERT, 1, -1, 0, NULL};
  struct pair p;
  make_contexts(&p, &c);
  new_ssl(&p, &c);
  SSL_CONF_CTX *cctx = SSL_CONF_CTX_new();
  SSL_CONF_CTX_set_flags(cctx, SSL_CONF_FLAG_FILE | SSL_CONF_FLAG_SERVER);
  SSL_CONF_CTX_set_ssl(cctx, p.server);
  int ret = SSL_CONF_cmd(cctx, "VerifyMode", value);
  printf("  SSL: %d, verify mode %d\n", ret, SSL_get_verify_mode(p.server));
  SSL_CONF_CTX_free(cctx);
  free_pair(&p);
}

static void make_identities(void) {
  EVP_PKEY *ca_key = EVP_EC_gen("P-256");
  EVP_PKEY *other_key = EVP_EC_gen("P-256");
  ca.key = ca_key;
  ca.cert = make_cert("test CA", ca_key, NULL, ca_key, 1);
  other_ca.key = other_key;
  other_ca.cert = make_cert("other CA", other_key, NULL, other_key, 1);
  server_id.key = EVP_EC_gen("P-256");
  server_id.cert = make_cert("server", server_id.key, ca.cert, ca.key, 3);
  client_id.key = EVP_EC_gen("P-256");
  client_id.cert = make_cert("client", client_id.key, ca.cert, ca.key, 3);
  stranger_id.key = EVP_EC_gen("P-256");
  stranger_id.cert =
      make_cert("stranger", stranger_id.key, other_ca.cert, other_key, 3);
}

/* SSL_VERIFY_CLIENT_ONCE: a request counts, whether it is in the handshake or
 * after it. The second request is refused, as OpenSSL refuses it. */
static void once(const char *label, int mode, int rounds) {
  printf("SSL_VERIFY_CLIENT_ONCE, %s, mode %d\n", label, mode);
  struct config c = {TLS1_3_VERSION, GOOD_CERT, 1, mode, 0, NULL};
  struct pair p;
  make_pair(&p, &c);
  handshake(&p);
  for (int i = 0; i < rounds; i++) {
    char name[64];
    snprintf(name, sizeof name, "  request %d, server", i + 1);
    verify_request(name, p.server);
    report("  server SSL_do_handshake", p.server, SSL_do_handshake(p.server));
    settle(&p, 3);
  }
  free_pair(&p);
}

/* A client that gave its certificate answers the next request without one. From
 * OpenSSL 4.1, the server keeps the first certificate, also in its session. */
static void certificate_then_none(void) {
  printf("certificate, then none\n");
  struct config c = {TLS1_3_VERSION, GOOD_CERT, 1, PHA_MODE, 0, NULL};
  struct pair p;
  make_pair(&p, &c);
  handshake(&p);
  settle(&p, 3);
  for (int round = 0; round < 3; round++) {
    if (round == 1) {
      SSL_certs_clear(p.client);
    }
    verify_request("  server", p.server);
    report("  server SSL_do_handshake", p.server, SSL_do_handshake(p.server));
    settle(&p, 4);
    show("after answer", p.server);
    SSL_SESSION *session = SSL_get_session(p.server);
    printf("  session has a peer %d\n",
           session != NULL && SSL_SESSION_get0_peer(session) != NULL);
  }
  free_pair(&p);
}

/* SSL_OP_NO_TICKET: the server still sends its tickets, in the handshake and
 * after an authentication, as OpenSSL does. */
static void tickets(int no_ticket) {
  printf("tickets, SSL_OP_NO_TICKET %d\n", no_ticket);
  reset_counts();
  struct config c = {TLS1_3_VERSION, GOOD_CERT, 1, PHA_MODE, 0, NULL};
  struct pair p;
  make_pair(&p, &c);
  if (no_ticket) {
    SSL_set_options(p.server, SSL_OP_NO_TICKET);
  }
  handshake(&p);
  settle(&p, 3);
  printf("  sessions after handshake: %d\n", new_sessions);
  verify_request("  server", p.server);
  report("  server SSL_do_handshake", p.server, SSL_do_handshake(p.server));
  settle(&p, 3);
  printf("  sessions after authentication: %d\n", new_sessions);
  free_pair(&p);
}

/* The session ID of the server: an authentication sends new tickets, and the
 * session then has the ID of the last one. */
static void session_ids(void) {
  printf("session ID of the server around an authentication\n");
  struct config c = {TLS1_3_VERSION, GOOD_CERT, 1, PHA_MODE, 0, NULL};
  struct pair p;
  make_pair(&p, &c);
  handshake(&p);
  settle(&p, 3);
  unsigned char before[64], after[64];
  size_t before_len = 0, after_len = 0;
  const unsigned char *id;
  unsigned int len;
  id = SSL_SESSION_get_id(SSL_get_session(p.server), &len);
  before_len = len;
  memcpy(before, id, len < sizeof before ? len : sizeof before);
  verify_request("  server", p.server);
  report("  server SSL_do_handshake", p.server, SSL_do_handshake(p.server));
  settle(&p, 3);
  id = SSL_SESSION_get_id(SSL_get_session(p.server), &len);
  after_len = len;
  memcpy(after, id, len < sizeof after ? len : sizeof after);
  printf("  id length before %zu, after %zu, changed %d\n", before_len,
         after_len,
         before_len != after_len ||
             memcmp(before, after,
                    before_len < after_len ? before_len : after_len) != 0);
  free_pair(&p);
}

/* The client's state while it answers a request after the handshake. */
static void client_state(void) {
  printf("client state in its certificate callback after the handshake\n");
  struct config c = {TLS1_3_VERSION, GOOD_CERT, 1, PHA_MODE, 0, NULL};
  struct pair p;
  make_pair(&p, &c);
  handshake(&p);
  verify_request("  server", p.server);
  report("  server SSL_do_handshake", p.server, SSL_do_handshake(p.server));
  report_state = 1;
  settle(&p, 3);
  report_state = 0;
  free_pair(&p);
}

/* Apache clears SSL_MODE_AUTO_RETRY, sends the request and peeks 0 bytes. Its
 * clients may read without the mode too. */
static void no_auto_retry(const struct config *good) {
  printf("without SSL_MODE_AUTO_RETRY\n");
  struct pair p;
  make_pair(&p, good);
  handshake(&p);
  SSL_clear_mode(p.client, SSL_MODE_AUTO_RETRY);
  SSL_clear_mode(p.server, SSL_MODE_AUTO_RETRY);
  char buf[16];
  /* the two tickets */
  for (int i = 0; i < 3; i++) {
    int r = SSL_read(p.client, buf, sizeof buf);
    printf("  client read %d: %d, error %d, answer waits %d\n", i, r,
           SSL_get_error(p.client, r),
           (int)BIO_pending(SSL_get_rbio(p.server)) > 0);
  }
  printf("  request %d\n", SSL_verify_client_post_handshake(p.server));
  printf("  handshake %d\n", SSL_do_handshake(p.server));
  int r = SSL_peek(p.server, buf, 0);
  printf("  peek before the answer: %d, error %d\n", r,
         SSL_get_error(p.server, r));
  r = SSL_read(p.client, buf, sizeof buf);
  printf("  client read: %d, error %d, answer waits %d\n", r,
         SSL_get_error(p.client, r),
         (int)BIO_pending(SSL_get_rbio(p.server)) > 0);
  r = SSL_peek(p.server, buf, 0);
  printf("  peek: %d, error %d, certificate %d, tickets wait %d\n", r,
         SSL_get_error(p.server, r),
         SSL_get0_peer_certificate(p.server) != NULL,
         (int)BIO_pending(SSL_get_rbio(p.client)) > 0);
  ERR_clear_error();
  free_pair(&p);
}

/* A client whose BIO keeps what is written until it is flushed, as Apache's
 * does. The answer must be flushed, or the server never gets it. */
static void buffered(const struct config *good, int auto_retry) {
  printf("buffered client, automatic retry %d\n", auto_retry);
  struct pair p;
  make_contexts(&p, good);
  new_ssl(&p, good);
  BIO *client_bio, *server_bio;
  check(BIO_new_bio_pair(&client_bio, 0, &server_bio, 0) == 1, "BIO pair");
  BIO *buffer = BIO_new(BIO_f_buffer());
  check(buffer != NULL, "buffer");
  check(BIO_up_ref(client_bio) == 1, "reference");
  SSL_set_bio(p.client, client_bio, BIO_push(buffer, client_bio));
  SSL_set_bio(p.server, server_bio, server_bio);
  handshake(&p);
  if (!auto_retry) {
    SSL_clear_mode(p.client, SSL_MODE_AUTO_RETRY);
  }
  verify_request("  server", p.server);
  report("  server SSL_do_handshake", p.server, SSL_do_handshake(p.server));
  settle(&p, 4);
  show("after answer", p.server);
  free_pair(&p);
}

/* SSL_verify_client_post_handshake in a callback, while data is read. */
static int asked_in_callback;

static void ask_cb(int write_p, int version, int content_type, const void *buf,
                   size_t len, SSL *ssl, void *arg) {
  (void)version;
  (void)content_type;
  (void)buf;
  (void)len;
  (void)arg;
  if (!write_p && !asked_in_callback) {
    asked_in_callback = 1;
    verify_request("  in the callback", ssl);
  }
}

static void from_callback(const struct config *good) {
  printf("request from a callback\n");
  struct pair p;
  make_pair(&p, good);
  /* set before the handshake, because the record layer takes it then */
  asked_in_callback = 1;
  SSL_set_msg_callback(p.server, ask_cb);
  handshake(&p);
  check(SSL_write(p.client, "data", 4) == 4, "write");
  asked_in_callback = 0;
  settle(&p, 4);
  show("after answer", p.server);
  free_pair(&p);
}

int main(void) {
  make_identities();
  struct config good = {TLS1_3_VERSION, GOOD_CERT, 1, PHA_MODE, 0, NULL};
  struct config none = {TLS1_3_VERSION, NO_CERT, 1, PHA_MODE, 0, NULL};
  struct config none_fail = {TLS1_3_VERSION, NO_CERT, 1,
                             PHA_FAIL_MODE,  0,       NULL};
  struct config good_fail = {TLS1_3_VERSION, GOOD_CERT, 1,
                             PHA_FAIL_MODE,  0,         NULL};
  struct config stranger = {
      TLS1_3_VERSION, STRANGER_CERT, 1, PHA_MODE, 0, NULL};

  errors_tls12();
  errors_tls13();
  extension("context on before SSL_new", 1, 1, -1);
  extension("context set after SSL_new", 0, 1, -1);
  extension("context on, SSL off", 1, 1, 0);
  extension("context off, SSL on", 0, 0, 1);
  extension("nothing set", 0, 0, -1);
  wrong_mode("only the post-handshake bit", SSL_VERIFY_POST_HANDSHAKE);
  wrong_mode("mode none", SSL_VERIFY_NONE);
  flow("basic", &good, BY_HANDSHAKE);
  flow("basic", &good, BY_WRITE);
  flow("basic", &good, BY_READ);
  flow("no certificate", &none, BY_HANDSHAKE);
  flow("no certificate, fail if none", &none_fail, BY_HANDSHAKE);
  flow("certificate, fail if none", &good_fail, BY_HANDSHAKE);
  flow("unknown CA", &stranger, BY_HANDSHAKE);
  no_auto_retry(&good);
  buffered(&good, 1);
  buffered(&good, 0);
  from_callback(&good);
  key_update(1);
  key_update(0);
  in_flight();
  two_in_a_row();
  sessions(0);
  sessions(1);
  request_contents();
  reuse();
  once("handshake request, then one", SSL_VERIFY_PEER | SSL_VERIFY_CLIENT_ONCE,
       1);
  once("handshake request, then another",
       SSL_VERIFY_PEER | SSL_VERIFY_CLIENT_ONCE, 2);
  once("two authentications", PHA_MODE | SSL_VERIFY_CLIENT_ONCE, 2);
  once("two authentications, no once", PHA_MODE, 2);
  certificate_then_none();
  tickets(0);
  tickets(1);
  session_ids();
  client_state();
  callbacks(0);
  callbacks(1);
  conf("RequestPostHandshake", GOOD_CERT);
  conf("RequirePostHandshake", NO_CERT);
  conf("RequirePostHandshake", GOOD_CERT);
  conf_ssl("RequestPostHandshake");
  conf_ssl("Require");
  X509_free(ca.cert);
  EVP_PKEY_free(ca.key);
  X509_free(other_ca.cert);
  EVP_PKEY_free(other_ca.key);
  X509_free(server_id.cert);
  EVP_PKEY_free(server_id.key);
  X509_free(client_id.cert);
  EVP_PKEY_free(client_id.key);
  X509_free(stranger_id.cert);
  EVP_PKEY_free(stranger_id.key);
  return 0;
}
