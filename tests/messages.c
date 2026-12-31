/**
 * The message callback. Each record header, inner content type, handshake
 * message, change_cipher_spec and alert is printed as the callback sees it.
 * The output must be the same with OpenSSL's libssl and with ours.
 *
 * Random values and the sizes of the handshake messages differ between
 * implementations, so only the types of the handshake messages and the
 * record headers are printed. The change_cipher_spec and alert bytes are
 * printed in full, as is the first byte of a record header.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/opensslv.h>
#include <openssl/ssl.h>

/* The record types that the callback gets besides the content types. */
#define REC_HEADER 256
#define REC_INNER 257
#define REC_CCS 20
#define REC_ALERT 21
#define REC_HANDSHAKE 22

static void check(int ok, const char *what) {
  if (!ok) {
    printf("failed: %s\n", what);
    ERR_print_errors_fp(stdout);
    exit(1);
  }
}

/** The type of a message callback. */
typedef void (*msg_fn)(int, int, int, const void *, size_t, SSL *, void *);

/** The name that the callback prints, and the object that it must get. */
struct who {
  const char *name;
  const SSL *expected;
};

/** The callback. It is the same function for both ends. */
static void msg_cb(int write_p, int version, int content_type, const void *buf,
                   size_t len, SSL *ssl, void *arg) {
  struct who *w = arg;
  const unsigned char *b = buf;
  const char *dir = write_p ? "write" : "read";
  printf("%s %s %s: ", w->name, dir,
         ssl == w->expected ? "this ssl" : "other ssl");
  switch (content_type) {
  case REC_HEADER:
    printf("header type %d version 0x%04x\n", b[0], version);
    break;
  case REC_INNER:
    printf("inner type %d version 0x%04x\n", b[0], version);
    break;
  case REC_HANDSHAKE: {
    size_t body =
        len >= 4 ? ((size_t)b[1] << 16) | ((size_t)b[2] << 8) | b[3] : 0;
    printf("handshake %d version 0x%04x, %s\n", b[0], version,
           len >= 4 && body + 4 == len ? "whole message" : "partial message");
    break;
  }
  case REC_CCS:
    printf("change cipher spec version 0x%04x, %zu bytes, %02x\n", version, len,
           len > 0 ? b[0] : 0);
    break;
  case REC_ALERT:
    printf("alert version 0x%04x, %zu bytes, %02x%02x\n", version, len,
           len > 0 ? b[0] : 0, len > 1 ? b[1] : 0);
    break;
  default:
    printf("unexpected content type %d\n", content_type);
    break;
  }
}

/** Both ends with one context each, joined by a BIO pair. */
struct pair {
  SSL_CTX *client_ctx;
  SSL_CTX *server_ctx;
  SSL *client;
  SSL *server;
  struct who client_who;
  struct who server_who;
};

static void versions(SSL_CTX *ctx, int version) {
  check(SSL_CTX_set_min_proto_version(ctx, version) == 1, "min version");
  check(SSL_CTX_set_max_proto_version(ctx, version) == 1, "max version");
}

static struct pair pair_new(int version) {
  struct pair p;
  memset(&p, 0, sizeof(p));
  p.client_ctx = SSL_CTX_new(TLS_client_method());
  p.server_ctx = SSL_CTX_new(TLS_server_method());
  check(p.client_ctx != NULL && p.server_ctx != NULL, "SSL_CTX_new");
  versions(p.client_ctx, version);
  versions(p.server_ctx, version);
  check(SSL_CTX_use_certificate_chain_file(p.server_ctx,
                                           "test-ca/rsa/server.cert") == 1,
        "certificate");
  check(SSL_CTX_use_PrivateKey_file(p.server_ctx, "test-ca/rsa/server.key",
                                    SSL_FILETYPE_PEM) == 1,
        "key");
  return p;
}

/** The objects are made after the callbacks are set, as the application does.
 */
static void pair_connect(struct pair *p) {
  BIO *client_end = NULL;
  BIO *server_end = NULL;
  check(BIO_new_bio_pair(&client_end, 0, &server_end, 0) == 1, "bio pair");
  p->client = SSL_new(p->client_ctx);
  p->server = SSL_new(p->server_ctx);
  check(p->client != NULL && p->server != NULL, "SSL_new");
  p->client_who.expected = p->client;
  p->server_who.expected = p->server;
  /* One BIO serves for reading and writing, so SSL_free frees it once. */
  SSL_set_bio(p->client, client_end, client_end);
  SSL_set_bio(p->server, server_end, server_end);
  SSL_set_connect_state(p->client);
  SSL_set_accept_state(p->server);
}

/** Step both ends until they stop, and print what each call returned. */
static void pump(struct pair *p) {
  for (int i = 0; i < 40; i++) {
    int ended = 1;
    int r = SSL_do_handshake(p->client);
    if (r != 1) {
      int e = SSL_get_error(p->client, r);
      printf("client handshake %d\n", e);
      if (e != SSL_ERROR_WANT_READ && e != SSL_ERROR_WANT_WRITE)
        return;
      ended = 0;
    }
    r = SSL_do_handshake(p->server);
    if (r != 1) {
      int e = SSL_get_error(p->server, r);
      printf("server handshake %d\n", e);
      if (e != SSL_ERROR_WANT_READ && e != SSL_ERROR_WANT_WRITE)
        return;
      ended = 0;
    }
    if (ended)
      return;
  }
}

/** The data, then a close from the client, as curl and s_client do. */
static void exchange(struct pair *p) {
  char buf[16];
  check(SSL_write(p->client, "hello", 5) == 5, "write");
  int n = SSL_read(p->server, buf, sizeof(buf));
  printf("server read %d\n", n);
  check(SSL_shutdown(p->client) >= 0, "client shutdown");
  n = SSL_read(p->server, buf, sizeof(buf));
  printf("server read after close %d\n", n);
  SSL_shutdown(p->server);
}

static void release(struct pair *p) {
  SSL_free(p->client);
  SSL_free(p->server);
  SSL_CTX_free(p->client_ctx);
  SSL_CTX_free(p->server_ctx);
}

/** Both contexts print their events, as curl and s_client do. Each end traces,
 * so that the records of one flight are the same with either end. */
static void trace_both(struct pair *p) {
  SSL_CTX_set_msg_callback(p->client_ctx, msg_cb);
  SSL_CTX_set_msg_callback_arg(p->client_ctx, &p->client_who);
  SSL_CTX_set_msg_callback(p->server_ctx, msg_cb);
  SSL_CTX_set_msg_callback_arg(p->server_ctx, &p->server_who);
}

static void names(struct pair *p) {
  p->client_who.name = "client";
  p->server_who.name = "server";
}

static void run_handshake(const char *title, int version) {
  printf("== %s\n", title);
  struct pair p = pair_new(version);
  trace_both(&p);
  pair_connect(&p);
  names(&p);
  pump(&p);
  printf("connected %d %d\n", SSL_is_init_finished(p.client) != 0,
         SSL_is_init_finished(p.server) != 0);
  exchange(&p);
  release(&p);
}

/** The callbacks are set on each object, after it is made. */
static void run_object_callbacks(void) {
  printf("== object callbacks\n");
  struct pair p = pair_new(TLS1_2_VERSION);
  pair_connect(&p);
  names(&p);
  SSL_set_msg_callback(p.client, msg_cb);
  SSL_set_msg_callback_arg(p.client, &p.client_who);
  SSL_set_msg_callback(p.server, msg_cb);
  SSL_set_msg_callback_arg(p.server, &p.server_who);
  pump(&p);
  printf("connected %d %d\n", SSL_is_init_finished(p.client) != 0,
         SSL_is_init_finished(p.server) != 0);
  release(&p);
}

/** The context's callback is copied when the object is made, so a change
 * afterwards does not reach the object. */
static void run_copied_at_new(void) {
  printf("== copied when the object is made\n");
  struct pair p = pair_new(TLS1_3_VERSION);
  trace_both(&p);
  pair_connect(&p);
  names(&p);
  SSL_CTX_set_msg_callback(p.client_ctx, NULL);
  SSL_CTX_set_msg_callback_arg(p.client_ctx, NULL);
  pump(&p);
  printf("connected %d %d\n", SSL_is_init_finished(p.client) != 0,
         SSL_is_init_finished(p.server) != 0);
  release(&p);
}

/** The callback set through SSL_CTX_callback_ctrl and SSL_CTX_ctrl. */
static void run_ctrl(void) {
  printf("== set through ctrl\n");
  struct pair p = pair_new(TLS1_3_VERSION);
  union {
    msg_fn msg;
    void (*any)(void);
  } cb;
  cb.msg = msg_cb;
  check(SSL_CTX_callback_ctrl(p.client_ctx, SSL_CTRL_SET_MSG_CALLBACK,
                              cb.any) == 1,
        "callback ctrl");
  check(SSL_CTX_ctrl(p.client_ctx, SSL_CTRL_SET_MSG_CALLBACK_ARG, 0,
                     &p.client_who) == 1,
        "arg ctrl");
  check(SSL_CTX_callback_ctrl(p.server_ctx, SSL_CTRL_SET_MSG_CALLBACK,
                              cb.any) == 1,
        "server callback ctrl");
  check(SSL_CTX_ctrl(p.server_ctx, SSL_CTRL_SET_MSG_CALLBACK_ARG, 0,
                     &p.server_who) == 1,
        "server arg ctrl");
  pair_connect(&p);
  names(&p);
  pump(&p);
  printf("connected %d %d\n", SSL_is_init_finished(p.client) != 0,
         SSL_is_init_finished(p.server) != 0);
  release(&p);
}

/** Failure: the server takes only TLS 1.3, and the client only TLS 1.2. */
static void run_version_mismatch(void) {
  printf("== version mismatch\n");
  struct pair p = pair_new(TLS1_3_VERSION);
  versions(p.client_ctx, TLS1_2_VERSION);
  trace_both(&p);
  pair_connect(&p);
  names(&p);
  pump(&p);
  release(&p);
}

/** Failure: no cipher suite in common, so the server sends handshake_failure.
 */
static void run_no_cipher(void) {
  printf("== no cipher in common\n");
  struct pair p = pair_new(TLS1_2_VERSION);
  check(SSL_CTX_set_cipher_list(p.client_ctx, "ECDHE-RSA-AES128-GCM-SHA256") ==
            1,
        "client ciphers");
  check(SSL_CTX_set_cipher_list(p.server_ctx, "ECDHE-RSA-AES256-GCM-SHA384") ==
            1,
        "server ciphers");
  trace_both(&p);
  pair_connect(&p);
  names(&p);
  pump(&p);
  release(&p);
}

/** HelloRetryRequest: the client sends a key share for X25519 only, though it
 * supports P-256 too, and the server takes P-256, so it asks for another
 * ClientHello. */
static void run_retry(void) {
  printf("== hello retry request\n");
  struct pair p = pair_new(TLS1_3_VERSION);
  check(SSL_CTX_set1_groups_list(p.client_ctx, "X25519:P-256") == 1,
        "client groups");
  check(SSL_CTX_set1_groups_list(p.server_ctx, "P-256") == 1, "server groups");
  trace_both(&p);
  pair_connect(&p);
  names(&p);
  pump(&p);
  printf("connected %d %d\n", SSL_is_init_finished(p.client) != 0,
         SSL_is_init_finished(p.server) != 0);
  exchange(&p);
  release(&p);
}

/** The server asks for a client certificate, which the client sends. */
static void run_client_cert(int version) {
  printf("== client certificate, TLS %s\n",
         version == TLS1_3_VERSION ? "1.3" : "1.2");
  struct pair p = pair_new(version);
  check(SSL_CTX_load_verify_locations(p.server_ctx, "test-ca/rsa/ca.cert",
                                      NULL) == 1,
        "verify locations");
  SSL_CTX_set_verify(p.server_ctx,
                     SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
  check(SSL_CTX_use_certificate_chain_file(p.client_ctx,
                                           "test-ca/rsa/client.cert") == 1,
        "client certificate");
  check(SSL_CTX_use_PrivateKey_file(p.client_ctx, "test-ca/rsa/client.key",
                                    SSL_FILETYPE_PEM) == 1,
        "client key");
  /* OpenSSL 3.5 and 4.1 send session tickets at different times, which this
   * test does not need. */
  SSL_CTX_set_options(p.server_ctx, SSL_OP_NO_TICKET);
  check(SSL_CTX_set_num_tickets(p.server_ctx, 0) == 1, "no tickets");
#if OPENSSL_VERSION_NUMBER >= 0x30200000L
  /* Neither end offers certificate compression, which BlazeSSL does not do.
   * Some OpenSSL builds offer it by default, and the client would then compress
   * its certificate. */
  SSL_CTX_set1_cert_comp_preference(p.client_ctx, NULL, 0);
  SSL_CTX_set1_cert_comp_preference(p.server_ctx, NULL, 0);
#endif
  trace_both(&p);
  pair_connect(&p);
  names(&p);
  pump(&p);
  printf("connected %d %d\n", SSL_is_init_finished(p.client) != 0,
         SSL_is_init_finished(p.server) != 0);
  exchange(&p);
  release(&p);
}

/** A second connection resumes the first one's session. The server keeps the
 * same context, so that it can read the ticket. */
static void run_resumption(void) {
  printf("== resumption\n");
  /* Only the resumed connection is traced: the first one is for the ticket. */
  struct pair p = pair_new(TLS1_3_VERSION);
  pair_connect(&p);
  names(&p);
  pump(&p);
  char buf[16];
  exchange(&p);
  /* The client reads the tickets, which the server sent after its Finished. */
  SSL_read(p.client, buf, sizeof(buf));
  SSL_SESSION *session = SSL_get1_session(p.client);
  check(session != NULL, "session");
  SSL_free(p.client);
  SSL_free(p.server);
  trace_both(&p);
  pair_connect(&p);
  names(&p);
  check(SSL_set_session(p.client, session) == 1, "set session");
  pump(&p);
  printf("connected %d %d reused %d\n", SSL_is_init_finished(p.client) != 0,
         SSL_is_init_finished(p.server) != 0, SSL_session_reused(p.client));
  SSL_SESSION_free(session);
  release(&p);
}

/** KeyUpdate. The client asks the server for an answer when `requested` is set,
 * and the server answers. Otherwise neither side asks for one. */
static void run_key_update(int requested) {
  printf("== key update, %s\n", requested ? "requested" : "not requested");
  struct pair p = pair_new(TLS1_3_VERSION);
  trace_both(&p);
  pair_connect(&p);
  names(&p);
  pump(&p);
  char buf[16];
  check(SSL_key_update(p.client, requested ? SSL_KEY_UPDATE_REQUESTED
                                           : SSL_KEY_UPDATE_NOT_REQUESTED) == 1,
        "key update");
  check(SSL_write(p.client, "hello", 5) == 5, "write after update");
  printf("server read %d\n", SSL_read(p.server, buf, sizeof(buf)));
  if (!requested) {
    check(SSL_key_update(p.server, SSL_KEY_UPDATE_NOT_REQUESTED) == 1,
          "server update");
  }
  /* With a request, the server's answer is the only KeyUpdate that it sends. */
  check(SSL_write(p.server, "world", 5) == 5, "server write");
  printf("client read %d\n", SSL_read(p.client, buf, sizeof(buf)));
  release(&p);
}

int main(int argc, char **argv) {
  setvbuf(stdout, NULL, _IONBF, 0);
  const char *group = argc > 1 ? argv[1] : "";
  if (strcmp(group, "tls13") == 0) {
    run_handshake("TLS 1.3", TLS1_3_VERSION);
  } else if (strcmp(group, "tls12") == 0) {
    run_handshake("TLS 1.2", TLS1_2_VERSION);
  } else if (strcmp(group, "callbacks") == 0) {
    run_object_callbacks();
    run_copied_at_new();
    run_ctrl();
  } else if (strcmp(group, "failures") == 0) {
    run_version_mismatch();
    run_no_cipher();
  } else if (strcmp(group, "retry") == 0) {
    run_retry();
  } else if (strcmp(group, "clientcert13") == 0) {
    run_client_cert(TLS1_3_VERSION);
  } else if (strcmp(group, "clientcert12") == 0) {
    run_client_cert(TLS1_2_VERSION);
  } else if (strcmp(group, "resumption") == 0) {
    run_resumption();
  } else if (strcmp(group, "keyupdate_notify") == 0) {
    run_key_update(0);
  } else if (strcmp(group, "keyupdate_request") == 0) {
    run_key_update(1);
  } else {
    printf("unknown group '%s'\n", group);
    return 2;
  }
  return 0;
}
