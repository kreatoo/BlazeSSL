/**
 * Exercises certificate verification: modes, callbacks, names, depth and flags.
 *
 * Each scenario connects a client to a server in memory and prints what both
 * sides saw. The output must be the same with OpenSSL's libssl and with ours.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/sslerr.h>
#include <openssl/x509v3.h>

enum callback { NONE, PASS, ACCEPT, REJECT, CHAIN_ACCEPT, CHAIN_REJECT };

struct side {
  int mode;
  enum callback callback;
  const char *ca;
};

struct scenario {
  const char *name;
  struct side client, server;
  int on_context; // set the client's mode and callback on the SSL_CTX, not the
                  // SSL
  int client_cert;
  const char *host;
  unsigned int host_flags;
  int depth; // 0 is unset, otherwise one more than the depth
  unsigned long flags;
};

#define RSA_CA "test-ca/rsa/ca.cert"
#define OTHER_CA "test-ca/ecdsa-p256/ca.cert"
#define PEER SSL_VERIFY_PEER
#define REQUIRE (SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT)

static const struct scenario scenarios[] = {
    {.name = "trusted", .client = {PEER, NONE, RSA_CA}},
    {.name = "no mode, untrusted", .client = {0, NONE, OTHER_CA}},
    {.name = "untrusted", .client = {PEER, NONE, OTHER_CA}},
    {.name = "untrusted, empty store", .client = {PEER, NONE, NULL}},
    {.name = "untrusted, set on context",
     .client = {PEER, NONE, OTHER_CA},
     .on_context = 1},

    {.name = "trusted, passing callback", .client = {PEER, PASS, RSA_CA}},
    {.name = "untrusted, passing callback", .client = {PEER, PASS, OTHER_CA}},
    {.name = "untrusted, passing callback on context",
     .client = {PEER, PASS, OTHER_CA},
     .on_context = 1},
    {.name = "untrusted, accepting callback",
     .client = {PEER, ACCEPT, OTHER_CA}},
    {.name = "trusted, rejecting callback", .client = {PEER, REJECT, RSA_CA}},
    {.name = "no mode, rejecting callback", .client = {0, REJECT, RSA_CA}},
    {.name = "untrusted, accepting chain callback",
     .client = {PEER, CHAIN_ACCEPT, OTHER_CA}},
    {.name = "trusted, rejecting chain callback",
     .client = {PEER, CHAIN_REJECT, RSA_CA}},

    {.name = "right name", .client = {PEER, NONE, RSA_CA}, .host = "localhost"},
    {.name = "wrong name",
     .client = {PEER, NONE, RSA_CA},
     .host = "example.com"},
    {.name = "wrong name, no mode",
     .client = {0, NONE, RSA_CA},
     .host = "example.com"},
    {.name = "right address",
     .client = {PEER, NONE, RSA_CA},
     .host = "198.51.100.1"},
    {.name = "wrong address",
     .client = {PEER, NONE, RSA_CA},
     .host = "198.51.100.2"},
    {.name = "name with flags",
     .client = {PEER, NONE, RSA_CA},
     .host = "localhost",
     .host_flags = X509_CHECK_FLAG_NO_WILDCARDS},
    {.name = "invalid name", .client = {PEER, NONE, RSA_CA}, .host = "a b"},

    {.name = "chain within depth",
     .client = {PEER, NONE, RSA_CA},
     .depth = 1 + 2},
    {.name = "chain too deep", .client = {PEER, NONE, RSA_CA}, .depth = 1 + 0},
    {.name = "revocation without a list",
     .client = {PEER, NONE, RSA_CA},
     .flags = X509_V_FLAG_CRL_CHECK},

    {.name = "client certificate not sent",
     .client = {PEER, NONE, RSA_CA},
     .server = {PEER, NONE, RSA_CA}},
    {.name = "client certificate required, not sent",
     .client = {PEER, NONE, RSA_CA},
     .server = {REQUIRE, NONE, RSA_CA}},
    {.name = "client certificate trusted",
     .client = {PEER, NONE, RSA_CA},
     .server = {REQUIRE, NONE, RSA_CA},
     .client_cert = 1},
    {.name = "client certificate optional, untrusted",
     .client = {PEER, NONE, RSA_CA},
     .server = {PEER, NONE, OTHER_CA},
     .client_cert = 1},
    {.name = "client certificate required, untrusted",
     .client = {PEER, NONE, RSA_CA},
     .server = {REQUIRE, NONE, OTHER_CA},
     .client_cert = 1},
    {.name = "client certificate untrusted, accepting callback",
     .client = {PEER, NONE, RSA_CA},
     .server = {PEER, ACCEPT, OTHER_CA},
     .client_cert = 1},
    {.name = "client certificate untrusted, passing callback",
     .client = {PEER, NONE, RSA_CA},
     .server = {PEER, PASS, OTHER_CA},
     .client_cert = 1},
};

static SSL *callback_ssl;
static int callback_calls;

static void note_callback(X509_STORE_CTX *store) {
  callback_calls++;
  callback_ssl =
      X509_STORE_CTX_get_ex_data(store, SSL_get_ex_data_X509_STORE_CTX_idx());
}

static int pass(int ok, X509_STORE_CTX *store) {
  note_callback(store);
  return ok;
}

static int accept_all(int ok, X509_STORE_CTX *store) {
  (void)ok;
  note_callback(store);
  return 1;
}

static int reject_all(int ok, X509_STORE_CTX *store) {
  (void)ok;
  note_callback(store);
  X509_STORE_CTX_set_error(store, X509_V_ERR_APPLICATION_VERIFICATION);
  return 0;
}

static int accept_chain(X509_STORE_CTX *store, void *arg) {
  note_callback(store);
  return *(int *)arg == 42;
}

static int reject_chain(X509_STORE_CTX *store, void *arg) {
  (void)arg;
  note_callback(store);
  X509_STORE_CTX_set_error(store, X509_V_ERR_CERT_REJECTED);
  return 0;
}

static void check(int ok, const char *what) {
  if (!ok) {
    printf("failed: %s\n", what);
    ERR_print_errors_fp(stdout);
    exit(1);
  }
}

static void load_identity(SSL_CTX *ctx, const char *cert, const char *key) {
  check(SSL_CTX_use_certificate_chain_file(ctx, cert), "certificate");
  check(SSL_CTX_use_PrivateKey_file(ctx, key, SSL_FILETYPE_PEM), "key");
}

static SSL_verify_cb verify_callback(enum callback callback) {
  switch (callback) {
  case PASS:
    return pass;
  case ACCEPT:
    return accept_all;
  case REJECT:
    return reject_all;
  default:
    return NULL;
  }
}

static SSL_CTX *new_context(const SSL_METHOD *method, const struct side *side,
                            int version) {
  static int arg = 42;
  SSL_CTX *ctx = SSL_CTX_new(method);
  check(ctx != NULL, "SSL_CTX_new");
  SSL_CTX_set_min_proto_version(ctx, version);
  SSL_CTX_set_max_proto_version(ctx, version);
  if (side->ca) {
    check(SSL_CTX_load_verify_locations(ctx, side->ca, NULL), "load CA");
  }
  if (side->callback == CHAIN_ACCEPT) {
    SSL_CTX_set_cert_verify_callback(ctx, accept_chain, &arg);
  } else if (side->callback == CHAIN_REJECT) {
    SSL_CTX_set_cert_verify_callback(ctx, reject_chain, &arg);
  }
  return ctx;
}

/** Whether the last error on the stack is `certificate verify failed`. */
static int verify_failed(void) {
  unsigned long err = ERR_peek_last_error();
  return ERR_GET_LIB(err) == ERR_LIB_SSL &&
         ERR_GET_REASON(err) == SSL_R_CERTIFICATE_VERIFY_FAILED;
}

static void report(const char *side, SSL *ssl, int done, int failed) {
  STACK_OF(X509) *chain = SSL_get0_verified_chain(ssl);
  const char *name = SSL_get0_peername(ssl);
  printf("  %s: %s%s, result %ld, chain of %d", side,
         done ? "connected" : "not connected", failed ? " (verify failed)" : "",
         SSL_get_verify_result(ssl), chain ? sk_X509_num(chain) : -1);
  if (name) {
    printf(", matched %s", name);
  }
  printf("\n");
}

static void run(const struct scenario *s, int version) {
  printf("%s (%s)\n", s->name, version == TLS1_3_VERSION ? "1.3" : "1.2");
  callback_ssl = NULL;
  callback_calls = 0;
  ERR_clear_error();

  SSL_CTX *client_ctx = new_context(TLS_client_method(), &s->client, version);
  SSL_CTX *server_ctx = new_context(TLS_server_method(), &s->server, version);
  load_identity(server_ctx, "test-ca/rsa/server.cert",
                "test-ca/rsa/server.key");
  if (s->client_cert) {
    load_identity(client_ctx, "test-ca/rsa/client.cert",
                  "test-ca/rsa/client.key");
  }
  SSL_CTX_set_verify(server_ctx, s->server.mode,
                     verify_callback(s->server.callback));
  if (s->on_context) {
    SSL_CTX_set_verify(client_ctx, s->client.mode,
                       verify_callback(s->client.callback));
  }

  SSL *client = SSL_new(client_ctx), *server = SSL_new(server_ctx);
  check(client && server, "SSL_new");
  if (!s->on_context) {
    SSL_set_verify(client, s->client.mode, verify_callback(s->client.callback));
  }
  printf("  mode %d, callback %s\n", SSL_get_verify_mode(client),
         SSL_get_verify_callback(client) == verify_callback(s->client.callback)
             ? "kept"
             : "lost");

  if (s->host) {
    // Deprecated in OpenSSL 4.0, but its replacement does not exist before
    // that.
#if OPENSSL_VERSION_MAJOR >= 4
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"
#endif
    int ret = SSL_set1_host(client, s->host);
#if OPENSSL_VERSION_MAJOR >= 4
#pragma GCC diagnostic pop
#endif
    printf("  SSL_set1_host: %d\n", ret);
    ERR_clear_error();
  }
  if (s->host_flags) {
    SSL_set_hostflags(client, s->host_flags);
  }
  if (s->depth) {
    SSL_set_verify_depth(client, s->depth - 1);
    printf("  depth %d\n", SSL_get_verify_depth(client));
  }
  if (s->flags) {
    X509_VERIFY_PARAM_set_flags(SSL_get0_param(client), s->flags);
  }

  BIO *client_bio, *server_bio;
  check(BIO_new_bio_pair(&client_bio, 0, &server_bio, 0), "BIO pair");
  SSL_set_bio(client, client_bio, client_bio);
  SSL_set_bio(server, server_bio, server_bio);
  SSL_set_connect_state(client);
  SSL_set_accept_state(server);

  int client_done = 0, server_done = 0, client_failed = 0, server_failed = 0;
  for (int i = 0; i < 10; i++) {
    if (!client_done) {
      client_done = SSL_do_handshake(client) == 1;
      client_failed |= verify_failed();
      ERR_clear_error();
    }
    if (!server_done) {
      server_done = SSL_do_handshake(server) == 1;
      server_failed |= verify_failed();
      ERR_clear_error();
    }
  }

  report("client", client, client_done, client_failed);
  report("server", server, server_done, server_failed);
  printf("  callback %s", callback_calls ? "called" : "not called");
  if (callback_calls) {
    printf(" with the %s", callback_ssl == client   ? "client"
                           : callback_ssl == server ? "server"
                                                    : "wrong object");
  }
  printf("\n");

  SSL_free(client);
  SSL_free(server);
  SSL_CTX_free(client_ctx);
  SSL_CTX_free(server_ctx);
}

/** A bad client certificate, let through by a callback, must not look good
 * after resumption. */
static void resume_after_override(int version) {
  printf("resumption after accepting a bad client certificate (%s)\n",
         version == TLS1_3_VERSION ? "1.3" : "1.2");
  struct side trusting = {PEER, NONE, RSA_CA},
              overriding = {PEER, ACCEPT, OTHER_CA};
  SSL_CTX *client_ctx = new_context(TLS_client_method(), &trusting, version);
  SSL_CTX *server_ctx = new_context(TLS_server_method(), &overriding, version);
  load_identity(server_ctx, "test-ca/rsa/server.cert",
                "test-ca/rsa/server.key");
  load_identity(client_ctx, "test-ca/rsa/client.cert",
                "test-ca/rsa/client.key");
  SSL_CTX_set_verify(server_ctx, PEER, accept_all);
  SSL_CTX_set_session_id_context(server_ctx, (const unsigned char *)"x", 1);

  for (int connection = 0; connection < 2; connection++) {
    SSL *client = SSL_new(client_ctx), *server = SSL_new(server_ctx);
    BIO *client_bio, *server_bio;
    check(BIO_new_bio_pair(&client_bio, 0, &server_bio, 0), "BIO pair");
    SSL_set_bio(client, client_bio, client_bio);
    SSL_set_bio(server, server_bio, server_bio);
    SSL_set_connect_state(client);
    SSL_set_accept_state(server);
    for (int i = 0; i < 10; i++) {
      SSL_do_handshake(client);
      SSL_do_handshake(server);
      char byte;
      SSL_read(client, &byte, 1);
    }
    printf("  server sees result %ld\n", SSL_get_verify_result(server));
    SSL_free(client);
    SSL_free(server);
  }
  ERR_clear_error();
  SSL_CTX_free(client_ctx);
  SSL_CTX_free(server_ctx);
}

int main(void) {
  for (size_t i = 0; i < sizeof(scenarios) / sizeof(scenarios[0]); i++) {
    run(&scenarios[i], TLS1_2_VERSION);
    run(&scenarios[i], TLS1_3_VERSION);
  }
  resume_after_override(TLS1_2_VERSION);
  resume_after_override(TLS1_3_VERSION);
  return 0;
}
