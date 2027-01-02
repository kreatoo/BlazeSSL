/**
 * Resumption as Node.js sets it up: each connection of the client has its own
 * context, the session goes through its encoded form, the server sets the
 * session ID context in the client hello callback, and it encrypts tickets with
 * its own callback. It sets the callbacks of the context after SSL_new.
 *
 * The output must be the same with OpenSSL's libssl and with ours.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>

enum {
  HELLO_CONTEXT = 1, /* the session ID context is set for each connection */
  TICKET_KEYS = 2,
  ENCODED = 4,
  NEW_CONTEXT = 8,
  NO_INTERNAL = 16,
  IN_CALLBACK = 32, /* resume from the callback for a new session */
  SERVER_NEW = 64,
  VERIFY = 128,
};

static int flags;
static unsigned char saved[8192];
static int saved_len;
static SSL_SESSION *kept;
static unsigned char keys[48];
static int version;

static void check(int ok, const char *what) {
  if (!ok) {
    printf("failed: %s\n", what);
    ERR_print_errors_fp(stdout);
    exit(1);
  }
}

static int hello_cb(SSL *ssl, int *alert, void *arg) {
  (void)alert;
  (void)arg;
  if (flags & HELLO_CONTEXT) {
    check(SSL_set_session_id_context(
              ssl, (const unsigned char *)"12345678901234567890123456789012",
              32) == 1,
          "session ID context");
  }
  return SSL_CLIENT_HELLO_SUCCESS;
}

static int ticket_cb(SSL *ssl, unsigned char name[16],
                     unsigned char iv[EVP_MAX_IV_LENGTH],
                     EVP_CIPHER_CTX *cipher, EVP_MAC_CTX *mac, int encrypting) {
  (void)ssl;
  OSSL_PARAM params[3];
  params[0] =
      OSSL_PARAM_construct_octet_string(OSSL_MAC_PARAM_KEY, keys + 16, 16);
  params[1] = OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST,
                                               (char *)"SHA256", 0);
  params[2] = OSSL_PARAM_construct_end();
  if (encrypting) {
    memcpy(name, keys, 16);
    if (RAND_bytes(iv, 16) != 1 ||
        EVP_EncryptInit_ex(cipher, EVP_aes_128_cbc(), NULL, keys + 32, iv) !=
            1 ||
        EVP_MAC_CTX_set_params(mac, params) != 1) {
      return -1;
    }
    return 1;
  }
  if (memcmp(name, keys, 16) != 0) {
    return 0;
  }
  if (EVP_DecryptInit_ex(cipher, EVP_aes_128_cbc(), NULL, keys + 32, iv) != 1 ||
      EVP_MAC_CTX_set_params(mac, params) != 1) {
    return -1;
  }
  return 1;
}

static int verify_any(int ok, X509_STORE_CTX *store) {
  (void)ok;
  (void)store;
  return 1;
}

static int server_new(SSL *ssl, SSL_SESSION *session) {
  (void)ssl;
  (void)session;
  return 0;
}

/* These are set after SSL_new, and the second context has its own ALPN. */
static SSL_CTX *other;

static int name_cb(SSL *ssl, int *alert, void *arg) {
  (void)alert;
  printf("  server name callback %s: %s\n", (const char *)arg,
         SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name));
  if (other != NULL) {
    SSL_set_SSL_CTX(ssl, other);
  }
  return SSL_TLSEXT_ERR_OK;
}

static int late_hello_cb(SSL *ssl, int *alert, void *arg) {
  (void)ssl;
  (void)alert;
  printf("  client hello callback %s\n", (const char *)arg);
  return SSL_CLIENT_HELLO_SUCCESS;
}

static int alpn_cb(SSL *ssl, const unsigned char **out, unsigned char *outlen,
                   const unsigned char *in, unsigned int inlen, void *arg) {
  (void)ssl;
  (void)inlen;
  printf("  ALPN callback %s\n", (const char *)arg);
  *out = in + 1;
  *outlen = in[0];
  return SSL_TLSEXT_ERR_OK;
}

static int client_new(SSL *ssl, SSL_SESSION *session) {
  (void)ssl;
  if (saved_len == 0) {
    saved_len = i2d_SSL_SESSION(session, NULL);
    check(saved_len > 0 && saved_len <= (int)sizeof saved, "session length");
    unsigned char *p = saved;
    i2d_SSL_SESSION(session, &p);
    check(SSL_SESSION_up_ref(session), "reference");
    kept = session;
  }
  return 0;
}

static SSL_CTX *client_context(void) {
  SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
  check(ctx != NULL, "client context");
  SSL_CTX_set_session_cache_mode(
      ctx, SSL_SESS_CACHE_CLIENT | SSL_SESS_CACHE_SERVER |
               ((flags & NO_INTERNAL)
                    ? SSL_SESS_CACHE_NO_INTERNAL | SSL_SESS_CACHE_NO_AUTO_CLEAR
                    : 0));
  SSL_CTX_sess_set_new_cb(ctx, client_new);
  SSL_CTX_set_max_proto_version(ctx, version);
  return ctx;
}

static void link_pair(SSL *client, SSL *server) {
  BIO *cbio, *sbio;
  check(BIO_new_bio_pair(&cbio, 0, &sbio, 0), "BIO pair");
  SSL_set_bio(client, cbio, cbio);
  SSL_set_bio(server, sbio, sbio);
  SSL_set_connect_state(client);
  SSL_set_accept_state(server);
  if (flags & VERIFY) {
    SSL_set_verify(client, SSL_VERIFY_NONE, verify_any);
  }
}

static void run(SSL *client, SSL *server) {
  char buf[16];
  for (int i = 0; i < 6; i++) {
    SSL_read(client, buf, sizeof buf);
    SSL_read(server, buf, sizeof buf);
  }
  ERR_clear_error();
}

static void round_trip(int with) {
  flags = with;
  saved_len = 0;
  kept = NULL;
  SSL_CTX *sctx = SSL_CTX_new(TLS_server_method());
  check(SSL_CTX_use_certificate_chain_file(sctx, "test-ca/rsa/server.cert") ==
                1 &&
            SSL_CTX_use_PrivateKey_file(sctx, "test-ca/rsa/server.key",
                                        SSL_FILETYPE_PEM) == 1,
        "certificate");
  SSL_CTX_set_session_id_context(sctx, (const unsigned char *)"first", 5);
  SSL_CTX_set_client_hello_cb(sctx, hello_cb, NULL);
  if (flags & TICKET_KEYS) {
    SSL_CTX_set_tlsext_ticket_key_evp_cb(sctx, ticket_cb);
  }
  if (flags & NO_INTERNAL) {
    SSL_CTX_set_session_cache_mode(
        sctx, SSL_SESS_CACHE_CLIENT | SSL_SESS_CACHE_SERVER |
                  SSL_SESS_CACHE_NO_INTERNAL | SSL_SESS_CACHE_NO_AUTO_CLEAR);
  }
  if (flags & SERVER_NEW) {
    SSL_CTX_sess_set_new_cb(sctx, server_new);
  }

  SSL_CTX *cctx = client_context();
  SSL *client = SSL_new(cctx), *server = SSL_new(sctx);
  link_pair(client, server);
  run(client, server);
  check(saved_len > 0, "a session");

  SSL_CTX *second = (flags & NEW_CONTEXT) ? client_context() : cctx;
  SSL *client2 = SSL_new(second), *server2 = SSL_new(sctx);
  link_pair(client2, server2);
  SSL_SESSION *session = kept;
  if (flags & ENCODED) {
    const unsigned char *p = saved;
    session = d2i_SSL_SESSION(NULL, &p, saved_len);
    check(session != NULL, "decode");
  }
  check(SSL_set_session(client2, session) == 1, "set session");
  run(client2, server2);
  printf("version %x, flags %d: finished %d %d, reused %d %d\n", version, with,
         SSL_is_init_finished(client2), SSL_is_init_finished(server2),
         SSL_session_reused(client2), SSL_session_reused(server2));

  if (flags & ENCODED) {
    SSL_SESSION_free(session);
  }
  SSL_SESSION_free(kept);
  SSL_free(client);
  SSL_free(server);
  SSL_free(client2);
  SSL_free(server2);
  if (second != cctx) {
    SSL_CTX_free(second);
  }
  SSL_CTX_free(cctx);
  SSL_CTX_free(sctx);
}

static SSL_CTX *server_context(void) {
  SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
  check(SSL_CTX_use_certificate_chain_file(ctx, "test-ca/rsa/server.cert") ==
                1 &&
            SSL_CTX_use_PrivateKey_file(ctx, "test-ca/rsa/server.key",
                                        SSL_FILETYPE_PEM) == 1,
        "certificate");
  return ctx;
}

/* The callbacks are set after SSL_new, or changed then. The server name
 * callback may choose another context, whose ALPN callback counts. */
static void late_callbacks(int set_before, int switches, int other_has_alpn) {
  printf("late callbacks: set before %d, switches %d, other has ALPN %d\n",
         set_before, switches, other_has_alpn);
  flags = 0;
  saved_len = 1;
  SSL_CTX *sctx = server_context();
  SSL_CTX *cctx = client_context();
  other = switches ? server_context() : NULL;
  if (other_has_alpn) {
    SSL_CTX_set_alpn_select_cb(other, alpn_cb, (char *)"of the other");
  }
  if (set_before) {
    SSL_CTX_set_client_hello_cb(sctx, late_hello_cb, (char *)"before");
    SSL_CTX_set_tlsext_servername_callback(sctx, name_cb);
    SSL_CTX_set_tlsext_servername_arg(sctx, (char *)"before");
    SSL_CTX_set_alpn_select_cb(sctx, alpn_cb, (char *)"before");
  }
  SSL *client = SSL_new(cctx), *server = SSL_new(sctx);
  SSL_CTX_set_client_hello_cb(sctx, late_hello_cb, (char *)"after");
  SSL_CTX_set_tlsext_servername_callback(sctx, name_cb);
  SSL_CTX_set_tlsext_servername_arg(sctx, (char *)"after");
  SSL_CTX_set_alpn_select_cb(sctx, alpn_cb, (char *)"after");
  link_pair(client, server);
  SSL_set_tlsext_host_name(client, "example.com");
  SSL_set_alpn_protos(client, (const unsigned char *)"\x02h2\x08http/1.1", 12);
  run(client, server);
  const unsigned char *alpn;
  unsigned int len;
  SSL_get0_alpn_selected(client, &alpn, &len);
  printf("  finished %d, ALPN '%.*s', name '%s'\n",
         SSL_is_init_finished(client), (int)len,
         alpn == NULL ? "" : (const char *)alpn,
         SSL_get_servername(server, TLSEXT_NAMETYPE_host_name));
  SSL_free(client);
  SSL_free(server);
  SSL_CTX_free(other);
  other = NULL;
  SSL_CTX_free(cctx);
  SSL_CTX_free(sctx);
}

/* Offers of one session, as Node makes them: the client's session is the first
 * one it was given, and each connection sets it again, either decoded from its
 * encoding or as the same object. The client cache is on as in Node, or off. */
static SSL_SESSION *first_session;
static int server_sessions;

static SSL_CTX *offer_client(int cache) {
  SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
  check(ctx != NULL, "client context");
  SSL_CTX_set_session_cache_mode(
      ctx, cache ? SSL_SESS_CACHE_CLIENT | SSL_SESS_CACHE_SERVER |
                       SSL_SESS_CACHE_NO_INTERNAL | SSL_SESS_CACHE_NO_AUTO_CLEAR
                 : SSL_SESS_CACHE_OFF);
  check(SSL_CTX_set_max_proto_version(ctx, version) == 1, "client version");
  return ctx;
}

static int count_server(SSL *ssl, SSL_SESSION *session) {
  (void)ssl;
  (void)session;
  server_sessions++;
  return 0;
}

/* One connection that offers `session`, or none. Returns whether it was
 * resumed. */
static int connect_once(SSL_CTX *cctx, SSL_CTX *sctx, SSL_SESSION *session) {
  SSL *client = SSL_new(cctx), *server = SSL_new(sctx);
  check(client != NULL && server != NULL, "connection");
  link_pair(client, server);
  if (session != NULL) {
    check(SSL_set_session(client, session) == 1, "set session");
  }
  run(client, server);
  printf("    finished %d %d\n", SSL_is_init_finished(client),
         SSL_is_init_finished(server));
  int reused = SSL_session_reused(client);
  SSL_shutdown(client);
  SSL_free(client);
  SSL_free(server);
  return reused;
}

static void offers(int cache, int decode) {
  printf("offers version %x, client cache %d, decoded %d\n", version, cache,
         decode);
  flags = 0;
  SSL_CTX *sctx = server_context();
  check(SSL_CTX_set_session_id_context(sctx, (const unsigned char *)"first",
                                       5) == 1,
        "session ID context");
  SSL_CTX *cctx = offer_client(cache);
  SSL *client = SSL_new(cctx), *server = SSL_new(sctx);
  check(client != NULL && server != NULL, "connection");
  link_pair(client, server);
  run(client, server);
  check(SSL_session_reused(client) == 0, "the first connection is full");
  first_session = SSL_get1_session(client);
  check(first_session != NULL, "a session");
  SSL_shutdown(client);
  SSL_free(client);
  SSL_free(server);

  int len = i2d_SSL_SESSION(first_session, NULL);
  check(len > 0, "encoding");
  unsigned char *encoded = malloc((size_t)len);
  check(encoded != NULL, "memory");
  unsigned char *p = encoded;
  check(i2d_SSL_SESSION(first_session, &p) == len, "encode");
  for (int i = 0; i < 3; i++) {
    SSL_SESSION *session = first_session;
    if (decode) {
      const unsigned char *q = encoded;
      session = d2i_SSL_SESSION(NULL, &q, len);
      check(session != NULL, "decode");
    }
    printf("  offer %d: reused %d\n", i, connect_once(cctx, sctx, session));
    if (decode) {
      SSL_SESSION_free(session);
    }
  }
  free(encoded);
  SSL_SESSION_free(first_session);
  first_session = NULL;
  SSL_CTX_free(cctx);
  SSL_CTX_free(sctx);
}

/* The new session callback of a server gets one session for each TLS 1.3
 * ticket. */
static void server_tickets(void) {
  printf("server tickets version %x\n", version);
  flags = 0;
  SSL_CTX *sctx = server_context();
  SSL_CTX_sess_set_new_cb(sctx, count_server);
  SSL_CTX *cctx = offer_client(1);
  server_sessions = 0;
  SSL *client = SSL_new(cctx), *server = SSL_new(sctx);
  link_pair(client, server);
  run(client, server);
  printf("  full handshake: server sessions %d\n", server_sessions);
  server_sessions = 0;
  SSL_SESSION *session = SSL_get1_session(client);
  check(session != NULL, "a session");
  SSL_shutdown(client);
  SSL_free(client);
  SSL_free(server);
  printf("  resumed: reused %d, server sessions %d\n",
         connect_once(cctx, sctx, session), server_sessions);
  SSL_SESSION_free(session);
  SSL_CTX_free(cctx);
  SSL_CTX_free(sctx);
}

/* The encoding of a server's session, which Node gives to its applications as
 * it is. */
static void server_encoding(void) {
  printf("server encoding version %x\n", version);
  flags = 0;
  SSL_CTX *sctx = server_context();
  SSL_CTX *cctx = offer_client(0);
  SSL *client = SSL_new(cctx), *server = SSL_new(sctx);
  link_pair(client, server);
  run(client, server);
  SSL_SESSION *session = SSL_get1_session(server);
  check(session != NULL, "server session");
  unsigned char *encoded = NULL;
  int len = i2d_SSL_SESSION(session, &encoded);
  check(len > 0 && encoded != NULL, "encoding");
  printf("  first byte 0x%02x\n", encoded[0]);
  /* A documented difference: BlazeSSL does not give the key of TLS 1.3. */
  if (version == TLS1_2_VERSION) {
    printf("  master key %zu bytes\n",
           SSL_SESSION_get_master_key(session, NULL, 0));
  }
  OPENSSL_free(encoded);
  SSL_SESSION_free(session);
  SSL_free(client);
  SSL_free(server);
  SSL_CTX_free(cctx);
  SSL_CTX_free(sctx);
}

/* The scenarios of `node_sessions offers`. */
static int offer_scenarios(void) {
  static const int versions[] = {TLS1_2_VERSION, TLS1_3_VERSION};
  for (int i = 0; i < 2; i++) {
    version = versions[i];
    for (int cache = 0; cache < 2; cache++) {
      for (int decode = 0; decode < 2; decode++) {
        offers(cache, decode);
      }
    }
    server_tickets();
    server_encoding();
  }
  return 0;
}

int main(int argc, char **argv) {
  check(RAND_bytes(keys, sizeof keys) == 1, "keys");
  if (argc > 1 && strcmp(argv[1], "offers") == 0) {
    return offer_scenarios();
  }
  static const int versions[] = {TLS1_2_VERSION, TLS1_3_VERSION};
  for (int i = 0; i < 2; i++) {
    version = versions[i];
    round_trip(0);
    for (int bit = 1; bit <= VERIFY; bit <<= 1) {
      round_trip(bit);
    }
    round_trip(255);
    late_callbacks(0, 0, 0);
    late_callbacks(1, 0, 0);
    late_callbacks(0, 1, 0);
    late_callbacks(0, 1, 1);
  }
  return 0;
}
