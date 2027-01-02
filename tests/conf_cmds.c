/**
 * `SSL_CONF_cmd` on the commands of OpenSSL's table, with good and bad values,
 * with each flag set, on a context, on an SSL and with neither. Each case
 * prints the result of the command, its value type, the error reasons, the
 * result of `SSL_CONF_CTX_finish`, and the setting that it reads back.
 *
 * usage: conf_cmds <ctx|ssl|none> <flag set>
 *
 * The output must be the same with OpenSSL's libssl and with ours. A case
 * marked "not compared" is a command that BlazeSSL cannot do, such as a CBC
 * cipher or a finite-field group. Only its name is printed, so that the outputs
 * are the same.
 */

#include <ctype.h>
#include <stdio.h>
#include <string.h>

#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#define LEN(a) (sizeof(a) / sizeof((a)[0]))

struct flag_set {
  const char *name;
  unsigned int flags;
};

static const struct flag_set flag_sets[] = {
    {"file-client", SSL_CONF_FLAG_FILE | SSL_CONF_FLAG_CLIENT},
    {"file-server", SSL_CONF_FLAG_FILE | SSL_CONF_FLAG_SERVER},
    {"file-both",
     SSL_CONF_FLAG_FILE | SSL_CONF_FLAG_SERVER | SSL_CONF_FLAG_CLIENT},
    {"file-server-cert",
     SSL_CONF_FLAG_FILE | SSL_CONF_FLAG_SERVER | SSL_CONF_FLAG_CERTIFICATE},
    {"file-client-show",
     SSL_CONF_FLAG_FILE | SSL_CONF_FLAG_CLIENT | SSL_CONF_FLAG_SHOW_ERRORS},
    {"cmdline-server-show",
     SSL_CONF_FLAG_CMDLINE | SSL_CONF_FLAG_SERVER | SSL_CONF_FLAG_SHOW_ERRORS},
    {"cmdline-client-cert",
     SSL_CONF_FLAG_CMDLINE | SSL_CONF_FLAG_CLIENT | SSL_CONF_FLAG_CERTIFICATE},
    {"file-server-private",
     SSL_CONF_FLAG_FILE | SSL_CONF_FLAG_SERVER | SSL_CONF_FLAG_CERTIFICATE |
         SSL_CONF_FLAG_REQUIRE_PRIVATE | SSL_CONF_FLAG_SHOW_ERRORS},
    {"none", 0},
};

struct cmd_case {
  const char *cmd;
  const char *value;
  /* 0 for a command that BlazeSSL cannot do: it is not compared. */
  int compared;
  /* The OpenSSL versions, as OpenSSL_version_num gives them, from
   * `crashes_from` up to but not including `crashes_below`, in which the
   * command crashes without a context or SSL. 0 for none. */
  unsigned long crashes_from;
  unsigned long crashes_below;
};

#define CASE(cmd, value)                                                       \
  { cmd, value, 1, 0, 0 }
#define NOT_COMPARED(cmd, value)                                               \
  { cmd, value, 0, 0, 0 }
#define CRASHES_WITHOUT_TARGET(cmd, value, from, below)                        \
  { cmd, value, 1, from, below }

static const struct cmd_case cases[] = {
    /* Protocol versions. */
    CASE("MinProtocol", "TLSv1.2"),
    CASE("MinProtocol", "TLSv1.3"),
    CASE("MinProtocol", "TLSv1"),
    CASE("MinProtocol", "SSLv3"),
    CASE("MinProtocol", "DTLSv1.2"),
    CASE("MinProtocol", "None"),
    CASE("MinProtocol", "bogus"),
    CASE("MinProtocol", NULL),
    CASE("MaxProtocol", "TLSv1.2"),
    CASE("MaxProtocol", "TLSv1.3"),
    CASE("MaxProtocol", "DTLSv1"),
    CASE("MaxProtocol", "None"),
    CASE("MaxProtocol", "bogus"),
    CASE("MaxProtocol", NULL),
    CASE("Protocol", "-TLSv1.2"),
    CASE("Protocol", "ALL,-TLSv1.3"),
    CASE("Protocol", "+TLSv1.2"),
    CASE("Protocol", "TLSv1.1,bogus"),
    CASE("Protocol", NULL),
    /* Verify modes: client names and server names. */
    CASE("VerifyMode", "Peer"),
    CASE("VerifyMode", "Request,Once"),
    CASE("VerifyMode", "Require"),
    CASE("VerifyMode", "RequirePostHandshake"),
    CASE("VerifyMode", "-Peer"),
    CASE("VerifyMode", "Bogus"),
    CASE("VerifyMode", NULL),
    /* Options and their names. */
    CASE("Options", "-SessionTicket"),
    CASE("Options", "NoRenegotiation, -SessionTicket"),
    CASE("Options", "Compression,ServerPreference"),
    CASE("Options", "Bugs"),
    CASE("Options", "PreferNoDHEKEX"),
    CASE("Options", "StrictCertCheck"),
    CASE("Options", "IgnoreUnexpectedEOF"),
    CASE("Options", "LegacyECPointFormats"),
    CASE("Options", "Bogus"),
    CASE("Options", ""),
    CASE("Options", NULL),
    /* Cipher suites. The static RSA string is not compared: BlazeSSL has no
       static RSA suites. */
    CASE("CipherString", "ECDHE-RSA-AES128-GCM-SHA256"),
    CASE("CipherString", "DEFAULT:!aNULL:@SECLEVEL=1"),
    CASE("CipherString", "bogus-cipher"),
    NOT_COMPARED("CipherString", "AES128-SHA"),
    CASE("Ciphersuites", "TLS_AES_128_GCM_SHA256"),
    CASE("Ciphersuites", "TLS_BOGUS"),
    CASE("Ciphersuites", ""),
    /* Groups. The finite-field group is not compared: BlazeSSL has none. */
    CRASHES_WITHOUT_TARGET("Groups", "X25519:P-256", 0, 0x30500000L),
    CRASHES_WITHOUT_TARGET("Groups", "bogus", 0, 0x30500000L),
    CRASHES_WITHOUT_TARGET("Curves", "secp384r1", 0, 0x30500000L),
    NOT_COMPARED("Groups", "ffdhe2048"),
    CASE("ECDHParameters", "X25519"),
    CASE("ECDHParameters", "X25519:P-256"),
    CASE("ECDHParameters", "automatic"),
    CASE("ECDHParameters", "+automatic"),
    CASE("ECDHParameters", "auto"),
    /* Signature algorithms. */
    CRASHES_WITHOUT_TARGET("SignatureAlgorithms", "RSA-PSS+SHA256:ECDSA+SHA256",
                           0x30500000L, 0x40100000L),
    CRASHES_WITHOUT_TARGET("SignatureAlgorithms", "bogus", 0x30500000L,
                           0x40100000L),
    CRASHES_WITHOUT_TARGET("ClientSignatureAlgorithms", "ECDSA+SHA256",
                           0x30500000L, 0x40100000L),
    CRASHES_WITHOUT_TARGET("ClientSignatureAlgorithms", "nope", 0x30500000L,
                           0x40100000L),
    /* Session tickets and record padding. */
    CASE("NumTickets", "0"),
    CASE("NumTickets", "3"),
    CASE("NumTickets", "-1"),
    CASE("NumTickets", "x"),
    CASE("NumTickets", "0x10"),
    CASE("NumTickets", "4294967296"),
    CASE("RecordPadding", "128"),
    CASE("RecordPadding", "128,64"),
    CASE("RecordPadding", "-1"),
    CASE("RecordPadding", "0x40"),
    CASE("RecordPadding", "1,"),
    CASE("RecordPadding", "x"),
    /* Certificates and keys. */
    CASE("Certificate", "test-ca/rsa/server.cert"),
    CASE("PrivateKey", "test-ca/rsa/server.key"),
    CASE("Certificate", "/nonexistent/cert.pem"),
    CASE("PrivateKey", "/nonexistent/key.pem"),
    /* CA files, directories and stores. */
    CASE("ChainCAFile", "test-ca/rsa/ca.cert"),
    CASE("ChainCAPath", "test-ca/rsa"),
    CASE("ChainCAStore", "file:/nonexistent"),
    CASE("VerifyCAFile", "test-ca/rsa/ca.cert"),
    CASE("VerifyCAPath", "/nonexistent"),
    CASE("VerifyCAStore", "file:/nonexistent"),
    CASE("RequestCAFile", "test-ca/rsa/ca.cert"),
    CASE("RequestCAFile", "/nonexistent"),
    CASE("RequestCAPath", "test-ca/rsa"),
    CASE("ClientCAFile", "test-ca/rsa/inter.cert"),
    CASE("ClientCAPath", "/nonexistent"),
    CASE("ClientCAStore", "file:/nonexistent"),
    /* Parameters that BlazeSSL has no use for: a readable file is enough. */
    CASE("DHParameters", "/nonexistent"),
    CASE("ServerInfoFile", "/nonexistent"),
    /* Switches. They take no value, and exist on the command line only. */
    CASE("-no_ssl3", NULL),
    CASE("-no_tls1_2", "x"),
    CASE("-no_ticket", NULL),
    CASE("-comp", NULL),
    CASE("-no_comp", NULL),
    CASE("-serverpref", NULL),
    CASE("-strict", NULL),
    CASE("-anti_replay", NULL),
    CASE("-no_anti_replay", NULL),
    CASE("-no_etm", NULL),
    CASE("-ecdh_single", NULL),
    CASE("-legacy_renegotiation", NULL),
    CASE("-bugs", NULL),
    CASE("-no_tx_cert_comp", NULL),
    CASE("-prefer_no_dhe_kex", NULL),
    CASE("-no_ems", NULL),
    CASE("-legacy_ec_point_formats", NULL),
    CASE("no_ticket", NULL),
    /* The same commands by their command line names. */
    CASE("-min_protocol", "TLSv1.2"),
    CASE("-max_protocol", "TLSv1.3"),
    CASE("-cipher", "ECDHE-RSA-AES128-GCM-SHA256"),
    CASE("-num_tickets", "2"),
    CASE("-record_padding", "64"),
    CASE("-named_curve", "X25519"),
    CRASHES_WITHOUT_TARGET("-groups", "X25519", 0, 0x30500000L),
    CRASHES_WITHOUT_TARGET("-sigalgs", "ECDSA+SHA256", 0x30500000L,
                           0x40100000L),
    CASE("-cert", "test-ca/rsa/server.cert"),
    CASE("-key", "test-ca/rsa/server.key"),
    CASE("-verifyCAfile", "test-ca/rsa/ca.cert"),
    CASE("-requestCAFile", "test-ca/rsa/ca.cert"),
    /* Unknown names. */
    CASE("Bogus", "x"),
    CASE("-bogus", "x"),
};

static void print_errors(void) {
  unsigned long error;
  while ((error = ERR_get_error()) != 0) {
    printf("  error lib %d reason %d\n", ERR_GET_LIB(error),
           ERR_GET_REASON(error));
  }
}

static void print_names(const STACK_OF(X509_NAME) * names) {
  int count = names == NULL ? 0 : sk_X509_NAME_num(names);
  printf("  cas %d\n", count);
  for (int i = 0; i < count; i++) {
    char *name = X509_NAME_oneline(sk_X509_NAME_value(names, i), NULL, 0);
    printf("    %s\n", name);
    OPENSSL_free(name);
  }
}

/* The cipher commands, by file name and by command line name. */
static int is_cipher_command(const char *cmd) {
  return strcmp(cmd, "CipherString") == 0 || strcmp(cmd, "-cipher") == 0 ||
         strcmp(cmd, "Ciphersuites") == 0 || strcmp(cmd, "-ciphersuites") == 0;
}

/* A value that names one suite, such as ECDHE-RSA-AES128-GCM-SHA256. */
static int names_one_cipher(const char *value) {
  if (value == NULL || *value == '\0') {
    return 0;
  }
  for (const char *p = value; *p != '\0'; p++) {
    if (!(isalnum((unsigned char)*p) || *p == '-' || *p == '_' || *p == '.')) {
      return 0;
    }
  }
  return 1;
}

/* The TLS 1.3 suites of the list, and whether the named suite is in it. A list
 * of TLS 1.2 suites differs from BlazeSSL's, which has no static suites and
 * no CBC suite in its default list, so it is not printed. Only for a command
 * that applied. */
static void print_ciphers(STACK_OF(SSL_CIPHER) * list, const struct cmd_case *c,
                          int rv) {
  if (!is_cipher_command(c->cmd) || rv != 2) {
    return;
  }
  int count = list == NULL ? 0 : sk_SSL_CIPHER_num(list);
  int named = 0;
  for (int i = 0; i < count; i++) {
    const char *name = SSL_CIPHER_get_name(sk_SSL_CIPHER_value(list, i));
    if (strncmp(name, "TLS_", 4) == 0) {
      printf("  cipher %s\n", name);
    }
    if (names_one_cipher(c->value) && strcmp(name, c->value) == 0) {
      named = 1;
    }
  }
  if (names_one_cipher(c->value)) {
    printf("  has %s %d\n", c->value, named);
  }
}

static void readback_ctx(SSL_CTX *ctx, const struct cmd_case *c, int rv) {
  printf("  min %ld max %ld verify %d tickets %zu\n",
         (long)SSL_CTX_get_min_proto_version(ctx),
         (long)SSL_CTX_get_max_proto_version(ctx), SSL_CTX_get_verify_mode(ctx),
         SSL_CTX_get_num_tickets(ctx));
  printf("  options %llx\n", (unsigned long long)SSL_CTX_get_options(ctx));
  print_names(SSL_CTX_get0_CA_list(ctx));
  print_ciphers(SSL_CTX_get_ciphers(ctx), c, rv);
}

static void readback_ssl(SSL *ssl, const struct cmd_case *c, int rv) {
  printf("  min %ld max %ld verify %d tickets %zu\n",
         (long)SSL_get_min_proto_version(ssl),
         (long)SSL_get_max_proto_version(ssl), SSL_get_verify_mode(ssl),
         SSL_get_num_tickets(ssl));
  printf("  options %llx\n", (unsigned long long)SSL_get_options(ssl));
  print_names(SSL_get0_CA_list(ssl));
  print_ciphers(SSL_get_ciphers(ssl), c, rv);
}

static const struct flag_set *find_flags(const char *name) {
  for (size_t i = 0; i < LEN(flag_sets); i++) {
    if (strcmp(flag_sets[i].name, name) == 0) {
      return &flag_sets[i];
    }
  }
  return NULL;
}

int main(int argc, char **argv) {
  if (argc != 3) {
    fprintf(stderr, "usage: conf_cmds <ctx|ssl|none> <flag set>\n");
    return 2;
  }
  const char *target = argv[1];
  const struct flag_set *set = find_flags(argv[2]);
  if (set == NULL) {
    fprintf(stderr, "unknown flag set %s\n", argv[2]);
    return 2;
  }
  int on_ctx = strcmp(target, "ctx") == 0;
  int on_ssl = strcmp(target, "ssl") == 0;

  SSL_CTX *ctx = SSL_CTX_new(TLS_method());
  if (ctx == NULL) {
    printf("SSL_CTX_new failed\n");
    return 1;
  }
  SSL *ssl = SSL_new(ctx);
  SSL_CONF_CTX *cctx = SSL_CONF_CTX_new();
  SSL_CONF_CTX_set_flags(cctx, set->flags);
  if (on_ctx) {
    SSL_CONF_CTX_set_ssl_ctx(cctx, ctx);
  } else if (on_ssl) {
    SSL_CONF_CTX_set_ssl(cctx, ssl);
  }
  printf("target %s flags %s\n", target, set->name);

  for (size_t i = 0; i < LEN(cases); i++) {
    const struct cmd_case *c = &cases[i];
    if (!on_ctx && !on_ssl && c->crashes_below != 0 &&
        OpenSSL_version_num() >= c->crashes_from &&
        OpenSSL_version_num() < c->crashes_below) {
      printf("case %s %s\n  not run without a context\n", c->cmd,
             c->value != NULL ? c->value : "(null)");
      continue;
    }
    if (!c->compared) {
      /* Not run: BlazeSSL cannot do it, and its state must not differ from
       * OpenSSL's. */
      printf("case %s %s\n  not compared\n", c->cmd,
             c->value != NULL ? c->value : "(null)");
      continue;
    }
    ERR_clear_error();
    int rv = SSL_CONF_cmd(cctx, c->cmd, c->value);
    printf("case %s %s\n", c->cmd, c->value != NULL ? c->value : "(null)");
    printf("  rv %d type %d\n", rv, SSL_CONF_cmd_value_type(cctx, c->cmd));
    print_errors();
    /* Finish after each case, so that the CA names and the key are applied. */
    printf("  finish %d\n", SSL_CONF_CTX_finish(cctx));
    print_errors();
    if (on_ctx) {
      readback_ctx(ctx, c, rv);
    } else if (on_ssl) {
      readback_ssl(ssl, c, rv);
    }
  }

  SSL_CONF_CTX_free(cctx);
  SSL_free(ssl);
  SSL_CTX_free(ctx);
  return 0;
}
