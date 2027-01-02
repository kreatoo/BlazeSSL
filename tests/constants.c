/**
 * Exercises openssl functions like `SSL_alert_desc_string_long`
 */

#include <stdio.h>
#include <stdlib.h>

#include <openssl/crypto.h>
#include <openssl/obj_mac.h>
#include <openssl/ssl.h>

#include "engine_gaps.h"

static void print_name(SSL *ssl, int nid) {
  const char *group_name = SSL_group_to_name(ssl, nid);
  if (group_name)
    printf("%d: '%s'\n", nid, group_name);
  else
    printf("Unknown: %d\n", nid);
}

void print_group_to_name() {
  // secp{256, 384}r1, x25519, and secp521r1 when the engine has it
  int supported_nids[] = {NID_X9_62_prime256v1, NID_secp384r1, NID_X25519};
  SSL_CTX *ctx = SSL_CTX_new(TLS_method());
  if (!ctx) {
    printf("Failed allocating SSL context\n");
    return;
  }
  SSL *ssl_inst = SSL_new(ctx);
  if (!ssl_inst) {
    SSL_CTX_free(ctx);
    printf("Failed allocating SSL struct\n");
    return;
  }

  for (size_t i = 0; i < sizeof(supported_nids) / sizeof(int); i += 1) {
    print_name(ssl_inst, supported_nids[i]);
  }
  if (!engine_lacks("p-521")) {
    print_name(ssl_inst, NID_secp521r1);
  }
  // The hybrid group has no NID. Its code point is its NID, as
  // TLSEXT_nid_unknown plus the code point, and OpenSSL 3.5 and later name it.
  if (OpenSSL_version_num() >= 0x30500000L &&
      !engine_lacks("secp384r1mlkem1024")) {
    print_name(ssl_inst, TLSEXT_nid_unknown | 0x11ed);
  }

  SSL_free(ssl_inst);
  SSL_CTX_free(ctx);
}

void print_alert_desc_string() {
  for (int i = -1; i < 260; i++) {
    if (i == 10) {
      printf("%d: <OpenSSL 3.0 and 3.5 differ here>\n", i);
      continue;
    }
    printf("%d: '%s' '%s'\n", i, SSL_alert_desc_string(i),
           SSL_alert_desc_string_long(i));
  }
}

int main(void) {
  print_alert_desc_string();
  print_group_to_name();
  return 0;
}
