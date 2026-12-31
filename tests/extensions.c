/**
 * SSL_extension_supported: the extension types that OpenSSL handles itself. The
 * output must be the same with OpenSSL's libssl and with ours.
 */

#include <stdio.h>

#include <openssl/ssl.h>

int main(void) {
  int count = 0;
  for (unsigned int type = 0; type <= 0xffff; type++) {
    if (SSL_extension_supported(type)) {
      printf("%u ", type);
      count++;
    }
  }
  printf("\ncount %d\n", count);
  /* Types above 16 bits are not extensions, and are not handled. */
  printf("%d %d\n", SSL_extension_supported(0x10000),
         SSL_extension_supported(0xffffffffu));
  return 0;
}
