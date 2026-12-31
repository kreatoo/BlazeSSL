/* Capabilities which OpenSSL has and BlazeSSL's crypto engine lacks, as the
 * harness found them with `tests/engine.c capabilities`. The harness sets
 * BLAZESSL_ENGINE_GAPS, a comma-separated list, for both programs. A case that
 * needs a missing capability is skipped in both, and prints the reason, so the
 * outputs still match. See tests/common/mod.rs. The default build has no gaps.
 */
#ifndef TESTS_ENGINE_GAPS_H
#define TESTS_ENGINE_GAPS_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static inline int engine_lacks(const char *capability) {
  const char *gaps = getenv("BLAZESSL_ENGINE_GAPS");
  size_t n = strlen(capability);
  for (const char *p = gaps;
       gaps != NULL && (p = strstr(p, capability)) != NULL; p += n) {
    if ((p == gaps || p[-1] == ',') && (p[n] == '\0' || p[n] == ',')) {
      printf("skipped: the crypto engine lacks %s, which OpenSSL has\n",
             capability);
      return 1;
    }
  }
  return 0;
}

#endif
