#include "rmc/relocation_mapping_check_c.h"

#include <stdio.h>

int main(int argc, char** argv) {
  if (argc != 2) {
    fprintf(stderr, "usage: %s ELF\n", argv[0]);
    return 64;
  }

  rmc_options options;
  rmc_options_init(&options);
  rmc_result result;
  const int status = rmc_validate_file(argv[1], &options, &result);

  printf("c-api: status=%s reason=%s sections=%llu relocations=%llu "
              "scratch=%llu/%llu message=%s\n",
              rmc_status_name(status), rmc_reason_name(result.reason),
              (unsigned long long)result.section_count,
              (unsigned long long)result.relocation_count,
              (unsigned long long)result.scratch_reserved,
              (unsigned long long)result.scratch_limit, result.message);

  if (status != RMC_VALID) {
    return 1;
  }
  if (result.issue_count > RMC_MAX_ISSUES) {
    return 2;
  }
  return 0;
}
