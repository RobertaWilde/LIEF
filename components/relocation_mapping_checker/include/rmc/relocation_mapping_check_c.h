#ifndef RMC_RELOCATION_MAPPING_CHECK_C_H
#define RMC_RELOCATION_MAPPING_CHECK_C_H

#include <stddef.h>
#include <stdint.h>

#if defined(_WIN32) && defined(RMC_SHARED)
#define RMC_API __declspec(dllexport)
#elif defined(_WIN32)
#define RMC_API __declspec(dllimport)
#elif defined(RMC_SHARED)
#define RMC_API __attribute__((visibility("default")))
#else
#define RMC_API
#endif

#ifdef __cplusplus
extern "C" {
#endif

#define RMC_ABI_VERSION 1u
#define RMC_DEFAULT_SCRATCH_LIMIT (4ull * 1024ull * 1024ull)
#define RMC_HARD_SCRATCH_LIMIT (64ull * 1024ull * 1024ull)
#define RMC_MAX_ISSUES 8u

#define RMC_FLAG_CHECK_OVERLAPS 0x1u
#define RMC_FLAG_CHECK_SEGMENTS 0x2u
#define RMC_DEFAULT_FLAGS (RMC_FLAG_CHECK_OVERLAPS | RMC_FLAG_CHECK_SEGMENTS)

typedef enum rmc_status {
  RMC_VALID = 0,
  RMC_INVALID = 1,
  RMC_UNSUPPORTED = 2,
  RMC_LIMIT_EXCEEDED = 3,
  RMC_IO_ERROR = 4,
  RMC_INVALID_ARGUMENT = 5,
  RMC_INTERNAL_ERROR = 6
} rmc_status;

typedef enum rmc_reason {
  RMC_REASON_OK = 0,
  RMC_REASON_NOT_ELF = 1,
  RMC_REASON_TRUNCATED = 2,
  RMC_REASON_UNSUPPORTED_ELF = 3,
  RMC_REASON_BAD_ELF_HEADER = 4,
  RMC_REASON_NO_SECTION_TABLE = 5,
  RMC_REASON_SECTION_TABLE_TRUNCATED = 6,
  RMC_REASON_SECTION_ENTRY_SIZE = 7,
  RMC_REASON_TOO_MANY_SECTIONS = 8,
  RMC_REASON_SCRATCH_LIMIT = 9,
  RMC_REASON_BAD_SECTION_ALIGNMENT = 10,
  RMC_REASON_SECTION_RANGE_OVERFLOW = 11,
  RMC_REASON_SECTION_OUT_OF_FILE = 12,
  RMC_REASON_SECTION_ADDRESS_OVERFLOW = 13,
  RMC_REASON_SECTION_OVERLAP = 14,
  RMC_REASON_INVALID_SECTION_INDEX = 15,
  RMC_REASON_PROGRAM_HEADER_TABLE_TRUNCATED = 16,
  RMC_REASON_PROGRAM_HEADER_ENTRY_SIZE = 17,
  RMC_REASON_SEGMENT_OUT_OF_FILE = 18,
  RMC_REASON_SEGMENT_RANGE_OVERFLOW = 19,
  RMC_REASON_SEGMENT_MAPPING_MISMATCH = 20,
  RMC_REASON_RELOCATION_TABLE_TRUNCATED = 21,
  RMC_REASON_RELOCATION_ENTRY_SIZE = 22,
  RMC_REASON_INVALID_SYMBOL_TABLE = 23,
  RMC_REASON_RELOCATION_SYMBOL_OUT_OF_RANGE = 24,
  RMC_REASON_RELOCATION_TARGET_INDEX = 25,
  RMC_REASON_RELOCATION_OUT_OF_RANGE = 26,
  RMC_REASON_INVALID_OPTIONS = 27,
  RMC_REASON_IO = 28,
  RMC_REASON_INTERNAL = 29
} rmc_reason;

typedef struct rmc_options {
  uint32_t abi_size;
  uint32_t abi_version;
  uint64_t max_scratch_bytes;
  uint32_t max_issues;
  uint32_t flags;
} rmc_options;

typedef struct rmc_issue {
  uint32_t reason;
  uint32_t section;
  uint32_t target_section;
  uint32_t relocation;
  uint64_t location;
  uint64_t detail;
} rmc_issue;

typedef struct rmc_result {
  int32_t status;
  uint32_t reason;
  uint64_t file_size;
  uint64_t section_count;
  uint64_t program_header_count;
  uint64_t relocation_count;
  uint64_t scratch_limit;
  uint64_t scratch_reserved;
  uint32_t issue_count;
  uint32_t reserved;
  rmc_issue issues[RMC_MAX_ISSUES];
  char message[256];
} rmc_result;

RMC_API void rmc_options_init(rmc_options* options);
RMC_API void rmc_result_init(rmc_result* result);
RMC_API int rmc_validate_file(const char* path, const rmc_options* options,
                             rmc_result* result);
RMC_API int rmc_validate_memory(const void* data, uint64_t size,
                                const rmc_options* options, rmc_result* result);
RMC_API const char* rmc_status_name(int status);
RMC_API const char* rmc_reason_name(uint32_t reason);

#ifdef __cplusplus
}
#endif

#endif
