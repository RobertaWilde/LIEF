#include "rmc/relocation_mapping_check_c.h"

#include "rmc/relocation_mapping_checker.hpp"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <string>

namespace {

rmc::Options convert_options(const rmc_options* options) {
  rmc::Options converted;
  if (options == nullptr) {
    return converted;
  }
  converted.max_scratch_bytes = options->max_scratch_bytes;
  converted.max_issues = options->max_issues == 0
      ? RMC_MAX_ISSUES
      : std::min<uint32_t>(options->max_issues, RMC_MAX_ISSUES);
  converted.check_overlaps = (options->flags & RMC_FLAG_CHECK_OVERLAPS) != 0;
  converted.check_segments = (options->flags & RMC_FLAG_CHECK_SEGMENTS) != 0;
  return converted;
}

void copy_result(const rmc::Result& source, rmc_result* destination) {
  rmc_result_init(destination);
  destination->status = static_cast<int32_t>(source.status);
  destination->reason = static_cast<uint32_t>(source.reason);
  destination->file_size = source.file_size;
  destination->section_count = source.section_count;
  destination->program_header_count = source.program_header_count;
  destination->relocation_count = source.relocation_count;
  destination->scratch_limit = source.scratch_limit;
  destination->scratch_reserved = source.scratch_reserved;
  destination->issue_count = static_cast<uint32_t>(
      std::min<uint64_t>(source.issue_count, RMC_MAX_ISSUES));

  const uint32_t copied_issues = static_cast<uint32_t>(
      std::min<uint64_t>(source.issue_count, RMC_MAX_ISSUES));
  for (uint32_t index = 0; index < copied_issues; ++index) {
    const rmc::Issue& issue = source.issues[index];
    destination->issues[index].reason = static_cast<uint32_t>(issue.reason);
    destination->issues[index].section = issue.section;
    destination->issues[index].target_section = issue.target_section;
    destination->issues[index].relocation = issue.relocation;
    destination->issues[index].location = issue.location;
    destination->issues[index].detail = issue.detail;
  }

  const std::string message = rmc::describe(source);
  std::snprintf(destination->message, sizeof(destination->message), "%s",
                 message.c_str());
}

}  // namespace

void rmc_options_init(rmc_options* options) {
  if (options == nullptr) {
    return;
  }
  std::memset(options, 0, sizeof(*options));
  options->abi_size = static_cast<uint32_t>(sizeof(rmc_options));
  options->abi_version = RMC_ABI_VERSION;
  options->max_scratch_bytes = RMC_DEFAULT_SCRATCH_LIMIT;
  options->max_issues = RMC_MAX_ISSUES;
  options->flags = RMC_DEFAULT_FLAGS;
}

void rmc_result_init(rmc_result* result) {
  if (result != nullptr) {
    std::memset(result, 0, sizeof(*result));
  }
}

int rmc_validate_file(const char* path, const rmc_options* options,
                      rmc_result* result) {
  if (result == nullptr) {
    return RMC_INVALID_ARGUMENT;
  }
  rmc_result_init(result);
  if (options != nullptr &&
      (options->abi_size != sizeof(rmc_options) ||
       options->abi_version != RMC_ABI_VERSION)) {
    result->status = RMC_INVALID_ARGUMENT;
    result->reason = RMC_REASON_INVALID_OPTIONS;
    std::snprintf(result->message, sizeof(result->message),
                  "unsupported rmc_options ABI");
    return result->status;
  }

  const rmc::Result cpp_result = rmc::validate_file(path, convert_options(options));
  copy_result(cpp_result, result);
  return result->status;
}

int rmc_validate_memory(const void* data, uint64_t size,
                        const rmc_options* options, rmc_result* result) {
  if (result == nullptr) {
    return RMC_INVALID_ARGUMENT;
  }
  rmc_result_init(result);
  if (options != nullptr &&
      (options->abi_size != sizeof(rmc_options) ||
       options->abi_version != RMC_ABI_VERSION)) {
    result->status = RMC_INVALID_ARGUMENT;
    result->reason = RMC_REASON_INVALID_OPTIONS;
    std::snprintf(result->message, sizeof(result->message),
                  "unsupported rmc_options ABI");
    return result->status;
  }

  const rmc::Result cpp_result =
      rmc::validate_memory(data, static_cast<size_t>(size), convert_options(options));
  copy_result(cpp_result, result);
  return result->status;
}

const char* rmc_status_name(int status) {
  return rmc::to_string(static_cast<rmc::Status>(status));
}

const char* rmc_reason_name(uint32_t reason) {
  return rmc::to_string(static_cast<rmc::Reason>(reason));
}
