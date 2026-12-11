#ifndef RMC_RELOCATION_MAPPING_CHECKER_HPP
#define RMC_RELOCATION_MAPPING_CHECKER_HPP

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>

namespace rmc {

inline constexpr uint32_t kAbiVersion = 1;
inline constexpr uint64_t kDefaultScratchLimit = 4ull * 1024 * 1024;
inline constexpr uint64_t kHardScratchLimit = 64ull * 1024 * 1024;
inline constexpr uint32_t kMaxReportedIssues = 32;

enum class Status : int {
  Valid = 0,
  Invalid = 1,
  Unsupported = 2,
  LimitExceeded = 3,
  IoError = 4,
  InvalidArgument = 5,
  InternalError = 6,
};

enum class Reason : uint32_t {
  Ok = 0,
  NotElf,
  Truncated,
  UnsupportedElf,
  BadElfHeader,
  NoSectionTable,
  SectionTableTruncated,
  SectionEntrySize,
  TooManySections,
  ScratchLimit,
  BadSectionAlignment,
  SectionRangeOverflow,
  SectionOutOfFile,
  SectionAddressOverflow,
  SectionOverlap,
  InvalidSectionIndex,
  ProgramHeaderTableTruncated,
  ProgramHeaderEntrySize,
  SegmentOutOfFile,
  SegmentRangeOverflow,
  SegmentMappingMismatch,
  RelocationTableTruncated,
  RelocationEntrySize,
  InvalidSymbolTable,
  RelocationSymbolOutOfRange,
  RelocationTargetIndex,
  RelocationOutOfRange,
  InvalidOptions,
  Io,
  Internal,
};

struct Issue {
  Reason reason = Reason::Ok;
  uint64_t location = 0;
  uint32_t section = UINT32_MAX;
  uint32_t target_section = UINT32_MAX;
  uint32_t relocation = UINT32_MAX;
  uint64_t detail = 0;
};

struct Options {
  uint64_t max_scratch_bytes = kDefaultScratchLimit;
  uint32_t max_issues = kMaxReportedIssues;
  bool check_overlaps = true;
  bool check_segments = true;
};

struct Result {
  Status status = Status::InternalError;
  Reason reason = Reason::Internal;
  uint64_t file_size = 0;
  uint64_t section_count = 0;
  uint64_t program_header_count = 0;
  uint64_t relocation_count = 0;
  uint64_t scratch_limit = 0;
  uint64_t scratch_reserved = 0;
  uint32_t issue_count = 0;
  std::array<Issue, kMaxReportedIssues> issues{};

  bool valid() const { return status == Status::Valid; }
};

class ByteSource {
public:
  virtual ~ByteSource() = default;
  virtual uint64_t size() const = 0;
  virtual bool read_exact(uint64_t offset, void* destination, size_t bytes) const = 0;
};

class MemorySource final : public ByteSource {
public:
  MemorySource(const void* data, size_t size) : data_(static_cast<const uint8_t*>(data)), size_(size) {}

  uint64_t size() const override { return static_cast<uint64_t>(size_); }
  bool read_exact(uint64_t offset, void* destination, size_t bytes) const override;

private:
  const uint8_t* data_;
  size_t size_;
};

Result validate(const ByteSource& source, const Options& options = {});
Result validate_memory(const void* data, size_t size, const Options& options = {});
Result validate_file(const char* path, const Options& options = {});

const char* to_string(Status status);
const char* to_string(Reason reason);
std::string describe(const Result& result);

}  // namespace rmc

#endif
