#include "rmc/relocation_mapping_checker.hpp"

#include <algorithm>
#include <cstring>
#include <fstream>
#include <new>
#include <string>
#include <vector>

#if defined(__unix__) || defined(__APPLE__)
#include <cerrno>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace rmc {

namespace {

constexpr uint32_t SHT_PROGBITS = 1;
constexpr uint32_t SHT_SYMTAB = 2;
constexpr uint32_t SHT_STRTAB = 3;
constexpr uint32_t SHT_RELA = 4;
constexpr uint32_t SHT_NOBITS = 8;
constexpr uint32_t SHT_REL = 9;
constexpr uint32_t SHT_DYNSYM = 11;
constexpr uint32_t SHT_DYNAMIC = 6;

constexpr uint64_t SHF_WRITE = 0x1;
constexpr uint64_t SHF_ALLOC = 0x2;
constexpr uint64_t SHF_EXECINSTR = 0x4;
constexpr uint64_t SHF_TLS = 0x400;

constexpr uint16_t ET_REL = 1;
constexpr uint16_t ET_EXEC = 2;
constexpr uint16_t ET_DYN = 3;

constexpr uint16_t EM_386 = 3;
constexpr uint16_t EM_ARM = 40;
constexpr uint16_t EM_MIPS = 8;
constexpr uint16_t EM_X86_64 = 62;
constexpr uint16_t EM_AARCH64 = 183;
constexpr uint16_t EM_RISCV = 243;

constexpr uint32_t SHN_UNDEF = 0;
constexpr uint32_t SHN_XINDEX = 0xffff;
constexpr uint32_t PN_XNUM = 0xffff;

constexpr uint32_t PT_LOAD = 1;
constexpr uint32_t PT_DYNAMIC = 2;

constexpr size_t kRelocationBatchCapacity = 64 * 1024;

struct ElfHeader {
  bool is_64 = true;
  bool big_endian = false;
  uint16_t type = 0;
  uint16_t machine = 0;
  uint32_t version = 0;
  uint64_t entry = 0;
  uint64_t program_offset = 0;
  uint64_t section_offset = 0;
  uint32_t flags = 0;
  uint16_t ehdr_size = 0;
  uint16_t phentsize = 0;
  uint16_t phnum = 0;
  uint16_t shentsize = 0;
  uint16_t shnum = 0;
  uint16_t shstrndx = 0;
};

struct SectionInfo {
  uint64_t flags = 0;
  uint64_t address = 0;
  uint64_t offset = 0;
  uint64_t size = 0;
  uint64_t alignment = 0;
  uint64_t entry_size = 0;
  uint32_t name = 0;
  uint32_t type = 0;
  uint32_t link = 0;
  uint32_t info = 0;
};

struct SegmentInfo {
  uint64_t offset = 0;
  uint64_t virtual_address = 0;
  uint64_t physical_address = 0;
  uint64_t file_size = 0;
  uint64_t memory_size = 0;
  uint64_t alignment = 0;
  uint32_t type = 0;
  uint32_t flags = 0;
};

class ScratchBudget {
public:
  explicit ScratchBudget(uint64_t limit) : limit_(limit) {}

  bool reserve(uint64_t bytes) {
    if (bytes > limit_ || used_ > limit_ - bytes) {
      return false;
    }
    used_ += bytes;
    return true;
  }

  uint64_t used() const { return used_; }
  uint64_t limit() const { return limit_; }

private:
  uint64_t limit_;
  uint64_t used_ = 0;
};

bool is_power_of_two(uint64_t value) {
  return value != 0 && (value & (value - 1)) == 0;
}

bool checked_add(uint64_t left, uint64_t right, uint64_t* result) {
#if defined(__GNUC__) || defined(__clang__)
  return !__builtin_add_overflow(left, right, result);
#else
  if (right > UINT64_MAX - left) {
    return false;
  }
  *result = left + right;
  return true;
#endif
}

bool checked_mul(uint64_t left, uint64_t right, uint64_t* result) {
#if defined(__GNUC__) || defined(__clang__)
  return !__builtin_mul_overflow(left, right, result);
#else
  if (left != 0 && right > UINT64_MAX / left) {
    return false;
  }
  *result = left * right;
  return true;
#endif
}

bool range_is_within(uint64_t offset, uint64_t size, uint64_t limit) {
  uint64_t end = 0;
  return checked_add(offset, size, &end) && end <= limit;
}

uint16_t read_u16(const uint8_t* bytes, bool big_endian) {
  if (big_endian) {
    return static_cast<uint16_t>((static_cast<uint16_t>(bytes[0]) << 8) | bytes[1]);
  }
  return static_cast<uint16_t>(bytes[0] | (static_cast<uint16_t>(bytes[1]) << 8));
}

uint32_t read_u32(const uint8_t* bytes, bool big_endian) {
  if (big_endian) {
    return (static_cast<uint32_t>(bytes[0]) << 24) |
           (static_cast<uint32_t>(bytes[1]) << 16) |
           (static_cast<uint32_t>(bytes[2]) << 8) |
           static_cast<uint32_t>(bytes[3]);
  }
  return static_cast<uint32_t>(bytes[0]) |
         (static_cast<uint32_t>(bytes[1]) << 8) |
         (static_cast<uint32_t>(bytes[2]) << 16) |
         (static_cast<uint32_t>(bytes[3]) << 24);
}

uint64_t read_u64(const uint8_t* bytes, bool big_endian) {
  uint64_t value = 0;
  if (big_endian) {
    for (size_t index = 0; index < 8; ++index) {
      value = (value << 8) | bytes[index];
    }
  } else {
    for (size_t index = 0; index < 8; ++index) {
      value |= static_cast<uint64_t>(bytes[index]) << (8 * index);
    }
  }
  return value;
}

SectionInfo decode_section_header(const uint8_t* raw, bool is_64, bool big_endian) {
  SectionInfo section;
  section.name = read_u32(raw + 0, big_endian);
  section.type = read_u32(raw + 4, big_endian);

  if (is_64) {
    section.flags = read_u64(raw + 8, big_endian);
    section.address = read_u64(raw + 16, big_endian);
    section.offset = read_u64(raw + 24, big_endian);
    section.size = read_u64(raw + 32, big_endian);
    section.link = read_u32(raw + 40, big_endian);
    section.info = read_u32(raw + 44, big_endian);
    section.alignment = read_u64(raw + 48, big_endian);
    section.entry_size = read_u64(raw + 56, big_endian);
  } else {
    section.flags = read_u32(raw + 8, big_endian);
    section.address = read_u32(raw + 12, big_endian);
    section.offset = read_u32(raw + 16, big_endian);
    section.size = read_u32(raw + 20, big_endian);
    section.link = read_u32(raw + 24, big_endian);
    section.info = read_u32(raw + 28, big_endian);
    section.alignment = read_u32(raw + 32, big_endian);
    section.entry_size = read_u32(raw + 36, big_endian);
  }
  return section;
}

SegmentInfo decode_program_header(const uint8_t* raw, bool is_64, bool big_endian) {
  SegmentInfo segment;
  segment.type = read_u32(raw + 0, big_endian);

  if (is_64) {
    segment.flags = read_u32(raw + 4, big_endian);
    segment.offset = read_u64(raw + 8, big_endian);
    segment.virtual_address = read_u64(raw + 16, big_endian);
    segment.physical_address = read_u64(raw + 24, big_endian);
    segment.file_size = read_u64(raw + 32, big_endian);
    segment.memory_size = read_u64(raw + 40, big_endian);
    segment.alignment = read_u64(raw + 48, big_endian);
  } else {
    segment.offset = read_u32(raw + 4, big_endian);
    segment.virtual_address = read_u32(raw + 8, big_endian);
    segment.physical_address = read_u32(raw + 12, big_endian);
    segment.file_size = read_u32(raw + 16, big_endian);
    segment.memory_size = read_u32(raw + 20, big_endian);
    segment.flags = read_u32(raw + 24, big_endian);
    segment.alignment = read_u32(raw + 28, big_endian);
  }
  return segment;
}

uint32_t relocation_patch_width(uint16_t machine, uint32_t type, bool is_64) {
  if (type == 0) {
    return 0;
  }

  switch (machine) {
    case EM_X86_64:
      switch (type) {
        case 2: case 3: case 4: case 9: case 10: case 11:
          return 4;
        case 12: case 13:
          return 2;
        case 14: case 15:
          return 1;
        default:
          return 8;
      }
    case EM_386:
      if (type == 20 || type == 21) {
        return 2;
      }
      if (type == 22 || type == 23) {
        return 1;
      }
      return 4;
    case EM_AARCH64:
      switch (type) {
        case 258: case 261: case 282: case 283:
          return 4;
        case 259: case 262:
          return 2;
        default:
          return 8;
      }
    case EM_RISCV:
      if (type == 1) {
        return 4;
      }
      return is_64 ? 8 : 4;
    default:
      return is_64 ? 8 : 4;
  }
}

uint64_t normalized_scratch_limit(uint64_t requested) {
  if (requested == 0) {
    return kDefaultScratchLimit;
  }
  return std::min(requested, kHardScratchLimit);
}

Result reject(Result result, Status status, Reason reason, const Issue& issue,
              uint32_t issue_capacity, uint64_t scratch_used) {
  result.status = status;
  result.reason = reason;
  result.issue_count = 1;
  if (issue_capacity != 0) {
    result.issues[0] = issue;
  }
  result.scratch_reserved = scratch_used;
  return result;
}

Issue make_issue(Reason reason, uint64_t location = 0, uint32_t section = UINT32_MAX,
                 uint32_t target_section = UINT32_MAX, uint32_t relocation = UINT32_MAX,
                 uint64_t detail = 0) {
  Issue issue;
  issue.reason = reason;
  issue.location = location;
  issue.section = section;
  issue.target_section = target_section;
  issue.relocation = relocation;
  issue.detail = detail;
  return issue;
}

bool address_range_covered(uint64_t address, uint32_t width,
                           const std::vector<SegmentInfo>& segments,
                           const std::vector<SectionInfo>& sections) {
  uint64_t patch_end = 0;
  if (!checked_add(address, width, &patch_end)) {
    return false;
  }

  auto contains = [&](uint64_t base, uint64_t size) {
    uint64_t range_end = 0;
    return checked_add(base, size, &range_end) &&
           address >= base && patch_end <= range_end;
  };

  for (const SegmentInfo& segment : segments) {
    if (segment.type == PT_LOAD && contains(segment.virtual_address, segment.memory_size)) {
      return true;
    }
  }

  if (!segments.empty()) {
    return false;
  }

  for (const SectionInfo& section : sections) {
    if ((section.flags & SHF_ALLOC) != 0 && section.size != 0 &&
        contains(section.address, section.size)) {
      return true;
    }
  }
  return false;
}

Result validate_impl(const ByteSource& source, const Options& options) {
  Result result;
  result.scratch_limit = normalized_scratch_limit(options.max_scratch_bytes);
  const uint32_t issue_capacity = std::min(options.max_issues, kMaxReportedIssues);
  ScratchBudget budget(result.scratch_limit);
  const uint64_t file_size = source.size();
  result.file_size = file_size;

  uint8_t magic[4] = {};
  if (!source.read_exact(0, magic, sizeof(magic))) {
    return reject(std::move(result), Status::Invalid, Reason::Truncated,
                  make_issue(Reason::Truncated, 0), issue_capacity, budget.used());
  }
  if (std::memcmp(magic, "\x7f" "ELF", 4) != 0) {
    return reject(std::move(result), Status::Invalid, Reason::NotElf,
                  make_issue(Reason::NotElf, 0), issue_capacity, budget.used());
  }

  uint8_t identity[16] = {};
  if (!source.read_exact(0, identity, sizeof(identity))) {
    return reject(std::move(result), Status::Invalid, Reason::Truncated,
                  make_issue(Reason::Truncated, 0), issue_capacity, budget.used());
  }

  if (identity[4] != 1 && identity[4] != 2) {
    return reject(std::move(result), Status::Unsupported, Reason::UnsupportedElf,
                  make_issue(Reason::UnsupportedElf, 4, 0, UINT32_MAX, UINT32_MAX, identity[4]),
                  issue_capacity, budget.used());
  }
  if (identity[5] != 1 && identity[5] != 2) {
    return reject(std::move(result), Status::Unsupported, Reason::UnsupportedElf,
                  make_issue(Reason::UnsupportedElf, 5, 0, UINT32_MAX, UINT32_MAX, identity[5]),
                  issue_capacity, budget.used());
  }
  if (identity[6] != 1) {
    return reject(std::move(result), Status::Invalid, Reason::BadElfHeader,
                  make_issue(Reason::BadElfHeader, 6), issue_capacity, budget.used());
  }

  ElfHeader header;
  header.is_64 = identity[4] == 2;
  header.big_endian = identity[5] == 2;
  const uint16_t expected_ehdr_size = header.is_64 ? 64 : 52;
  const uint16_t expected_shdr_size = header.is_64 ? 64 : 40;
  const uint16_t expected_phdr_size = header.is_64 ? 56 : 32;

  uint8_t ehdr[64] = {};
  if (!source.read_exact(0, ehdr, expected_ehdr_size)) {
    return reject(std::move(result), Status::Invalid, Reason::Truncated,
                  make_issue(Reason::Truncated, 0, 0, UINT32_MAX, UINT32_MAX, expected_ehdr_size),
                  issue_capacity, budget.used());
  }

  header.type = read_u16(ehdr + 16, header.big_endian);
  header.machine = read_u16(ehdr + 18, header.big_endian);
  header.version = read_u32(ehdr + 20, header.big_endian);
  header.ehdr_size = read_u16(ehdr + (header.is_64 ? 52 : 40), header.big_endian);
  header.phentsize = read_u16(ehdr + (header.is_64 ? 54 : 42), header.big_endian);
  header.phnum = read_u16(ehdr + (header.is_64 ? 56 : 44), header.big_endian);
  header.shentsize = read_u16(ehdr + (header.is_64 ? 58 : 46), header.big_endian);
  header.shnum = read_u16(ehdr + (header.is_64 ? 60 : 48), header.big_endian);
  header.shstrndx = read_u16(ehdr + (header.is_64 ? 62 : 50), header.big_endian);

  if (header.is_64) {
    header.entry = read_u64(ehdr + 24, header.big_endian);
    header.program_offset = read_u64(ehdr + 32, header.big_endian);
    header.section_offset = read_u64(ehdr + 40, header.big_endian);
    header.flags = read_u32(ehdr + 48, header.big_endian);
  } else {
    header.entry = read_u32(ehdr + 24, header.big_endian);
    header.program_offset = read_u32(ehdr + 28, header.big_endian);
    header.section_offset = read_u32(ehdr + 32, header.big_endian);
    header.flags = read_u32(ehdr + 36, header.big_endian);
  }

  if (header.version != 1 || header.ehdr_size != expected_ehdr_size) {
    return reject(std::move(result), Status::Invalid, Reason::BadElfHeader,
                  make_issue(Reason::BadElfHeader, 0, 0, UINT32_MAX, UINT32_MAX,
                             static_cast<uint64_t>(header.ehdr_size) << 32 | header.version),
                  issue_capacity, budget.used());
  }

  if (header.section_offset == 0) {
    return reject(std::move(result), Status::Unsupported, Reason::NoSectionTable,
                  make_issue(Reason::NoSectionTable, 0), issue_capacity, budget.used());
  }
  if (header.shentsize != expected_shdr_size) {
    return reject(std::move(result), Status::Invalid, Reason::SectionEntrySize,
                  make_issue(Reason::SectionEntrySize, header.section_offset, 0,
                             UINT32_MAX, UINT32_MAX, header.shentsize),
                  issue_capacity, budget.used());
  }

  uint64_t section_count = header.shnum;
  if (section_count == 0) {
    uint8_t first_section[64] = {};
    if (!source.read_exact(header.section_offset, first_section, expected_shdr_size)) {
      return reject(std::move(result), Status::Invalid, Reason::SectionTableTruncated,
                    make_issue(Reason::SectionTableTruncated, header.section_offset),
                    issue_capacity, budget.used());
    }
    const SectionInfo first = decode_section_header(first_section, header.is_64,
                                                   header.big_endian);
    section_count = first.size;
    if (section_count == 0) {
      return reject(std::move(result), Status::Unsupported, Reason::NoSectionTable,
                    make_issue(Reason::NoSectionTable, header.section_offset),
                    issue_capacity, budget.used());
    }
  }

  uint64_t section_table_bytes = 0;
  uint64_t section_table_end = 0;
  if (!checked_mul(section_count, expected_shdr_size, &section_table_bytes) ||
      !checked_add(header.section_offset, section_table_bytes, &section_table_end) ||
      section_table_end > file_size) {
    return reject(std::move(result), Status::Invalid, Reason::SectionTableTruncated,
                  make_issue(Reason::SectionTableTruncated, header.section_offset, 0,
                             UINT32_MAX, UINT32_MAX, section_table_end),
                  issue_capacity, budget.used());
  }

  uint64_t section_array_bytes = 0;
  uint64_t order_array_bytes = 0;
  if (!checked_mul(section_count, sizeof(SectionInfo), &section_array_bytes) ||
      !checked_mul(section_count, sizeof(uint32_t), &order_array_bytes) ||
      !budget.reserve(section_array_bytes) || !budget.reserve(order_array_bytes)) {
    return reject(std::move(result), Status::LimitExceeded, Reason::ScratchLimit,
                  make_issue(Reason::ScratchLimit, 0, static_cast<uint32_t>(section_count),
                             UINT32_MAX, UINT32_MAX, budget.limit()),
                  issue_capacity, budget.used());
  }

  std::vector<SectionInfo> sections(static_cast<size_t>(section_count));
  std::vector<uint32_t> order(static_cast<size_t>(section_count));
  for (uint32_t index = 0; index < section_count; ++index) {
    order[index] = index;
  }
  result.section_count = section_count;

  for (uint64_t index = 0; index < section_count; ++index) {
    uint8_t raw_section[64] = {};
    const uint64_t header_offset = header.section_offset + index * expected_shdr_size;
    if (!source.read_exact(header_offset, raw_section, expected_shdr_size)) {
      return reject(std::move(result), Status::Invalid, Reason::SectionTableTruncated,
                    make_issue(Reason::SectionTableTruncated, header_offset,
                               static_cast<uint32_t>(index)),
                    issue_capacity, budget.used());
    }
    sections[static_cast<size_t>(index)] = decode_section_header(
        raw_section, header.is_64, header.big_endian);
  }

  uint32_t section_name_index = header.shstrndx;
  if (section_name_index == SHN_XINDEX) {
    section_name_index = sections[0].link;
  }
  if (section_name_index != SHN_UNDEF && section_name_index >= section_count) {
    return reject(std::move(result), Status::Invalid, Reason::InvalidSectionIndex,
                  make_issue(Reason::InvalidSectionIndex, 62, section_name_index,
                             UINT32_MAX, UINT32_MAX, section_count),
                  issue_capacity, budget.used());
  }

  for (uint32_t index = 0; index < section_count; ++index) {
    const SectionInfo& section = sections[index];
    const uint64_t header_offset = header.section_offset +
                                   static_cast<uint64_t>(index) * expected_shdr_size;
    if (section.alignment != 0 && !is_power_of_two(section.alignment)) {
      return reject(std::move(result), Status::Invalid, Reason::BadSectionAlignment,
                    make_issue(Reason::BadSectionAlignment, header_offset, index,
                               UINT32_MAX, UINT32_MAX, section.alignment),
                    issue_capacity, budget.used());
    }
    if (section.alignment > 1 && section.address != 0 &&
        (section.address & (section.alignment - 1)) != 0) {
      return reject(std::move(result), Status::Invalid, Reason::BadSectionAlignment,
                    make_issue(Reason::BadSectionAlignment, header_offset +
                               (header.is_64 ? 16 : 12), index, UINT32_MAX, UINT32_MAX,
                               section.address),
                    issue_capacity, budget.used());
    }

    uint64_t address_end = 0;
    if (!checked_add(section.address, section.size, &address_end)) {
      return reject(std::move(result), Status::Invalid, Reason::SectionAddressOverflow,
                    make_issue(Reason::SectionAddressOverflow, header_offset +
                               (header.is_64 ? 16 : 12), index, UINT32_MAX, UINT32_MAX,
                               section.size),
                    issue_capacity, budget.used());
    }

    if (section.type != SHT_NOBITS) {
      if (!range_is_within(section.offset, section.size, file_size)) {
        return reject(std::move(result), Status::Invalid, Reason::SectionOutOfFile,
                      make_issue(Reason::SectionOutOfFile, section.offset, index,
                                 UINT32_MAX, UINT32_MAX, section.offset + section.size),
                      issue_capacity, budget.used());
      }
    } else if (section.offset > file_size) {
      return reject(std::move(result), Status::Invalid, Reason::SectionOutOfFile,
                    make_issue(Reason::SectionOutOfFile, section.offset, index,
                               UINT32_MAX, UINT32_MAX, file_size),
                    issue_capacity, budget.used());
    }
  }

  if (options.check_overlaps) {
    std::sort(order.begin(), order.end(), [&](uint32_t left, uint32_t right) {
      const SectionInfo& left_section = sections[left];
      const SectionInfo& right_section = sections[right];
      if (left_section.offset != right_section.offset) {
        return left_section.offset < right_section.offset;
      }
      return left_section.size < right_section.size;
    });

    uint64_t maximum_file_end = 0;
    uint32_t file_owner = UINT32_MAX;
    for (uint32_t index : order) {
      const SectionInfo& section = sections[index];
      if (section.type == SHT_NOBITS || section.size == 0) {
        continue;
      }
      const uint64_t section_end = section.offset + section.size;
      if (file_owner != UINT32_MAX && section.offset < maximum_file_end) {
        return reject(std::move(result), Status::Invalid, Reason::SectionOverlap,
                      make_issue(Reason::SectionOverlap, section.offset, file_owner, index,
                                UINT32_MAX, maximum_file_end),
                      issue_capacity, budget.used());
      }
      if (section_end > maximum_file_end) {
        maximum_file_end = section_end;
        file_owner = index;
      }
    }

    if (header.type == ET_EXEC || header.type == ET_DYN) {
      auto check_virtual_overlap = [&](bool tls_sections) -> Result {
        std::sort(order.begin(), order.end(), [&](uint32_t left, uint32_t right) {
          const SectionInfo& left_section = sections[left];
          const SectionInfo& right_section = sections[right];
          if (left_section.address != right_section.address) {
            return left_section.address < right_section.address;
          }
          return left_section.size < right_section.size;
        });

        uint64_t maximum_address_end = 0;
        uint32_t address_owner = UINT32_MAX;
        for (uint32_t index : order) {
          const SectionInfo& section = sections[index];
          const bool is_tls = (section.flags & SHF_TLS) != 0;
          if (section.size == 0 || (section.flags & SHF_ALLOC) == 0 || is_tls != tls_sections) {
            continue;
          }
          const uint64_t section_end = section.address + section.size;
          if (address_owner != UINT32_MAX && section.address < maximum_address_end) {
            return reject(Result{}, Status::Invalid, Reason::SectionOverlap,
                          make_issue(Reason::SectionOverlap, section.address, address_owner,
                                     index, UINT32_MAX, maximum_address_end),
                          issue_capacity, budget.used());
          }
          if (section_end > maximum_address_end) {
            maximum_address_end = section_end;
            address_owner = index;
          }
        }
        return Result{};
      };

      Result non_tls_overlap = check_virtual_overlap(false);
      if (non_tls_overlap.status == Status::Invalid) {
        non_tls_overlap.file_size = file_size;
        non_tls_overlap.section_count = section_count;
        non_tls_overlap.scratch_limit = result.scratch_limit;
        return non_tls_overlap;
      }
      Result tls_overlap = check_virtual_overlap(true);
      if (tls_overlap.status == Status::Invalid) {
        tls_overlap.file_size = file_size;
        tls_overlap.section_count = section_count;
        tls_overlap.scratch_limit = result.scratch_limit;
        return tls_overlap;
      }
    }
  }

  std::vector<SegmentInfo> segments;
  bool has_load_segment = false;
  const SegmentInfo* dynamic_segment = nullptr;
  const SectionInfo* dynamic_section = nullptr;

  if (options.check_segments && header.program_offset != 0) {
    if (header.phentsize != expected_phdr_size) {
      return reject(std::move(result), Status::Invalid, Reason::ProgramHeaderEntrySize,
                    make_issue(Reason::ProgramHeaderEntrySize, header.program_offset, 0,
                               UINT32_MAX, UINT32_MAX, header.phentsize),
                    issue_capacity, budget.used());
    }

    uint64_t program_count = header.phnum;
    if (header.phnum == PN_XNUM) {
      program_count = sections[0].info;
    }

    uint64_t program_table_bytes = 0;
    uint64_t program_table_end = 0;
    if (!checked_mul(program_count, expected_phdr_size, &program_table_bytes) ||
        !checked_add(header.program_offset, program_table_bytes, &program_table_end) ||
        program_table_end > file_size) {
      return reject(std::move(result), Status::Invalid, Reason::ProgramHeaderTableTruncated,
                    make_issue(Reason::ProgramHeaderTableTruncated, header.program_offset,
                               0, UINT32_MAX, UINT32_MAX, program_table_end),
                    issue_capacity, budget.used());
    }

    uint64_t segment_array_bytes = 0;
    if (!checked_mul(program_count, sizeof(SegmentInfo), &segment_array_bytes) ||
        !budget.reserve(segment_array_bytes)) {
      return reject(std::move(result), Status::LimitExceeded, Reason::ScratchLimit,
                    make_issue(Reason::ScratchLimit, header.program_offset, 0,
                               UINT32_MAX, UINT32_MAX, budget.limit()),
                    issue_capacity, budget.used());
    }

    segments.resize(static_cast<size_t>(program_count));
    result.program_header_count = program_count;

    for (uint64_t index = 0; index < program_count; ++index) {
      uint8_t raw_program[56] = {};
      const uint64_t header_offset = header.program_offset + index * expected_phdr_size;
      if (!source.read_exact(header_offset, raw_program, expected_phdr_size)) {
        return reject(std::move(result), Status::Invalid, Reason::ProgramHeaderTableTruncated,
                      make_issue(Reason::ProgramHeaderTableTruncated, header_offset, 0,
                                 static_cast<uint32_t>(index)),
                      issue_capacity, budget.used());
      }
      SegmentInfo segment = decode_program_header(raw_program, header.is_64,
                                                   header.big_endian);
      segments[static_cast<size_t>(index)] = segment;

      if (segment.file_size > segment.memory_size) {
        return reject(std::move(result), Status::Invalid, Reason::SegmentRangeOverflow,
                      make_issue(Reason::SegmentRangeOverflow, header_offset, 0,
                                 static_cast<uint32_t>(index), UINT32_MAX,
                                 segment.file_size),
                      issue_capacity, budget.used());
      }
      if (!range_is_within(segment.offset, segment.file_size, file_size)) {
        return reject(std::move(result), Status::Invalid, Reason::SegmentOutOfFile,
                      make_issue(Reason::SegmentOutOfFile, segment.offset, 0,
                                 static_cast<uint32_t>(index), UINT32_MAX,
                                 segment.offset + segment.file_size),
                      issue_capacity, budget.used());
      }
      uint64_t virtual_end = 0;
      if (!checked_add(segment.virtual_address, segment.memory_size, &virtual_end)) {
        return reject(std::move(result), Status::Invalid, Reason::SegmentRangeOverflow,
                      make_issue(Reason::SegmentRangeOverflow, header_offset +
                                 (header.is_64 ? 16 : 8), 0, static_cast<uint32_t>(index),
                                 UINT32_MAX, segment.memory_size),
                      issue_capacity, budget.used());
      }
      if (segment.alignment > 1 && !is_power_of_two(segment.alignment)) {
        return reject(std::move(result), Status::Invalid, Reason::SegmentRangeOverflow,
                      make_issue(Reason::SegmentRangeOverflow, header_offset +
                                 (header.is_64 ? 48 : 28), 0, static_cast<uint32_t>(index),
                                 UINT32_MAX, segment.alignment),
                      issue_capacity, budget.used());
      }
      if (segment.type == PT_LOAD && segment.alignment > 1 &&
          (segment.virtual_address % segment.alignment) !=
              (segment.offset % segment.alignment)) {
        return reject(std::move(result), Status::Invalid, Reason::SegmentMappingMismatch,
                      make_issue(Reason::SegmentMappingMismatch, header_offset, 0,
                                 static_cast<uint32_t>(index), UINT32_MAX,
                                 segment.virtual_address),
                      issue_capacity, budget.used());
      }
      if (segment.type == PT_LOAD) {
        has_load_segment = true;
      }
      if (segment.type == PT_DYNAMIC) {
        dynamic_segment = &segments[static_cast<size_t>(index)];
      }
    }
  }

  for (const SectionInfo& section : sections) {
    if (section.type == SHT_DYNAMIC) {
      dynamic_section = &section;
    }
  }

  if (options.check_segments && has_load_segment) {
    for (uint32_t index = 0; index < section_count; ++index) {
      const SectionInfo& section = sections[index];
      if ((section.flags & SHF_ALLOC) == 0) {
        continue;
      }

      bool mapped = false;
      for (const SegmentInfo& segment : segments) {
        if (segment.type != PT_LOAD) {
          continue;
        }
        uint64_t section_virtual_end = 0;
        uint64_t segment_virtual_end = 0;
        if (!checked_add(section.address, section.size, &section_virtual_end) ||
            !checked_add(segment.virtual_address, segment.memory_size, &segment_virtual_end)) {
          continue;
        }
        const bool virtual_contained =
            section.address >= segment.virtual_address &&
            section_virtual_end <= segment_virtual_end;
        if (!virtual_contained) {
          continue;
        }

        if (section.type == SHT_NOBITS) {
          mapped = true;
          break;
        }

        uint64_t section_file_end = 0;
        uint64_t segment_file_end = 0;
        if (!checked_add(section.offset, section.size, &section_file_end) ||
            !checked_add(segment.offset, segment.file_size, &segment_file_end)) {
          continue;
        }
        const bool file_contained =
            section.offset >= segment.offset && section_file_end <= segment_file_end;
        const bool address_delta = section.address - segment.virtual_address;
        const bool offset_delta = section.offset - segment.offset;
        if (file_contained && address_delta == offset_delta) {
          mapped = true;
          break;
        }
      }

      if (!mapped) {
        return reject(std::move(result), Status::Invalid, Reason::SegmentMappingMismatch,
                      make_issue(Reason::SegmentMappingMismatch, section.address, index,
                                 UINT32_MAX, UINT32_MAX, section.offset),
                      issue_capacity, budget.used());
      }
    }
  }

  if (dynamic_section != nullptr && dynamic_segment != nullptr) {
    if (dynamic_section->offset != dynamic_segment->offset ||
        dynamic_section->size != dynamic_segment->file_size ||
        dynamic_section->address != dynamic_segment->virtual_address) {
      return reject(std::move(result), Status::Invalid, Reason::SegmentMappingMismatch,
                    make_issue(Reason::SegmentMappingMismatch, dynamic_section->address,
                               static_cast<uint32_t>(dynamic_section - sections.data()),
                               0, UINT32_MAX, dynamic_segment->virtual_address),
                    issue_capacity, budget.used());
    }
  }

  std::vector<uint8_t> relocation_batch;
  bool batch_allocated = false;

  for (uint32_t section_index = 0; section_index < section_count; ++section_index) {
    const SectionInfo& relocation_section = sections[section_index];
    if (relocation_section.type != SHT_REL && relocation_section.type != SHT_RELA) {
      continue;
    }

    const uint64_t entry_size = header.is_64
        ? (relocation_section.type == SHT_RELA ? 24 : 16)
        : (relocation_section.type == SHT_RELA ? 12 : 8);

    if (relocation_section.entry_size != 0 && relocation_section.entry_size != entry_size) {
      return reject(std::move(result), Status::Invalid, Reason::RelocationEntrySize,
                    make_issue(Reason::RelocationEntrySize, relocation_section.offset,
                               section_index, UINT32_MAX, UINT32_MAX,
                               relocation_section.entry_size),
                    issue_capacity, budget.used());
    }
    if (relocation_section.size % entry_size != 0) {
      return reject(std::move(result), Status::Invalid, Reason::RelocationEntrySize,
                    make_issue(Reason::RelocationEntrySize, relocation_section.offset,
                               section_index, UINT32_MAX, UINT32_MAX,
                               relocation_section.size),
                    issue_capacity, budget.used());
    }
    if (relocation_section.link >= section_count) {
      return reject(std::move(result), Status::Invalid, Reason::InvalidSectionIndex,
                    make_issue(Reason::InvalidSectionIndex, relocation_section.offset,
                               section_index, relocation_section.link, UINT32_MAX),
                    issue_capacity, budget.used());
    }

    const SectionInfo& symbol_section = sections[relocation_section.link];
    const uint64_t symbol_entry_size = header.is_64 ? 24 : 16;
    uint64_t symbol_count = 0;
    if ((symbol_section.type != SHT_SYMTAB && symbol_section.type != SHT_DYNSYM) ||
        (symbol_section.entry_size != 0 && symbol_section.entry_size != symbol_entry_size) ||
        symbol_section.size % symbol_entry_size != 0) {
      return reject(std::move(result), Status::Invalid, Reason::InvalidSymbolTable,
                    make_issue(Reason::InvalidSymbolTable, symbol_section.offset,
                               section_index, relocation_section.link, UINT32_MAX,
                               symbol_section.type),
                    issue_capacity, budget.used());
    }
    symbol_count = symbol_section.size / symbol_entry_size;

    if (relocation_section.info >= section_count) {
      return reject(std::move(result), Status::Invalid, Reason::RelocationTargetIndex,
                    make_issue(Reason::RelocationTargetIndex, relocation_section.offset,
                               section_index, relocation_section.info, UINT32_MAX,
                               section_count),
                    issue_capacity, budget.used());
    }
    const SectionInfo& target_section = sections[relocation_section.info];
    if (header.type == ET_REL && relocation_section.info == SHN_UNDEF) {
      return reject(std::move(result), Status::Invalid, Reason::RelocationTargetIndex,
                    make_issue(Reason::RelocationTargetIndex, relocation_section.offset,
                               section_index, 0, UINT32_MAX),
                    issue_capacity, budget.used());
    }

    if (!batch_allocated) {
      if (!budget.reserve(kRelocationBatchCapacity)) {
        return reject(std::move(result), Status::LimitExceeded, Reason::ScratchLimit,
                      make_issue(Reason::ScratchLimit, relocation_section.offset,
                                 section_index, relocation_section.info, UINT32_MAX,
                                 budget.limit()),
                      issue_capacity, budget.used());
      }
      relocation_batch.resize(kRelocationBatchCapacity);
      batch_allocated = true;
    }

    const uint64_t relocation_count = relocation_section.size / entry_size;
    result.relocation_count += relocation_count;
    uint64_t processed = 0;

    while (processed < relocation_count) {
      const uint64_t entries_in_batch = std::min<uint64_t>(
          kRelocationBatchCapacity / entry_size, relocation_count - processed);
      const size_t batch_bytes = static_cast<size_t>(entries_in_batch * entry_size);
      const uint64_t table_position =
          relocation_section.offset + processed * entry_size;
      if (!source.read_exact(table_position, relocation_batch.data(), batch_bytes)) {
        return reject(std::move(result), Status::Invalid, Reason::RelocationTableTruncated,
                      make_issue(Reason::RelocationTableTruncated, table_position,
                                 section_index, relocation_section.info,
                                 static_cast<uint32_t>(processed)),
                      issue_capacity, budget.used());
      }

      for (uint64_t entry_index = 0; entry_index < entries_in_batch; ++entry_index) {
        const uint8_t* entry = relocation_batch.data() +
                               static_cast<size_t>(entry_index * entry_size);
        const uint64_t relocation_offset = read_u64(entry, header.big_endian) &
            (header.is_64 ? UINT64_MAX : 0xffffffffu);
        const uint64_t info = header.is_64
            ? read_u64(entry + 8, header.big_endian)
            : read_u32(entry + 4, header.big_endian);
        const uint32_t symbol_index = header.is_64
            ? static_cast<uint32_t>(info >> 32)
            : static_cast<uint32_t>(info >> 8);
        const uint32_t relocation_type = header.is_64
            ? static_cast<uint32_t>(info & 0xffffffffu)
            : static_cast<uint32_t>(info & 0xffu);
        const uint64_t entry_location = table_position + entry_index * entry_size;
        const uint32_t global_relocation_index =
            static_cast<uint32_t>(processed + entry_index);

        if (symbol_index >= symbol_count) {
          return reject(std::move(result), Status::Invalid,
                        Reason::RelocationSymbolOutOfRange,
                        make_issue(Reason::RelocationSymbolOutOfRange, entry_location,
                                   section_index, relocation_section.info,
                                   global_relocation_index, symbol_index),
                        issue_capacity, budget.used());
        }

        const uint32_t patch_width =
            relocation_patch_width(header.machine, relocation_type, header.is_64);
        bool range_valid = false;

        if (header.type == ET_REL) {
          uint64_t patch_end = 0;
          range_valid = checked_add(relocation_offset, patch_width, &patch_end) &&
                        patch_end <= target_section.size;
        } else if (relocation_section.info != SHN_UNDEF &&
                   (target_section.flags & SHF_ALLOC) != 0) {
          uint64_t patch_end = 0;
          uint64_t target_end = 0;
          range_valid =
              checked_add(relocation_offset, patch_width, &patch_end) &&
              checked_add(target_section.address, target_section.size, &target_end) &&
              relocation_offset >= target_section.address && patch_end <= target_end;
        } else {
          range_valid = address_range_covered(relocation_offset, patch_width,
                                              segments, sections);
        }

        if (!range_valid) {
          return reject(std::move(result), Status::Invalid, Reason::RelocationOutOfRange,
                        make_issue(Reason::RelocationOutOfRange, entry_location,
                                   section_index, relocation_section.info,
                                   global_relocation_index, relocation_offset),
                        issue_capacity, budget.used());
        }
      }

      processed += entries_in_batch;
    }
  }

  result.status = Status::Valid;
  result.reason = Reason::Ok;
  result.scratch_reserved = budget.used();
  return result;
}

}  // namespace

bool MemorySource::read_exact(uint64_t offset, void* destination, size_t bytes) const {
  if (bytes == 0) {
    return true;
  }
  if (offset > static_cast<uint64_t>(size_) ||
      static_cast<uint64_t>(bytes) > static_cast<uint64_t>(size_) - offset) {
    return false;
  }
  std::memcpy(destination, data_ + static_cast<size_t>(offset), bytes);
  return true;
}

Result validate(const ByteSource& source, const Options& options) {
  try {
    return validate_impl(source, options);
  } catch (const std::bad_alloc&) {
    Result result;
    result.status = Status::LimitExceeded;
    result.reason = Reason::ScratchLimit;
    result.scratch_limit = normalized_scratch_limit(options.max_scratch_bytes);
    return result;
  } catch (...) {
    Result result;
    result.status = Status::InternalError;
    result.reason = Reason::Internal;
    return result;
  }
}

Result validate_memory(const void* data, size_t size, const Options& options) {
  if (data == nullptr && size != 0) {
    Result result;
    result.status = Status::InvalidArgument;
    result.reason = Reason::InvalidOptions;
    return result;
  }
  MemorySource source(data, size);
  return validate(source, options);
}

#if defined(__unix__) || defined(__APPLE__)
class FdByteSource final : public ByteSource {
public:
  FdByteSource(int fd, uint64_t size) : fd_(fd), size_(size) {}

  uint64_t size() const override { return size_; }

  bool read_exact(uint64_t offset, void* destination, size_t bytes) const override {
    uint8_t* output = static_cast<uint8_t*>(destination);
    size_t completed = 0;
    while (completed < bytes) {
      const ssize_t read_count = ::pread(fd_, output + completed, bytes - completed,
                                         static_cast<off_t>(offset + completed));
      if (read_count < 0) {
        if (errno == EINTR) {
          continue;
        }
        return false;
      }
      if (read_count == 0) {
        return false;
      }
      completed += static_cast<size_t>(read_count);
    }
    return true;
  }

private:
  int fd_;
  uint64_t size_;
};

Result validate_file(const char* path, const Options& options) {
  if (path == nullptr) {
    Result result;
    result.status = Status::InvalidArgument;
    result.reason = Reason::InvalidOptions;
    return result;
  }

  const int fd = ::open(path, O_RDONLY | O_CLOEXEC);
  if (fd < 0) {
    Result result;
    result.status = Status::IoError;
    result.reason = Reason::Io;
    return result;
  }

  struct stat file_stat {};
  if (::fstat(fd, &file_stat) != 0 || file_stat.st_size < 0) {
    ::close(fd);
    Result result;
    result.status = Status::IoError;
    result.reason = Reason::Io;
    return result;
  }

  FdByteSource source(fd, static_cast<uint64_t>(file_stat.st_size));
  Result result = validate(source, options);
  ::close(fd);
  return result;
}
#else
Result validate_file(const char* path, const Options& options) {
  if (path == nullptr) {
    Result result;
    result.status = Status::InvalidArgument;
    result.reason = Reason::InvalidOptions;
    return result;
  }
  std::ifstream stream(path, std::ios::binary);
  if (!stream) {
    Result result;
    result.status = Status::IoError;
    result.reason = Reason::Io;
    return result;
  }
  stream.seekg(0, std::ios::end);
  const std::streamoff length = stream.tellg();
  if (length < 0) {
    Result result;
    result.status = Status::IoError;
    result.reason = Reason::Io;
    return result;
  }
  stream.seekg(0, std::ios::beg);
  std::vector<uint8_t> contents(static_cast<size_t>(length));
  if (length > 0 && !stream.read(reinterpret_cast<char*>(contents.data()), length)) {
    Result result;
    result.status = Status::IoError;
    result.reason = Reason::Io;
    return result;
  }
  return validate_memory(contents.data(), contents.size(), options);
}
#endif

const char* to_string(Status status) {
  switch (status) {
    case Status::Valid: return "valid";
    case Status::Invalid: return "invalid";
    case Status::Unsupported: return "unsupported";
    case Status::LimitExceeded: return "limit_exceeded";
    case Status::IoError: return "io_error";
    case Status::InvalidArgument: return "invalid_argument";
    case Status::InternalError: return "internal_error";
  }
  return "unknown";
}

const char* to_string(Reason reason) {
  switch (reason) {
    case Reason::Ok: return "ok";
    case Reason::NotElf: return "not_elf";
    case Reason::Truncated: return "truncated";
    case Reason::UnsupportedElf: return "unsupported_elf";
    case Reason::BadElfHeader: return "bad_elf_header";
    case Reason::NoSectionTable: return "no_section_table";
    case Reason::SectionTableTruncated: return "section_table_truncated";
    case Reason::SectionEntrySize: return "section_entry_size";
    case Reason::TooManySections: return "too_many_sections";
    case Reason::ScratchLimit: return "scratch_limit";
    case Reason::BadSectionAlignment: return "bad_section_alignment";
    case Reason::SectionRangeOverflow: return "section_range_overflow";
    case Reason::SectionOutOfFile: return "section_out_of_file";
    case Reason::SectionAddressOverflow: return "section_address_overflow";
    case Reason::SectionOverlap: return "section_overlap";
    case Reason::InvalidSectionIndex: return "invalid_section_index";
    case Reason::ProgramHeaderTableTruncated: return "program_header_table_truncated";
    case Reason::ProgramHeaderEntrySize: return "program_header_entry_size";
    case Reason::SegmentOutOfFile: return "segment_out_of_file";
    case Reason::SegmentRangeOverflow: return "segment_range_overflow";
    case Reason::SegmentMappingMismatch: return "segment_mapping_mismatch";
    case Reason::RelocationTableTruncated: return "relocation_table_truncated";
    case Reason::RelocationEntrySize: return "relocation_entry_size";
    case Reason::InvalidSymbolTable: return "invalid_symbol_table";
    case Reason::RelocationSymbolOutOfRange: return "relocation_symbol_out_of_range";
    case Reason::RelocationTargetIndex: return "relocation_target_index";
    case Reason::RelocationOutOfRange: return "relocation_out_of_range";
    case Reason::InvalidOptions: return "invalid_options";
    case Reason::Io: return "io";
    case Reason::Internal: return "internal";
  }
  return "unknown";
}

std::string describe(const Result& result) {
  std::string text = to_string(result.status);
  text += ": ";
  text += to_string(result.reason);
  if (result.issue_count != 0) {
    const Issue& issue = result.issues[0];
    text += " at offset ";
    text += std::to_string(issue.location);
    if (issue.section != UINT32_MAX) {
      text += ", section ";
      text += std::to_string(issue.section);
    }
    if (issue.target_section != UINT32_MAX) {
      text += ", target ";
      text += std::to_string(issue.target_section);
    }
    if (issue.relocation != UINT32_MAX) {
      text += ", relocation ";
      text += std::to_string(issue.relocation);
    }
  }
  text += " (sections=";
  text += std::to_string(result.section_count);
  text += ", relocations=";
  text += std::to_string(result.relocation_count);
  text += ", scratch=";
  text += std::to_string(result.scratch_reserved);
  text += "/";
  text += std::to_string(result.scratch_limit);
  text += ")";
  return text;
}

}  // namespace rmc
