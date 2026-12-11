#include "rmc/relocation_mapping_checker.hpp"

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>
#include <thread>
#include <vector>

#if defined(__linux__)
#include <fcntl.h>
#include <unistd.h>
#endif

namespace {

int g_check_count = 0;
int g_failure_count = 0;

#define RMC_CHECK(condition)                                                                   \
  do {                                                                                         \
    ++g_check_count;                                                                           \
    if (!(condition)) {                                                                       \
      ++g_failure_count;                                                                       \
      std::fprintf(stderr, "CHECK failed at %s:%d: %s\n", __FILE__, __LINE__, #condition);   \
    }                                                                                          \
  } while (false)

void write_u16(std::vector<uint8_t>& image, size_t offset, uint16_t value) {
  image[offset] = static_cast<uint8_t>(value & 0xff);
  image[offset + 1] = static_cast<uint8_t>((value >> 8) & 0xff);
}

void write_u32(std::vector<uint8_t>& image, size_t offset, uint32_t value) {
  for (size_t index = 0; index < 4; ++index) {
    image[offset + index] = static_cast<uint8_t>((value >> (8 * index)) & 0xff);
  }
}

void write_u64(std::vector<uint8_t>& image, size_t offset, uint64_t value) {
  for (size_t index = 0; index < 8; ++index) {
    image[offset + index] = static_cast<uint8_t>((value >> (8 * index)) & 0xff);
  }
}

class ElfFixture {
public:
  struct SectionSpec {
    uint32_t name = 0;
    uint32_t type = 0;
    uint64_t flags = 0;
    uint64_t address = 0;
    uint64_t offset = 0;
    uint64_t size = 0;
    uint64_t alignment = 1;
    uint64_t entry_size = 0;
    uint32_t link = 0;
    uint32_t info = 0;
  };

  explicit ElfFixture(uint16_t file_type, uint16_t machine = 62) {
    image_.assign(64, 0);
    image_[0] = 0x7f;
    image_[1] = static_cast<uint8_t>('E');
    image_[2] = static_cast<uint8_t>('L');
    image_[3] = static_cast<uint8_t>('F');
    image_[4] = 2;
    image_[5] = 1;
    image_[6] = 1;
    write_u16(image_, 16, file_type);
    write_u16(image_, 18, machine);
    write_u32(image_, 20, 1);
    write_u16(image_, 52, 64);
    write_u16(image_, 54, 56);
    write_u16(image_, 58, 64);
  }

  size_t append_bytes(const std::vector<uint8_t>& bytes, size_t alignment = 1) {
    while (image_.size() % alignment != 0) {
      image_.push_back(0);
    }
    const size_t offset = image_.size();
    image_.insert(image_.end(), bytes.begin(), bytes.end());
    return offset;
  }

  size_t append_zeros(size_t count, size_t alignment = 1) {
    return append_bytes(std::vector<uint8_t>(count, 0), alignment);
  }

  uint32_t add_section(const SectionSpec& section) {
    sections_.push_back(section);
    return static_cast<uint32_t>(sections_.size() - 1);
  }

  size_t add_program_header(uint32_t type, uint32_t flags, uint64_t offset,
                            uint64_t virtual_address, uint64_t file_size,
                            uint64_t memory_size, uint64_t alignment) {
    std::vector<uint8_t> program_header(56, 0);
    write_u32(program_header, 0, type);
    write_u32(program_header, 4, flags);
    write_u64(program_header, 8, offset);
    write_u64(program_header, 16, virtual_address);
    write_u64(program_header, 24, virtual_address);
    write_u64(program_header, 32, file_size);
    write_u64(program_header, 40, memory_size);
    write_u64(program_header, 48, alignment);
    const size_t offset_in_image = append_bytes(program_header, 8);
    write_u16(image_, 56, 1);
    write_u32(image_, 32, static_cast<uint32_t>(offset_in_image));
    program_header_offset_ = offset_in_image;
    load_file_size_field_ = offset_in_image + 32;
    load_memory_size_field_ = offset_in_image + 40;
    return offset_in_image;
  }

  void patch_load_sizes(uint64_t file_size) {
    write_u64(image_, load_file_size_field_, file_size);
    write_u64(image_, load_memory_size_field_, file_size);
  }

  std::vector<uint8_t> finish(uint32_t section_name_index) {
    while (image_.size() % 8 != 0) {
      image_.push_back(0);
    }
    section_table_offset_ = image_.size();
    image_.resize(section_table_offset_ + sections_.size() * 64, 0);
    for (uint32_t index = 0; index < sections_.size(); ++index) {
      const SectionSpec& section = sections_[index];
      const size_t offset = section_table_offset_ + static_cast<size_t>(index) * 64;
      write_u32(image_, offset + 0, section.name);
      write_u32(image_, offset + 4, section.type);
      write_u64(image_, offset + 8, section.flags);
      write_u64(image_, offset + 16, section.address);
      write_u64(image_, offset + 24, section.offset);
      write_u64(image_, offset + 32, section.size);
      write_u64(image_, offset + 40, section.link);
      write_u64(image_, offset + 44, section.info);
      write_u64(image_, offset + 48, section.alignment);
      write_u64(image_, offset + 56, section.entry_size);
    }
    write_u64(image_, 40, section_table_offset_);
    write_u16(image_, 60, static_cast<uint16_t>(sections_.size()));
    write_u16(image_, 62, static_cast<uint16_t>(section_name_index));
    return image_;
  }

  size_t section_header_offset(uint32_t index) const {
    return section_table_offset_ + static_cast<size_t>(index) * 64;
  }

  size_t section_table_offset() const { return section_table_offset_; }
  size_t program_header_offset() const { return program_header_offset_; }
  const std::vector<uint8_t>& image() const { return image_; }

private:
  std::vector<uint8_t> image_;
  std::vector<SectionSpec> sections_;
  size_t section_table_offset_ = 0;
  size_t program_header_offset_ = 0;
  size_t load_file_size_field_ = 0;
  size_t load_memory_size_field_ = 0;
};

std::vector<uint8_t> make_relocatable_image(size_t* relocation_offset = nullptr,
                                            size_t* relocation_offset_field = nullptr,
                                            size_t* relocation_info_field = nullptr) {
  ElfFixture fixture(1);

  const std::vector<uint8_t> text_bytes(16, 0x90);
  const size_t text_offset = fixture.append_bytes(text_bytes, 16);

  const std::vector<uint8_t> string_bytes = {'.', 'f', 'o', 'o', '\0'};
  const size_t string_offset = fixture.append_bytes(string_bytes, 1);

  std::vector<uint8_t> symbol_bytes(48, 0);
  write_u32(symbol_bytes, 0, 1);
  symbol_bytes[4] = 0x12;
  symbol_bytes[5] = 0;
  write_u16(symbol_bytes, 6, 1);
  write_u64(symbol_bytes, 8, 0);
  write_u64(symbol_bytes, 16, text_bytes.size());
  const size_t symbol_offset = fixture.append_bytes(symbol_bytes, 8);

  std::vector<uint8_t> relocation_bytes(24, 0);
  write_u64(relocation_bytes, 0, 0);
  write_u64(relocation_bytes, 8, (1ULL << 32) | 1ULL);
  write_u64(relocation_bytes, 16, 0);
  const size_t reloc_offset = fixture.append_bytes(relocation_bytes, 8);

  const std::vector<uint8_t> section_names = {'.', 's', 'h', 's', 't', 'r', 't',
                                              'a', 'b', '\0'};
  const size_t shstr_offset = fixture.append_bytes(section_names, 1);

  ElfFixture::SectionSpec null_section;
  fixture.add_section(null_section);

  ElfFixture::SectionSpec text_section;
  text_section.type = 1;
  text_section.flags = 6;
  text_section.offset = text_offset;
  text_section.size = text_bytes.size();
  text_section.alignment = 16;
  fixture.add_section(text_section);

  ElfFixture::SectionSpec string_section;
  string_section.type = 3;
  string_section.offset = string_offset;
  string_section.size = string_bytes.size();
  string_section.alignment = 1;
  fixture.add_section(string_section);

  ElfFixture::SectionSpec symbol_section;
  symbol_section.type = 2;
  symbol_section.offset = symbol_offset;
  symbol_section.size = symbol_bytes.size();
  symbol_section.alignment = 8;
  symbol_section.entry_size = 24;
  symbol_section.link = 2;
  symbol_section.info = 1;
  fixture.add_section(symbol_section);

  ElfFixture::SectionSpec relocation_section;
  relocation_section.type = 4;
  relocation_section.flags = 0;
  relocation_section.offset = reloc_offset;
  relocation_section.size = relocation_bytes.size();
  relocation_section.alignment = 8;
  relocation_section.entry_size = 24;
  relocation_section.link = 3;
  relocation_section.info = 1;
  fixture.add_section(relocation_section);

  ElfFixture::SectionSpec shstr_section;
  shstr_section.type = 3;
  shstr_section.offset = shstr_offset;
  shstr_section.size = section_names.size();
  shstr_section.alignment = 1;
  fixture.add_section(shstr_section);

  std::vector<uint8_t> image = fixture.finish(5);
  if (relocation_offset != nullptr) {
    *relocation_offset = reloc_offset;
  }
  if (relocation_offset_field != nullptr) {
    *relocation_offset_field = reloc_offset;
  }
  if (relocation_info_field != nullptr) {
    *relocation_info_field = reloc_offset + 8;
  }
  return image;
}

std::vector<uint8_t> make_linked_image(size_t* relocation_offset = nullptr) {
  ElfFixture fixture(3);
  fixture.add_program_header(1, 7, 0, 0, 0x1000, 0x1000, 0x1000);

  const std::vector<uint8_t> text_bytes(16, 0x42);
  const size_t text_offset = fixture.append_bytes(text_bytes, 16);

  const std::vector<uint8_t> data_bytes(32, 0x5a);
  const size_t data_offset = fixture.append_bytes(data_bytes, 32);

  std::vector<uint8_t> relocation_bytes(24, 0);
  write_u64(relocation_bytes, 0, data_offset);
  write_u64(relocation_bytes, 8, 8);
  write_u64(relocation_bytes, 16, 0);
  const size_t reloc_offset = fixture.append_bytes(relocation_bytes, 8);

  const std::vector<uint8_t> dynamic_symbol_bytes(24, 0);
  const size_t dynamic_symbol_offset = fixture.append_bytes(dynamic_symbol_bytes, 8);

  const std::vector<uint8_t> dynamic_string_bytes = {0};
  const size_t dynamic_string_offset = fixture.append_bytes(dynamic_string_bytes, 1);

  const std::vector<uint8_t> section_names = {'.', 's', 'h', 's', 't', 'r', 't', 'a',
                                              'b', '\0'};
  const size_t shstr_offset = fixture.append_bytes(section_names, 1);
  const uint64_t content_end = shstr_offset + section_names.size();
  fixture.patch_load_sizes(content_end);

  fixture.add_section(ElfFixture::SectionSpec{});

  ElfFixture::SectionSpec text_section;
  text_section.type = 1;
  text_section.flags = 6;
  text_section.address = text_offset;
  text_section.offset = text_offset;
  text_section.size = text_bytes.size();
  text_section.alignment = 16;
  fixture.add_section(text_section);

  ElfFixture::SectionSpec data_section;
  data_section.type = 1;
  data_section.flags = 3;
  data_section.address = data_offset;
  data_section.offset = data_offset;
  data_section.size = data_bytes.size();
  data_section.alignment = 32;
  fixture.add_section(data_section);

  ElfFixture::SectionSpec reloc_section;
  reloc_section.type = 4;
  reloc_section.flags = 2;
  reloc_section.address = reloc_offset;
  reloc_section.offset = reloc_offset;
  reloc_section.size = relocation_bytes.size();
  reloc_section.alignment = 8;
  reloc_section.entry_size = 24;
  reloc_section.link = 4;
  reloc_section.info = 0;
  fixture.add_section(reloc_section);

  ElfFixture::SectionSpec dynamic_symbol_section;
  dynamic_symbol_section.type = 11;
  dynamic_symbol_section.flags = 2;
  dynamic_symbol_section.address = dynamic_symbol_offset;
  dynamic_symbol_section.offset = dynamic_symbol_offset;
  dynamic_symbol_section.size = dynamic_symbol_bytes.size();
  dynamic_symbol_section.alignment = 8;
  dynamic_symbol_section.entry_size = 24;
  dynamic_symbol_section.link = 5;
  dynamic_symbol_section.info = 1;
  fixture.add_section(dynamic_symbol_section);

  ElfFixture::SectionSpec dynamic_string_section;
  dynamic_string_section.type = 3;
  dynamic_string_section.flags = 2;
  dynamic_string_section.address = dynamic_string_offset;
  dynamic_string_section.offset = dynamic_string_offset;
  dynamic_string_section.size = dynamic_string_bytes.size();
  dynamic_string_section.alignment = 1;
  fixture.add_section(dynamic_string_section);

  ElfFixture::SectionSpec shstr_section;
  shstr_section.type = 3;
  shstr_section.offset = shstr_offset;
  shstr_section.size = section_names.size();
  shstr_section.alignment = 1;
  fixture.add_section(shstr_section);

  if (relocation_offset != nullptr) {
    *relocation_offset = reloc_offset;
  }
  return fixture.finish(6);
}

std::vector<uint8_t> make_many_sections_image(uint32_t section_count) {
  ElfFixture fixture(1);
  for (uint32_t index = 0; index < section_count; ++index) {
    fixture.add_section(ElfFixture::SectionSpec{});
  }
  return fixture.finish(0);
}

#if defined(__linux__)
std::string write_temporary_file(const std::vector<uint8_t>& contents) {
  char template_path[] = "/tmp/rmc-checker-test-XXXXXX";
  int fd = ::mkstemp(template_path);
  if (fd < 0) {
    return {};
  }
  size_t written = 0;
  while (written < contents.size()) {
    const ssize_t result = ::write(fd, contents.data() + written,
                                   contents.size() - written);
    if (result < 0) {
      ::close(fd);
      ::unlink(template_path);
      return {};
    }
    written += static_cast<size_t>(result);
  }
  ::close(fd);
  return template_path;
}
#endif

void test_valid_layouts() {
  const std::vector<uint8_t> relocatable = make_relocatable_image();
  const rmc::Result relocatable_result = rmc::validate_memory(
      relocatable.data(), relocatable.size());
  RMC_CHECK(relocatable_result.valid());
  if (!relocatable_result.valid()) {
    std::fprintf(stderr, "relocatable: %s\n", rmc::describe(relocatable_result).c_str());
  }
  RMC_CHECK(relocatable_result.reason == rmc::Reason::Ok);
  RMC_CHECK(relocatable_result.section_count == 6);
  RMC_CHECK(relocatable_result.relocation_count == 1);

  const std::vector<uint8_t> linked = make_linked_image();
  const rmc::Result linked_result = rmc::validate_memory(linked.data(), linked.size());
  RMC_CHECK(linked_result.valid());
  if (!linked_result.valid()) {
    std::fprintf(stderr, "linked: %s\n", rmc::describe(linked_result).c_str());
  }
  RMC_CHECK(linked_result.section_count == 7);
  RMC_CHECK(linked_result.program_header_count == 1);
  RMC_CHECK(linked_result.relocation_count == 1);

  const rmc::Options no_segment_check;
  rmc::Options options_without_segments = no_segment_check;
  options_without_segments.check_segments = false;
  const rmc::Result linked_without_segments = rmc::validate_memory(
      linked.data(), linked.size(), options_without_segments);
  RMC_CHECK(linked_without_segments.valid());
}

void test_overlapping_sections() {
  ElfFixture fixture(1);
  const std::vector<uint8_t> first_bytes(16, 0x90);
  const size_t first_offset = fixture.append_bytes(first_bytes, 16);
  const std::vector<uint8_t> second_bytes(8, 0xcc);
  const size_t second_offset = fixture.append_bytes(second_bytes, 1);
  fixture.add_section(ElfFixture::SectionSpec{});
  ElfFixture::SectionSpec first;
  first.type = 1;
  first.flags = 6;
  first.offset = first_offset;
  first.size = 32;
  first.alignment = 16;
  fixture.add_section(first);
  ElfFixture::SectionSpec second;
  second.type = 1;
  second.offset = second_offset;
  second.size = second_bytes.size();
  fixture.add_section(second);
  const std::vector<uint8_t> image = fixture.finish(0);

  const rmc::Result result = rmc::validate_memory(image.data(), image.size());
  RMC_CHECK(result.status == rmc::Status::Invalid);
  RMC_CHECK(result.reason == rmc::Reason::SectionOverlap);
  RMC_CHECK(result.issue_count >= 1);
}

void test_virtual_and_tls_overlap_semantics() {
  {
    ElfFixture fixture(3);
    const std::vector<uint8_t> first_bytes(16, 0x90);
    const size_t first_offset = fixture.append_bytes(first_bytes, 16);
    const std::vector<uint8_t> second_bytes(16, 0xcc);
    const size_t second_offset = fixture.append_bytes(second_bytes, 1);

    fixture.add_section(ElfFixture::SectionSpec{});
    ElfFixture::SectionSpec first;
    first.type = 1;
    first.flags = 6;
    first.address = 0x1000;
    first.offset = first_offset;
    first.size = first_bytes.size();
    first.alignment = 16;
    fixture.add_section(first);

    ElfFixture::SectionSpec second;
    second.type = 1;
    second.flags = 3;
    second.address = 0x1008;
    second.offset = second_offset;
    second.size = second_bytes.size();
    fixture.add_section(second);

    const std::vector<uint8_t> image = fixture.finish(0);
    const rmc::Result result = rmc::validate_memory(image.data(), image.size());
    RMC_CHECK(result.status == rmc::Status::Invalid);
    RMC_CHECK(result.reason == rmc::Reason::SectionOverlap);
  }

  {
    ElfFixture fixture(3);
    const std::vector<uint8_t> regular_bytes(32, 0x11);
    const size_t regular_offset = fixture.append_bytes(regular_bytes, 8);
    const std::vector<uint8_t> tls_data_bytes(256, 0x22);
    const size_t tls_data_offset = fixture.append_bytes(tls_data_bytes, 16);

    fixture.add_section(ElfFixture::SectionSpec{});

    ElfFixture::SectionSpec regular;
    regular.type = 1;
    regular.flags = 3;
    regular.address = 0x2000;
    regular.offset = regular_offset;
    regular.size = regular_bytes.size();
    regular.alignment = 8;
    fixture.add_section(regular);

    ElfFixture::SectionSpec tls_data;
    tls_data.type = 1;
    tls_data.flags = 0x403;
    tls_data.address = 0x1f00;
    tls_data.offset = tls_data_offset;
    tls_data.size = tls_data_bytes.size();
    tls_data.alignment = 16;
    fixture.add_section(tls_data);

    ElfFixture::SectionSpec tls_bss;
    tls_bss.type = 8;
    tls_bss.flags = 0x403;
    tls_bss.address = 0x2000;
    tls_bss.offset = tls_data_offset;
    tls_bss.size = 0x100;
    tls_bss.alignment = 16;
    fixture.add_section(tls_bss);

    const std::vector<uint8_t> image = fixture.finish(0);
    const rmc::Result result = rmc::validate_memory(image.data(), image.size());
    RMC_CHECK(result.valid());
    if (!result.valid()) {
      std::fprintf(stderr, "TLS overlap fixture: %s\n", rmc::describe(result).c_str());
    }
  }
}

void test_out_of_bounds_and_forged_entries() {
  size_t reloc_offset_field = 0;
  size_t reloc_info_field = 0;
  std::vector<uint8_t> image = make_relocatable_image(nullptr, &reloc_offset_field,
                                                      &reloc_info_field);

  std::vector<uint8_t> out_of_bounds = image;
  write_u64(out_of_bounds, reloc_offset_field, 0x1000);
  rmc::Result result = rmc::validate_memory(out_of_bounds.data(), out_of_bounds.size());
  RMC_CHECK(result.status == rmc::Status::Invalid);
  RMC_CHECK(result.reason == rmc::Reason::RelocationOutOfRange);

  std::vector<uint8_t> huge_offset = image;
  write_u64(huge_offset, reloc_offset_field, UINT64_MAX);
  result = rmc::validate_memory(huge_offset.data(), huge_offset.size());
  RMC_CHECK(result.status == rmc::Status::Invalid);
  RMC_CHECK(result.reason == rmc::Reason::RelocationOutOfRange);

  std::vector<uint8_t> forged_symbol = image;
  write_u64(forged_symbol, reloc_info_field, (0x100ULL << 32) | 1ULL);
  result = rmc::validate_memory(forged_symbol.data(), forged_symbol.size());
  RMC_CHECK(result.status == rmc::Status::Invalid);
  RMC_CHECK(result.reason == rmc::Reason::RelocationSymbolOutOfRange);

  std::vector<uint8_t> forged_type_huge_offset = image;
  write_u64(forged_type_huge_offset, reloc_offset_field, 0xFFFFFFFFFFFFFFF0ULL);
  write_u64(forged_type_huge_offset, reloc_info_field, (1ULL << 32) | 0xffffffffULL);
  result = rmc::validate_memory(forged_type_huge_offset.data(),
                                 forged_type_huge_offset.size());
  RMC_CHECK(result.status == rmc::Status::Invalid);
  RMC_CHECK((result.reason == rmc::Reason::RelocationOutOfRange ||
             result.reason == rmc::Reason::RelocationSymbolOutOfRange));
}

void test_tampered_section_headers_and_no_table() {
  const std::vector<uint8_t> image = make_relocatable_image();

  std::vector<uint8_t> no_table = image;
  write_u64(no_table, 40, 0);
  write_u16(no_table, 60, 0);
  rmc::Result result = rmc::validate_memory(no_table.data(), no_table.size());
  RMC_CHECK(result.status == rmc::Status::Unsupported);
  RMC_CHECK(result.reason == rmc::Reason::NoSectionTable);

  std::vector<uint8_t> huge_count = image;
  write_u16(huge_count, 60, 0xffff);
  result = rmc::validate_memory(huge_count.data(), huge_count.size());
  RMC_CHECK(result.status == rmc::Status::Invalid);
  RMC_CHECK(result.reason == rmc::Reason::SectionTableTruncated);

  std::vector<uint8_t> huge_offset = image;
  write_u64(huge_offset, 40, UINT64_MAX);
  result = rmc::validate_memory(huge_offset.data(), huge_offset.size());
  RMC_CHECK(result.status == rmc::Status::Invalid);
  RMC_CHECK(result.reason == rmc::Reason::SectionTableTruncated);

  std::vector<uint8_t> bad_entry_size = image;
  write_u16(bad_entry_size, 58, 123);
  result = rmc::validate_memory(bad_entry_size.data(), bad_entry_size.size());
  RMC_CHECK(result.status == rmc::Status::Invalid);
  RMC_CHECK(result.reason == rmc::Reason::SectionEntrySize);

  ElfFixture fixture(1);
  const std::vector<uint8_t> text(16, 0x90);
  const size_t text_offset = fixture.append_bytes(text, 16);
  fixture.add_section(ElfFixture::SectionSpec{});
  ElfFixture::SectionSpec text_section;
  text_section.type = 1;
  text_section.flags = 6;
  text_section.offset = text_offset;
  text_section.size = 16;
  text_section.alignment = 16;
  const uint32_t text_index = fixture.add_section(text_section);
  const std::vector<uint8_t> sized_image = fixture.finish(0);
  std::vector<uint8_t> huge_section_size = sized_image;
  write_u64(huge_section_size, fixture.section_header_offset(text_index) + 32,
             UINT64_MAX);
  result = rmc::validate_memory(huge_section_size.data(), huge_section_size.size());
  RMC_CHECK(result.status == rmc::Status::Invalid);
  RMC_CHECK(result.reason == rmc::Reason::SectionOutOfFile);

  const rmc::Result non_elf = rmc::validate_memory("not an ELF file", 14);
  RMC_CHECK(non_elf.status == rmc::Status::Invalid);
  RMC_CHECK(non_elf.reason == rmc::Reason::NotElf);

  const rmc::Result null_data = rmc::validate_memory(nullptr, 0);
  RMC_CHECK(null_data.status == rmc::Status::Invalid);
}

void test_truncation_and_mutation_smoke() {
  const std::vector<uint8_t> image = make_relocatable_image();
  for (size_t length = 0; length < image.size(); ++length) {
    const rmc::Result result = rmc::validate_memory(image.data(), length);
    RMC_CHECK(result.status != rmc::Status::Valid);
  }

  uint32_t state = 0x12345678u;
  auto next_random = [&state]() {
    state = state * 1664525u + 1013904223u;
    return state;
  };
  for (uint32_t iteration = 0; iteration < 256; ++iteration) {
    std::vector<uint8_t> mutated = image;
    const size_t offset = next_random() % mutated.size();
    mutated[offset] = static_cast<uint8_t>(next_random() & 0xff);
    if (iteration % 4 == 0) {
      const size_t word_offset = next_random() % (mutated.size() - 8);
      write_u64(mutated, word_offset, next_random() |
                            (static_cast<uint64_t>(next_random()) << 32));
    }
    const rmc::Result result = rmc::validate_memory(mutated.data(), mutated.size());
    RMC_CHECK(result.status == rmc::Status::Valid ||
             result.status == rmc::Status::Invalid ||
             result.status == rmc::Status::Unsupported ||
             result.status == rmc::Status::LimitExceeded ||
             result.status == rmc::Status::IoError ||
             result.status == rmc::Status::InternalError);
  }
}

void test_scratch_budget_hard_cap() {
  const std::vector<uint8_t> many_sections = make_many_sections_image(2000);

  rmc::Options tight_budget;
  tight_budget.max_scratch_bytes = 64 * 1024;
  rmc::Result tight = rmc::validate_memory(many_sections.data(), many_sections.size(),
                                           tight_budget);
  RMC_CHECK(tight.status == rmc::Status::LimitExceeded);
  RMC_CHECK(tight.reason == rmc::Reason::ScratchLimit);
  RMC_CHECK(tight.scratch_limit == 64 * 1024);
  RMC_CHECK(tight.scratch_reserved <= tight.scratch_limit);

  rmc::Options adequate_budget;
  adequate_budget.max_scratch_bytes = 256 * 1024;
  rmc::Result adequate = rmc::validate_memory(many_sections.data(), many_sections.size(),
                                              adequate_budget);
  RMC_CHECK(adequate.valid());
  if (!adequate.valid()) {
    std::fprintf(stderr, "budget image: %s\n", rmc::describe(adequate).c_str());
  }
  RMC_CHECK(adequate.scratch_reserved <= adequate.scratch_limit);

  rmc::Options enormous_request;
  enormous_request.max_scratch_bytes = UINT64_MAX;
  rmc::Result capped = rmc::validate_memory(many_sections.data(), many_sections.size(),
                                          enormous_request);
  RMC_CHECK(capped.valid());
  RMC_CHECK(capped.scratch_limit == rmc::kHardScratchLimit);
  RMC_CHECK(capped.scratch_reserved <= rmc::kHardScratchLimit);
}

#if defined(__linux__)
void test_file_and_thread_safety() {
  const std::vector<uint8_t> valid_image = make_relocatable_image();
  std::vector<uint8_t> corrupt_image = valid_image;
  const size_t reloc_field_offset = [&]() {
    size_t offset = 0;
    make_relocatable_image(&offset, nullptr, nullptr);
    return offset;
  }();
  write_u64(corrupt_image, reloc_field_offset, UINT64_MAX);

  const std::string path = write_temporary_file(valid_image);
  RMC_CHECK(!path.empty());
  const rmc::Result file_result = rmc::validate_file(path.c_str());
  RMC_CHECK(file_result.valid());

  rmc::MemorySource shared_source(valid_image.data(), valid_image.size());
  std::atomic<int> valid_calls{0};
  std::atomic<int> invalid_calls{0};
  std::vector<std::thread> threads;

  for (uint32_t thread_index = 0; thread_index < 16; ++thread_index) {
    threads.emplace_back([&, thread_index]() {
      for (uint32_t iteration = 0; iteration < 50; ++iteration) {
        const rmc::Result via_file = rmc::validate_file(path.c_str());
        if (via_file.valid()) {
          valid_calls.fetch_add(1, std::memory_order_relaxed);
        }

        const rmc::Result via_memory = rmc::validate_memory(
            valid_image.data(), valid_image.size());
        if (via_memory.valid()) {
          valid_calls.fetch_add(1, std::memory_order_relaxed);
        }

        const rmc::Result via_shared_source = rmc::validate(shared_source);
        if (via_shared_source.valid()) {
          valid_calls.fetch_add(1, std::memory_order_relaxed);
        }

        const rmc::Result corrupt = rmc::validate_memory(
            corrupt_image.data(), corrupt_image.size());
        if (!corrupt.valid() && corrupt.reason == rmc::Reason::RelocationOutOfRange) {
          invalid_calls.fetch_add(1, std::memory_order_relaxed);
        }
      }
      (void)thread_index;
    });
  }
  for (std::thread& thread : threads) {
    thread.join();
  }

  RMC_CHECK(valid_calls.load() == 16 * 50 * 3);
  RMC_CHECK(invalid_calls.load() == 16 * 50);
  ::unlink(path.c_str());
}
#endif

}  // namespace

int main() {
  test_valid_layouts();
  test_overlapping_sections();
  test_virtual_and_tls_overlap_semantics();
  test_out_of_bounds_and_forged_entries();
  test_tampered_section_headers_and_no_table();
  test_truncation_and_mutation_smoke();
  test_scratch_budget_hard_cap();
#if defined(__linux__)
  test_file_and_thread_safety();
#endif

  std::printf("rmc tests: %d checks, %d failures\n", g_check_count, g_failure_count);
  return g_failure_count == 0 ? 0 : 1;
}
