#include "rmc/relocation_mapping_checker.hpp"

#include "LIEF/ELF/Binary.hpp"
#include "LIEF/ELF/Parser.hpp"
#include "LIEF/ELF/utils.hpp"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <numeric>
#include <string>
#include <string_view>
#include <vector>

namespace {

using Clock = std::chrono::steady_clock;

double elapsed_ms(Clock::time_point start, Clock::time_point finish) {
  return std::chrono::duration<double, std::milli>(finish - start).count();
}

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

size_t append_bytes(std::vector<uint8_t>& image, const std::vector<uint8_t>& bytes,
                    size_t alignment) {
  while (image.size() % alignment != 0) {
    image.push_back(0);
  }
  const size_t offset = image.size();
  image.insert(image.end(), bytes.begin(), bytes.end());
  return offset;
}

double median_ms(std::vector<double> samples) {
  std::sort(samples.begin(), samples.end());
  return samples[samples.size() / 2];
}

std::vector<uint8_t> read_file(const std::string& path) {
  std::ifstream stream(path, std::ios::binary);
  return std::vector<uint8_t>((std::istreambuf_iterator<char>(stream)),
                              std::istreambuf_iterator<char>());
}

void build_benchmark_elf(const std::string& path, uint64_t relocation_count) {
  std::vector<uint8_t> image(64, 0);
  image[0] = 0x7f;
  image[1] = static_cast<uint8_t>('E');
  image[2] = static_cast<uint8_t>('L');
  image[3] = static_cast<uint8_t>('F');
  image[4] = 2;
  image[5] = 1;
  image[6] = 1;
  write_u16(image, 16, 3);
  write_u16(image, 18, 62);
  write_u32(image, 20, 1);
  write_u64(image, 32, 64);
  write_u16(image, 52, 64);
  write_u16(image, 54, 56);
  write_u16(image, 56, 1);
  write_u16(image, 58, 64);
  write_u16(image, 60, 7);
  write_u16(image, 62, 6);

  std::vector<uint8_t> program_header(56, 0);
  write_u32(program_header, 0, 1);
  write_u32(program_header, 4, 7);
  write_u64(program_header, 8, 0);
  write_u64(program_header, 16, 0);
  write_u64(program_header, 24, 0);
  write_u64(program_header, 32, 0x1000);
  write_u64(program_header, 40, 0x1000);
  write_u64(program_header, 48, 0x1000);
  const size_t phdr_offset = append_bytes(image, program_header, 8);
  const size_t load_filesz_field = phdr_offset + 32;
  const size_t load_memsz_field = phdr_offset + 40;

  const std::vector<uint8_t> text(16, 0x90);
  const size_t text_offset = append_bytes(image, text, 16);

  constexpr uint64_t data_size = 1u << 20;
  const std::vector<uint8_t> data(static_cast<size_t>(data_size), 0x5a);
  const size_t data_offset = append_bytes(image, data, 32);

  std::vector<uint8_t> relocations(static_cast<size_t>(relocation_count * 24), 0);
  for (uint64_t index = 0; index < relocation_count; ++index) {
    const size_t entry = static_cast<size_t>(index * 24);
    const uint64_t offset_in_data = (index * 8) % (data_size - 8);
    write_u64(relocations, entry, static_cast<uint64_t>(data_offset) + offset_in_data);
    write_u64(relocations, entry + 8, 8);
  }
  const size_t reloc_offset = append_bytes(image, relocations, 8);

  const std::vector<uint8_t> dynsym(24, 0);
  const size_t dynsym_offset = append_bytes(image, dynsym, 8);
  const std::vector<uint8_t> dynstr = {0};
  const size_t dynstr_offset = append_bytes(image, dynstr, 1);
  const std::vector<uint8_t> shstr = {'.', 's', 'h', 's', 't', 'r', 't', 'a', 'b', 0};
  const size_t shstr_offset = append_bytes(image, shstr, 1);
  const uint64_t content_end = static_cast<uint64_t>(shstr_offset + shstr.size());
  write_u64(image, load_filesz_field, content_end);
  write_u64(image, load_memsz_field, content_end);

  while (image.size() % 8 != 0) {
    image.push_back(0);
  }
  const size_t shoff = image.size();
  image.resize(shoff + 7 * 64, 0);
  write_u64(image, 40, shoff);

  auto write_section = [&](uint32_t index, uint32_t type, uint64_t flags,
                           uint64_t address, uint64_t offset, uint64_t size,
                           uint64_t alignment, uint64_t entry_size,
                           uint32_t link, uint32_t info) {
    const size_t base = shoff + static_cast<size_t>(index) * 64;
    write_u32(image, base + 4, type);
    write_u64(image, base + 8, flags);
    write_u64(image, base + 16, address);
    write_u64(image, base + 24, offset);
    write_u64(image, base + 32, size);
    write_u32(image, base + 40, link);
    write_u32(image, base + 44, info);
    write_u64(image, base + 48, alignment);
    write_u64(image, base + 56, entry_size);
  };

  write_section(0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
  write_section(1, 1, 6, text_offset, text_offset, text.size(), 16, 0, 0, 0);
  write_section(2, 1, 3, data_offset, data_offset, data_size, 32, 0, 0, 0);
  write_section(3, 4, 2, reloc_offset, reloc_offset,
                 relocation_count * 24, 8, 24, 4, 0);
  write_section(4, 11, 2, dynsym_offset, dynsym_offset, dynsym.size(), 8, 24, 5, 1);
  write_section(5, 3, 2, dynstr_offset, dynstr_offset, dynstr.size(), 1, 0, 0, 0);
  write_section(6, 3, 0, 0, shstr_offset, shstr.size(), 1, 0, 0, 0);

  std::ofstream output(path, std::ios::binary | std::ios::trunc);
  output.write(reinterpret_cast<const char*>(image.data()),
               static_cast<std::streamsize>(image.size()));
}

template <class Function>
double time_repeated(uint32_t iterations, Function function) {
  std::vector<double> samples;
  samples.reserve(iterations);
  for (uint32_t iteration = 0; iteration < iterations; ++iteration) {
    const Clock::time_point start = Clock::now();
    function();
    samples.push_back(elapsed_ms(start, Clock::now()));
  }
  return median_ms(samples);
}

}  // namespace

int main(int argc, char** argv) {
  const uint64_t relocation_count = argc > 1 ? std::strtoull(argv[1], nullptr, 10) : 100000;
  const uint32_t repeated = argc > 2 ? static_cast<uint32_t>(std::atoi(argv[2])) : 21;
  const std::string path = "/tmp/rmc-overhead-benchmark.elf";

  build_benchmark_elf(path, relocation_count);
  const std::vector<uint8_t> image = read_file(path);

  const rmc::Result rmc_result = rmc::validate_file(path.c_str());
  if (!rmc_result.valid()) {
    std::fprintf(stderr, "RMC fixture rejected: %s\n", rmc::describe(rmc_result).c_str());
    return 1;
  }

  std::unique_ptr<LIEF::ELF::Binary> lief_binary = LIEF::ELF::Parser::parse(path);
  if (!lief_binary) {
    std::fprintf(stderr, "LIEF failed to parse benchmark fixture\n");
    return 2;
  }
  std::string layout_error;
  if (!LIEF::ELF::check_layout(*lief_binary, &layout_error)) {
    std::fprintf(stderr, "LIEF layout check failed: %s\n", layout_error.c_str());
    return 3;
  }

  for (uint32_t warmup = 0; warmup < 3; ++warmup) {
    rmc::validate_file(path.c_str());
    rmc::validate_memory(image.data(), image.size());
    LIEF::ELF::check_layout(*lief_binary);
  }
  LIEF::ELF::Parser::parse(std::string_view(path));

  const double rmc_file_ms = time_repeated(repeated, [&] {
    volatile bool accepted = rmc::validate_file(path.c_str()).valid();
    (void)accepted;
  });
  const double rmc_memory_ms = time_repeated(repeated, [&] {
    volatile bool accepted = rmc::validate_memory(image.data(), image.size()).valid();
    (void)accepted;
  });
  const double lief_layout_ms = time_repeated(repeated, [&] {
    volatile bool ok = LIEF::ELF::check_layout(*lief_binary);
    (void)ok;
  });
  const uint32_t parse_iterations = std::min<uint32_t>(repeated, 7);
  const double lief_parse_layout_ms = time_repeated(parse_iterations, [&] {
    std::unique_ptr<LIEF::ELF::Binary> parsed = LIEF::ELF::Parser::parse(path);
    std::string error;
    volatile bool ok = parsed && LIEF::ELF::check_layout(*parsed, &error);
    (void)ok;
  });

  std::printf("relocations=%llu file_bytes=%zu\n",
              static_cast<unsigned long long>(relocation_count), image.size());
  std::printf("rmc_validate_file_median_ms=%.4f\n", rmc_file_ms);
  std::printf("rmc_validate_memory_median_ms=%.4f\n", rmc_memory_ms);
  std::printf("lief_check_layout_median_ms=%.4f\n", lief_layout_ms);
  std::printf("lief_parse_and_check_layout_median_ms=%.4f iterations=%u\n",
              lief_parse_layout_ms, parse_iterations);
  std::printf("ratio_rmc_memory_over_lief_parse_layout=%.4f\n",
              rmc_memory_ms / lief_parse_layout_ms);
  std::printf("ratio_rmc_file_over_lief_parse_layout=%.4f\n",
              rmc_file_ms / lief_parse_layout_ms);
  if (rmc_memory_ms > lief_parse_layout_ms * 1.15) {
    std::fprintf(stderr,
                 "overhead ratio exceeds 1.15: rmc=%.4f ms lief=%.4f ms\n",
                 rmc_memory_ms, lief_parse_layout_ms);
    return 4;
  }
  std::printf("overhead budget check passed: rmc_memory <= 1.15 * lief_parse_layout\n");
  return 0;
}
