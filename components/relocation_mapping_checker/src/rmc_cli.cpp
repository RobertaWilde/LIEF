#include "rmc/relocation_mapping_checker.hpp"

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <vector>

namespace {

std::string json_escape(const std::string& value) {
  std::string escaped;
  escaped.reserve(value.size() + 8);
  for (char character : value) {
    switch (character) {
      case '"': escaped += "\\\""; break;
      case '\\': escaped += "\\\\"; break;
      case '\b': escaped += "\\b"; break;
      case '\f': escaped += "\\f"; break;
      case '\n': escaped += "\\n"; break;
      case '\r': escaped += "\\r"; break;
      case '\t': escaped += "\\t"; break;
      default:
        if (static_cast<unsigned char>(character) < 0x20) {
          char buffer[7] = {};
          std::snprintf(buffer, sizeof(buffer), "\\u%04x",
                        static_cast<unsigned char>(character));
          escaped += buffer;
        } else {
          escaped += character;
        }
        break;
    }
  }
  return escaped;
}

int exit_code_for(rmc::Status status) {
  switch (status) {
    case rmc::Status::Valid: return 0;
    case rmc::Status::Invalid: return 1;
    case rmc::Status::Unsupported: return 2;
    case rmc::Status::LimitExceeded:
    case rmc::Status::IoError:
    case rmc::Status::InvalidArgument:
    case rmc::Status::InternalError:
    default: return 3;
  }
}

void print_human(const std::string& path, const rmc::Result& result) {
  std::printf("%s: %s\n", path.c_str(), rmc::describe(result).c_str());
}

void print_json(const std::string& path, const rmc::Result& result) {
  std::printf(
      "{\"path\":\"%s\",\"status\":\"%s\",\"reason\":\"%s\",\"valid\":%s,"
      "\"file_size\":%llu,\"sections\":%llu,\"program_headers\":%llu,"
      "\"relocations\":%llu,\"issue_count\":%u,\"scratch_reserved\":%llu,"
      "\"scratch_limit\":%llu,\"message\":\"%s\"}\n",
      json_escape(path).c_str(), rmc::to_string(result.status),
      rmc::to_string(result.reason), result.valid() ? "true" : "false",
      static_cast<unsigned long long>(result.file_size),
      static_cast<unsigned long long>(result.section_count),
      static_cast<unsigned long long>(result.program_header_count),
      static_cast<unsigned long long>(result.relocation_count),
      result.issue_count,
      static_cast<unsigned long long>(result.scratch_reserved),
      static_cast<unsigned long long>(result.scratch_limit),
      json_escape(rmc::describe(result)).c_str());
}

void print_usage(const char* program) {
  std::fprintf(stderr,
               "Usage: %s [options] ELF [ELF...]\n"
               "Options:\n"
               "  --json                     Print JSON results\n"
               "  --max-scratch-bytes N       Hard scratch budget (default 4 MiB, cap 64 MiB)\n"
               "  --no-overlaps              Disable section overlap checks\n"
               "  --no-segments              Disable program-header mapping checks\n"
               "  -h, --help                 Show this help\n",
               program);
}

}  // namespace

int main(int argc, char** argv) {
  rmc::Options options;
  bool json_output = false;
  std::vector<std::string> paths;

  for (int index = 1; index < argc; ++index) {
    const std::string argument = argv[index];
    if (argument == "-h" || argument == "--help") {
      print_usage(argv[0]);
      return 0;
    }
    if (argument == "--json") {
      json_output = true;
    } else if (argument == "--no-overlaps") {
      options.check_overlaps = false;
    } else if (argument == "--no-segments") {
      options.check_segments = false;
    } else if (argument == "--max-scratch-bytes") {
      if (index + 1 >= argc) {
        std::fprintf(stderr, "missing value for --max-scratch-bytes\n");
        return 64;
      }
      char* end = nullptr;
      const unsigned long long value = std::strtoull(argv[++index], &end, 10);
      if (end == argv[index] || *end != '\0') {
        std::fprintf(stderr, "invalid --max-scratch-bytes value\n");
        return 64;
      }
      options.max_scratch_bytes = static_cast<uint64_t>(value);
    } else if (argument.rfind("--max-scratch-bytes=", 0) == 0) {
      const std::string value_text = argument.substr(
          std::string("--max-scratch-bytes=").size());
      char* end = nullptr;
      const unsigned long long value = std::strtoull(value_text.c_str(), &end, 10);
      if (end == value_text.c_str() || *end != '\0') {
        std::fprintf(stderr, "invalid --max-scratch-bytes value\n");
        return 64;
      }
      options.max_scratch_bytes = static_cast<uint64_t>(value);
    } else if (argument == "--") {
      for (++index; index < argc; ++index) {
        paths.emplace_back(argv[index]);
      }
      break;
    } else if (!argument.empty() && argument[0] == '-') {
      std::fprintf(stderr, "unknown option: %s\n", argument.c_str());
      print_usage(argv[0]);
      return 64;
    } else {
      paths.push_back(argument);
    }
  }

  if (paths.empty()) {
    print_usage(argv[0]);
    return 64;
  }

  int aggregate_exit = 0;
  for (const std::string& path : paths) {
    const rmc::Result result = rmc::validate_file(path.c_str(), options);
    if (json_output) {
      print_json(path, result);
    } else {
      print_human(path, result);
    }
    const int code = exit_code_for(result.status);
    if (code == 1) {
      aggregate_exit = 1;
    } else if (code == 2 && aggregate_exit != 1) {
      aggregate_exit = 2;
    } else if (code == 3 && aggregate_exit == 0) {
      aggregate_exit = 3;
    }
  }
  return aggregate_exit;
}
