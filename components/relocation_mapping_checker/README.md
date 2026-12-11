# Relocation and Section Mapping Checker

A small, dependency-free C++17 component for the ELF loading path. It checks that
section headers, relocation tables, relocation offsets, symbol indices and `PT_LOAD`
mapping ranges agree before a loader maps memory or applies relocations.

The component is intentionally separate from the full LIEF object model. It reads only
the headers and table entries needed for the decision, uses bounded batch reads, and
never copies the complete input file.

## Scope

- ELF32 and ELF64, little-endian and big-endian.
- `ET_REL`, `ET_EXEC`, `ET_DYN` and other ELF types for structural checks.
- `SHT_REL` and `SHT_RELA` tables reached through section headers.
- Section file ranges, virtual ranges, alignment and overlap checks.
- `PT_LOAD` / `PT_DYNAMIC` mapping consistency when program headers are present.
- Relocation entry bounds, patch width by architecture/type and symbol-index bounds.
- C++ API, C ABI and `rmc_check` command-line tool.

The checker does not apply relocations and does not modify the input.

## Result semantics

| Status | Meaning | Loader action |
| --- | --- | --- |
| `valid` | All present section/relocation/mapping checks passed | Continue loading |
| `invalid` | Concrete inconsistency or malformed adversarial field was found | Reject the image |
| `unsupported` | This section-based check cannot make a decision, for example `e_shoff == 0` | Use the program-header/dynamic-loader path or another validator |
| `limit_exceeded` | The configured scratch budget or fixed hard ceiling was reached | Reject or retry with a different policy; do not grow the allocation |
| `io_error` | The byte source or file could not be read | Treat as unavailable/untrusted according to loader policy |
| `invalid_argument` | Null source, bad options or bad C ABI | Caller bug |
| `internal_error` | Unexpected internal failure | Fail closed |

`Reason` values identify the first rejected condition. The C ABI also returns a stable
numeric reason and a short message.

Overlap handling distinguishes ordinary allocated sections from TLS sections. TLS
sections have separate TLS storage and may share link-time addresses with ordinary
sections; that known ELF layout is not reported as a collision. Empty sections and
`SHT_NOBITS` file ranges are handled separately.

## C++ integration

```cpp
#include "rmc/relocation_mapping_checker.hpp"

rmc::Options options;
options.max_scratch_bytes = 4 * 1024 * 1024; // default; clamped to 64 MiB

const rmc::Result result = rmc::validate_file("/path/to/executable", options);
if (!result.valid()) {
  // result.status / result.reason / result.issues[0] are observable.
  return false;
}
```

For a loader that already has a mapped buffer or a custom byte source:

```cpp
const rmc::Result from_memory = rmc::validate_memory(base, size);

class LoaderByteSource final : public rmc::ByteSource {
public:
  uint64_t size() const override;
  bool read_exact(uint64_t offset, void* dst, size_t bytes) const override;
};

const rmc::Result from_source = rmc::validate(loader_source);
```

Every call owns its `Result` and scratch containers. There is no mutable global state,
so the same immutable source or file path can be validated concurrently.

## C integration

```c
#include "rmc/relocation_mapping_check_c.h"

rmc_options options;
rmc_options_init(&options);

rmc_result result;
int status = rmc_validate_file("/path/to/executable", &options, &result);
if (status != RMC_VALID) {
  /* result.reason and result.message are available. */
}
```

The C ABI is usable from C loaders, Rust FFI, Python `ctypes` or another runtime.

## Command line

```bash
cmake -S components/relocation_mapping_checker -B components/relocation_mapping_checker/build/cmake
cmake --build components/relocation_mapping_checker/build/cmake -j

components/relocation_mapping_checker/build/cmake/rmc_check --json /bin/cat
```

Exit codes are `0` valid, `1` invalid, `2` unsupported, and `3` for resource/I/O or
internal failures.

## Verification

Run the complete local check suite:

```bash
./components/relocation_mapping_checker/run_checks.sh
```

The script builds with CMake/CTest, runs the C API smoke test, and builds/runs the same
865-check suite with AddressSanitizer plus UndefinedBehaviorSanitizer and with
ThreadSanitizer.

The unit suite constructs deterministic ELF images and covers:

- A normal `ET_REL` object with `.text`, `.symtab`, `.strtab` and `.rela.text`.
- A normal `ET_DYN` layout with a `PT_LOAD`, `.data`, `.dynsym` and `.rela.dyn`.
- Overlapping sections.
- Out-of-range and `UINT64_MAX` relocation offsets.
- Forged symbol indices and relocation types.
- Tampered section count, section offset, entry size and section size.
- A missing section table.
- Truncated inputs and deterministic byte/word mutations.
- Scratch-budget rejection before oversized allocation and the 64 MiB hard ceiling.
- 16 threads concurrently validating files, immutable memory and a shared source.

The checker also accepts the system ELF smoke binary. On the measured `/bin/cat`
(`/usr/lib/cargo/bin/coreutils/cat`, 34 sections and 40,919 relocations), the default
run reserves about 67 KiB of tracked scratch memory and returns `valid`.

## Overhead comparison

`benchmarks/benchmark_lief.cpp` builds a deterministic ELF with a large `SHT_RELA`
table and compares this component with the existing LIEF ELF parse plus
`LIEF::ELF::check_layout` path. The benchmark enforces the same 1.15 overhead bound
against the LIEF parse/check median.

On this container with GCC 15, `-O3`, warm file cache and 21 median samples:

| Relocations | File size | RMC memory median | LIEF parse + layout median | RMC / LIEF |
| ---: | ---: | ---: | ---: | ---: |
| 100,000 | 3.45 MiB | 0.392 ms | 15.291 ms | 0.026 |
| 1,000,000 | 23.89 MiB | 4.254 ms | 135.836 ms | 0.031 |

The million-entry CLI run had a maximum resident set size of about 4.4 MiB and tracked
scratch usage of 66,068 bytes with the default 4 MiB budget. These measurements are
environment-specific, but the algorithm is linear and the component does not construct
per-relocation objects or copy the file.

## Memory and complexity

- Time: `O(sections log sections + relocations + headers)`.
- Heap: section records and an index array bounded by `max_scratch_bytes`; program
  headers and a 64 KiB relocation batch are counted in the same budget.
- Default scratch budget: 4 MiB.
- Hard maximum accepted request ceiling: 64 MiB; larger requests are clamped.
- Input file bytes are read through bounded `pread`/source calls; the file is never
  copied into a whole-file buffer.

The component is registered with the top-level LIEF build when `LIEF_TESTS=ON`; it can
also be built independently through its own CMake project.
