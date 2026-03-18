# cpp-sbom-builder

A CLI tool written in Go that scans a C++ project and produces a Software Bill of Materials (SBOM) in **CycloneDX 1.4** or **SPDX 2.3** JSON format. It works without build system integration — no compilation of the target project required.

---

## How it works

The tool runs six detection strategies concurrently, each targeting a different artifact type:

| Strategy | File | What it extracts |
|----------|------|-----------------|
| CMake | `CMakeLists.txt` | `find_package(...)`, `target_link_libraries(...)` |
| Conan | `conanfile.txt` | `[requires]` block (name/version) |
| vcpkg | `vcpkg.json` | `dependencies` array |
| pkg-config | `*.pc` | `Name`, `Version` fields |
| Makefile | `Makefile` | `-l<lib>` flags |
| C++ includes | `*.cpp`, `*.h`, `*.hpp` | `#include` directives + `third_party/` subdirs |

Results are deduplicated by component name. If multiple strategies detect the same dependency, their sources are merged and the highest-priority version is kept (conan > vcpkg > pkgconfig > cmake > makefile > includes). For components with no version from any manifest, the tool attempts version detection via header macros, adjacent version files, and git submodule tags.

---

## Build

**Linux / macOS**
```bash
cd cpp-sbom-builder
go build -o cpp-sbom-builder .
```

**Windows**
```bash
cd cpp-sbom-builder
go build -o cpp-sbom-builder.exe .
```

> Requires Go. Git is only needed if scanning a remote URL (see below).

---

## Run against the included sample project

The `cpp-sbom-test/` directory is a hand-crafted C++ fixture with intentionally redundant dependency declarations across multiple package managers — designed to exercise all strategies and test deduplication.

**Linux / macOS**
```bash
# CycloneDX output (default), saved to sbom.json
./cpp-sbom-builder ../cpp-sbom-test

# SPDX output
./cpp-sbom-builder --format spdx --output sbom.spdx.json ../cpp-sbom-test
```

**Windows**
```bash
.\cpp-sbom-builder.exe ..\cpp-sbom-test
.\cpp-sbom-builder.exe --format spdx --output sbom.spdx.json ..\cpp-sbom-test
```

Expected output — five components detected:

| Name | Version | Detected by |
|------|---------|-------------|
| boost | — | cmake, vcpkg, includes |
| fmt | 9.1.0 | cmake, conan, vcpkg, makefile, includes |
| googletest | — | includes |
| openssl | 1.1.1 | cmake, conan, vcpkg, pkgconfig, makefile, includes |
| spdlog | — | vcpkg, includes |

---

## Run against a real open source project

The tool accepts a local path or a remote Git URL. When given a URL it performs a shallow clone, scans, then deletes the clone automatically.

```bash
# Scan cpr (C++ HTTP library — uses CMake + Conan + vcpkg)
./cpp-sbom-builder https://github.com/libcpr/cpr

# Scan spdlog
./cpp-sbom-builder https://github.com/gabime/spdlog
```

---

## Run the tests

```bash
cd cpp-sbom-builder
go test ./...
```

The test runs the scanner against `../cpp-sbom-test` and asserts that all five expected components are present with the correct versions for `openssl` and `fmt`.

---

## Guiding questions

### False positives and inaccuracies

Without a compiler, classification relies on three heuristics:

- **stdlib** — matched against a hardcoded list of ~80 known C/C++ and POSIX headers. Single-token includes with no `/` are also treated as stdlib.
- **internal** — the tool builds a full index of every file in the project tree and checks whether the include path resolves under any common root (`include/`, `src/`, `internal/`). If it resolves to a real project file it is skipped.
- **third-party** — everything else. The first path segment becomes the component name.

Known remaining inaccuracies:
- Conditional `#ifdef` includes are always emitted regardless of platform/config
- Custom `-I` compiler include paths are unknown without `compile_commands.json`
- CMake namespace targets (`MyCompany::Utils`) are filtered out unless backed by a matching `find_package` call in the same file

### Version detection from headers only

When no manifest provides a version, the tool tries three fallbacks in order:
1. **Header macros** — scans vendored headers for `#define XXXX_VERSION "x.y.z"` or separate `_MAJOR`/`_MINOR`/`_PATCH` macros
2. **Version files** — looks for `VERSION`, `version.txt`, or `project(VERSION x.y.z)` in the component's vendor directory
3. **Git submodule tags** — parses `.gitmodules` and extracts the `branch` field when it looks like a version tag (e.g. `v1.13.0`)

### Performance on a 10 GB monorepo

The current architecture is parallel at two levels: all six strategies run concurrently, and within each strategy files are processed by a worker pool sized to `runtime.NumCPU()`. This handles moderate-scale projects well.

For a true 10 GB monorepo the remaining bottleneck is the sequential `filepath.Walk` inside each strategy. The pragmatic fix is a parallel directory walker combined with an incremental file index cache (invalidated by mtime) so unchanged files are not re-scanned on subsequent runs.

On parsing approach: **regex** is used throughout. It is the right tradeoff here — fast enough for file-at-a-time processing, precise enough for the line-oriented patterns we target (`#include`, `find_package`, `-l<lib>`). A full C++ AST parser would eliminate false positives from conditional includes but adds significant complexity and a compiler toolchain dependency. It is only worth considering if false-positive rate becomes an operational problem in practice.
