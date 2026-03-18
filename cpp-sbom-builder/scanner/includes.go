package scanner

import (
	"bufio"
	"cpp-sbom-builder/model"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// IncludesStrategy detects third-party dependencies by scanning #include
// directives in C/C++ source and header files. It also inspects the
// third_party/ directory (if present) for vendored libraries.
type IncludesStrategy struct{}

func (includesStrategy *IncludesStrategy) Name() string { return "includes" }

var reInclude = regexp.MustCompile(`^\s*#\s*include\s*[<"]([^>"]+)[>"]`)

// stdlibHeaders is the set of well-known C++ / C standard library headers.
var stdlibHeaders = map[string]bool{
	"iostream": true, "vector": true, "string": true, "map": true,
	"set": true, "algorithm": true, "memory": true, "functional": true,
	"utility": true, "type_traits": true, "stdexcept": true, "cassert": true,
	"cstdlib": true, "cstring": true, "cstdio": true, "thread": true,
	"mutex": true, "chrono": true, "fstream": true, "sstream": true,
	"bitset": true, "deque": true, "list": true, "queue": true,
	"stack": true, "tuple": true, "variant": true, "optional": true,
	"any": true, "array": true, "numeric": true, "limits": true,
	"climits": true, "cmath": true, "complex": true, "iterator": true,
	"regex": true, "random": true, "atomic": true, "condition_variable": true,
	"future": true, "exception": true, "typeinfo": true, "new": true,
	"initializer_list": true, "ostream": true, "istream": true,
	"unordered_map": true, "unordered_set": true, "forward_list": true,
	"numeric_limits": true, "cstdint": true, "cinttypes": true,
	"cerrno": true, "csignal": true, "ctime": true, "clocale": true,
	"cwchar": true, "cwctype": true, "codecvt": true, "locale": true,
	"valarray": true, "span": true, "ranges": true, "concepts": true,
	"coroutine": true, "format": true, "numbers": true, "bit": true,
	"compare": true, "version": true, "source_location": true,
	"stop_token": true, "semaphore": true, "latch": true, "barrier": true,
	// C compat headers
	"assert.h": true, "stdio.h": true, "stdlib.h": true, "string.h": true,
	"math.h": true, "time.h": true, "errno.h": true, "float.h": true,
	"limits.h": true, "locale.h": true, "setjmp.h": true, "signal.h": true,
	"stdarg.h": true, "stddef.h": true, "stdint.h": true, "inttypes.h": true,
	"stdbool.h": true, "wchar.h": true, "wctype.h": true,
	// POSIX / system headers (not package-manager deps)
	"unistd.h": true, "fcntl.h": true, "sys/types.h": true,
	"sys/stat.h": true, "sys/socket.h": true, "netinet/in.h": true,
	"arpa/inet.h": true, "netdb.h": true, "pthread.h": true,
	"dirent.h": true, "dlfcn.h": true, "windows.h": true,
	"winbase.h": true, "winsock2.h": true, "ws2tcpip.h": true,
}

// singleFileLibraries maps known header-only single-file libraries to their
// canonical component names. These are typically included without a path
// prefix (e.g. #include "json.hpp") so the normal first-segment logic misses them.
var singleFileLibraries = map[string]string{
	"json.hpp":                "nlohmann-json",
	"catch.hpp":               "catch2",
	"catch_amalgamated.hpp":   "catch2",
	"doctest.h":               "doctest",
	"stb_image.h":             "stb",
	"stb_image_write.h":       "stb",
	"stb_truetype.h":          "stb",
	"rang.hpp":                "rang",
	"indicators.hpp":          "indicators",
	"argh.h":                  "argh",
	"cxxopts.hpp":             "cxxopts",
	"CLI11.hpp":               "cli11",
	"sole.hpp":                "sole",
	"tinyxml2.h":              "tinyxml2",
	"miniz.h":                 "miniz",
}

// cppSourceExts is the set of file extensions scanned for includes.
var cppSourceExts = map[string]bool{
	".cpp": true, ".cc": true, ".c": true, ".h": true, ".hpp": true, ".cxx": true,
}

func (includesStrategy *IncludesStrategy) Scan(root string) ([]model.Component, error) {
	// Phase 1 (sequential): walk every file in the project to build a lookup
	// table used for internal-path resolution. This must complete before any
	// parallel processing starts because goroutines will read this map.
	allProjectFiles := buildAllFilesIndex(root)

	// isInternal returns true if includePath resolves to a file that lives
	// inside the project (i.e. it is not a third-party header).
	isInternal := func(includePath string) bool {
		if allProjectFiles[includePath] {
			return true
		}
		for _, searchRoot := range []string{"include", "src", "internal"} {
			if allProjectFiles[searchRoot+"/"+includePath] {
				return true
			}
		}
		// Suffix match handles arbitrary include roots inside the project.
		suffix := "/" + includePath
		for projectFile := range allProjectFiles {
			if strings.HasSuffix(projectFile, suffix) {
				return true
			}
		}
		return false
	}

	// Phase 2 (parallel): collect C++ source file paths, then process each
	// file concurrently. The allProjectFiles map is read-only at this point.
	sourcePaths, err := collectMatchingFiles(root, func(filename string) bool {
		return cppSourceExts[strings.ToLower(filepath.Ext(filename))]
	})
	if err != nil {
		return nil, err
	}

	components := processFilesParallel(sourcePaths, func(filePath string) []model.Component {
		return parseCppFile(filePath, isInternal)
	})

	// Phase 3: detect vendored libraries from the third_party/ directory.
	thirdPartyDir := filepath.Join(root, "third_party")
	if entries, readErr := os.ReadDir(thirdPartyDir); readErr == nil {
		for _, entry := range entries {
			if entry.IsDir() {
				components = append(components, model.Component{
					Name:    strings.ToLower(entry.Name()),
					Sources: []string{"includes"},
				})
			}
		}
	}

	return components, nil
}

// buildAllFilesIndex walks the entire project tree (without skipping any
// directories) and returns a set of all relative file paths.
func buildAllFilesIndex(root string) map[string]bool {
	allFiles := make(map[string]bool)
	filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return nil
		}
		rel, relErr := filepath.Rel(root, path)
		if relErr != nil {
			return nil
		}
		allFiles[filepath.ToSlash(rel)] = true
		return nil
	})
	return allFiles
}

// parseCppFile scans a single C++ source file for third-party #include
// directives and returns the detected components.
func parseCppFile(filePath string, isInternal func(string) bool) []model.Component {
	file, err := os.Open(filePath)
	if err != nil {
		return nil
	}
	defer file.Close()

	var components []model.Component
	lineScanner := bufio.NewScanner(file)
	for lineScanner.Scan() {
		includeMatch := reInclude.FindStringSubmatch(lineScanner.Text())
		if includeMatch == nil {
			continue
		}
		includePath := includeMatch[1]

		// 1. Check for known single-file header-only libraries before
		// applying the single-token skip rule (e.g. #include "json.hpp").
		if canonicalName, isSingleFile := singleFileLibraries[includePath]; isSingleFile {
			components = append(components, model.Component{
				Name:    canonicalName,
				Sources: []string{"includes"},
			})
			continue
		}

		// Determine the first path segment (e.g. "boost" from "boost/asio.hpp").
		firstSegment := includePath
		if slashIdx := strings.IndexByte(firstSegment, '/'); slashIdx >= 0 {
			firstSegment = firstSegment[:slashIdx]
		}

		// 2. Skip known stdlib / system headers.
		if stdlibHeaders[firstSegment] || stdlibHeaders[includePath] {
			continue
		}
		// Single-token includes with no slash are treated as stdlib/system.
		if !strings.ContainsRune(includePath, '/') {
			continue
		}

		// 3. Skip headers that resolve to a file inside the project.
		if isInternal(includePath) {
			continue
		}

		// 4. Third-party: first path segment is the component name.
		components = append(components, model.Component{
			Name:    strings.ToLower(firstSegment),
			Sources: []string{"includes"},
		})
	}
	return components
}
