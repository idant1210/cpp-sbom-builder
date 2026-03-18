package scanner

import (
	"bufio"
	"cpp-sbom-builder/model"
	"os"
	"regexp"
	"strings"
)

// CMakeStrategy extracts dependencies from CMakeLists.txt files.
type CMakeStrategy struct{}

func (cmake *CMakeStrategy) Name() string { return "cmake" }

var (
	reFindPackage    = regexp.MustCompile(`(?i)find_package\s*\(\s*(\w+)`)
	reTargetLinkLibs = regexp.MustCompile(`(?i)target_link_libraries\s*\(([^)]+)\)`)
	reNamespacedLib  = regexp.MustCompile(`(\w+)::`)
)

// skipDirs contains directory names to skip during all file walks.
var skipDirs = map[string]bool{
	"build": true, ".git": true, ".cache": true,
	"CMakeFiles": true, "_deps": true, "node_modules": true,
}

// cmakeToolPackages are CMake utility modules that resolve build tools or
// system facilities — not third-party library dependencies.
var cmakeToolPackages = map[string]bool{
	"pkgconfig": true, "threads": true, "git": true,
	"python3": true, "python": true, "perl": true,
	"doxygen": true, "graphviz": true, "latex": true,
	"java": true, "ruby": true, "tcl": true,
	"cmake": true, "cpack": true, "ctest": true,
}

func (cmake *CMakeStrategy) Scan(root string) ([]model.Component, error) {
	paths, err := collectMatchingFiles(root, func(filename string) bool {
		return filename == "CMakeLists.txt"
	})
	if err != nil {
		return nil, err
	}
	return processFilesParallel(paths, parseCMakeFile), nil
}

func parseCMakeFile(filePath string) []model.Component {
	file, err := os.Open(filePath)
	if err != nil {
		return nil
	}
	defer file.Close()

	// Buffer all lines so we can do two passes without re-opening the file.
	var lines []string
	lineScanner := bufio.NewScanner(file)
	for lineScanner.Scan() {
		lines = append(lines, lineScanner.Text())
	}

	// Pass 1: collect every find_package name (excluding tool packages).
	// These are the authoritative set of real dependencies declared in this file.
	foundPackages := make(map[string]bool)
	for _, line := range lines {
		if match := reFindPackage.FindStringSubmatch(line); match != nil {
			name := strings.ToLower(match[1])
			if !cmakeToolPackages[name] {
				foundPackages[name] = true
			}
		}
	}

	// Emit one component per found package.
	var components []model.Component
	for name := range foundPackages {
		components = append(components, model.Component{
			Name:    name,
			Sources: []string{"cmake"},
		})
	}

	// Pass 2: scan target_link_libraries for Namespace::Target entries.
	// Only emit a namespace-derived component if it matches a find_package
	// name from this file — this prevents internal targets like
	// MyCompany::Utils from being misidentified as third-party deps.
	for _, line := range lines {
		if match := reTargetLinkLibs.FindStringSubmatch(line); match != nil {
			for _, nsMatch := range reNamespacedLib.FindAllStringSubmatch(match[1], -1) {
				name := strings.ToLower(nsMatch[1])
				if cmakeToolPackages[name] || foundPackages[name] {
					// Tool package or already emitted from find_package — skip.
					continue
				}
				// Unknown namespace: skip to avoid false positives.
				// (will be caught by find_package in the parent or sibling file)
			}
		}
	}

	return components
}
