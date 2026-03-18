package scanner

import (
	"bufio"
	"cpp-sbom-builder/model"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// Compiled once at package level for performance.
var (
	// Matches: #define XXXX_VERSION "1.2.3" or #define XXXX_VERSION_STRING "v1.2.3"
	reVersionStringMacro = regexp.MustCompile(`(?i)#\s*define\s+\w+VERSION\w*\s+"([^"]+)"`)

	// Matches numeric MAJOR / MINOR / PATCH macros, e.g:
	//   #define SPDLOG_VER_MAJOR 1
	//   #define BOOST_VERSION_MAJOR 1
	reVersionMajorMacro = regexp.MustCompile(`(?i)#\s*define\s+\w+_VER(?:SION)?_MAJOR\s+(\d+)`)
	reVersionMinorMacro = regexp.MustCompile(`(?i)#\s*define\s+\w+_VER(?:SION)?_MINOR\s+(\d+)`)
	reVersionPatchMacro = regexp.MustCompile(`(?i)#\s*define\s+\w+_VER(?:SION)?_PATCH\s+(\d+)`)

	// Matches the VERSION argument inside a CMake project() call (may span lines
	// because [^)]* already matches newlines).
	reCMakeProjectVersion = regexp.MustCompile(`(?i)project\s*\([^)]*\bVERSION\s+([\d]+\.[\d]+[.\d]*)`)

	// Extracts the first x.y[.z…] token from an arbitrary string.
	reVersionLike = regexp.MustCompile(`\d+\.\d+[\d.]*`)

	// Parses fields from a .gitmodules file.
	reGitModulePath   = regexp.MustCompile(`^\s*path\s*=\s*(.+)`)
	reGitModuleBranch = regexp.MustCompile(`^\s*branch\s*=\s*(.+)`)
)

// resolveVersions fills in missing versions for components that were detected
// without one (e.g. via #include scanning only). It tries three methods in
// order and stops at the first success for each component.
func resolveVersions(root string, components []model.Component) []model.Component {
	for idx := range components {
		if components[idx].Version != "" {
			continue
		}
		componentName := components[idx].Name

		if version := detectVersionFromMacros(root, componentName); version != "" {
			logf("  [version]    %s — resolved %s via header macros", componentName, version)
			components[idx].Version = version
			continue
		}
		if version := detectVersionFromFiles(root, componentName); version != "" {
			logf("  [version]    %s — resolved %s via version file", componentName, version)
			components[idx].Version = version
			continue
		}
		if version := detectVersionFromGitModules(root, componentName); version != "" {
			logf("  [version]    %s — resolved %s via git submodule", componentName, version)
			components[idx].Version = version
			continue
		}
		logf("  [version]    %s — no version found", componentName)
	}
	return components
}

// candidateVendorDirs returns directories within the project where the named
// component might be vendored (third_party/, vendor/, external/, deps/).
func candidateVendorDirs(root, componentName string) []string {
	searchRoots := []string{"third_party", "vendor", "external", "deps"}
	var dirs []string
	for _, searchRoot := range searchRoots {
		candidate := filepath.Join(root, searchRoot, componentName)
		if info, err := os.Stat(candidate); err == nil && info.IsDir() {
			dirs = append(dirs, candidate)
		}
	}
	return dirs
}

// --- Method 1: version macros in header files ---

// detectVersionFromMacros scans header files inside the component's vendor
// directory for #define macros that encode the library version.
func detectVersionFromMacros(root, componentName string) string {
	for _, vendorDir := range candidateVendorDirs(root, componentName) {
		if version := scanDirForVersionMacros(vendorDir); version != "" {
			return version
		}
	}
	return ""
}

// scanDirForVersionMacros walks a directory and returns the first version
// string found in any header file, stopping the walk as soon as one is found.
func scanDirForVersionMacros(dir string) string {
	var foundVersion string
	filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() || foundVersion != "" {
			return nil
		}
		ext := strings.ToLower(filepath.Ext(path))
		if ext != ".h" && ext != ".hpp" {
			return nil
		}
		if version := scanFileForVersionMacros(path); version != "" {
			foundVersion = version
			return filepath.SkipAll
		}
		return nil
	})
	return foundVersion
}

// scanFileForVersionMacros reads a single header file and looks for version
// macros in two forms: a quoted string or separate MAJOR/MINOR/PATCH integers.
func scanFileForVersionMacros(filePath string) string {
	file, err := os.Open(filePath)
	if err != nil {
		return ""
	}
	defer file.Close()

	var major, minor, patch string
	lineScanner := bufio.NewScanner(file)
	for lineScanner.Scan() {
		line := lineScanner.Text()

		// Form 1: #define XXXX_VERSION "1.2.3"
		if match := reVersionStringMacro.FindStringSubmatch(line); match != nil {
			if extracted := reVersionLike.FindString(match[1]); extracted != "" {
				return extracted
			}
		}

		// Form 2: separate MAJOR / MINOR / PATCH macros.
		if match := reVersionMajorMacro.FindStringSubmatch(line); match != nil {
			major = match[1]
		}
		if match := reVersionMinorMacro.FindStringSubmatch(line); match != nil {
			minor = match[1]
		}
		if match := reVersionPatchMacro.FindStringSubmatch(line); match != nil {
			patch = match[1]
		}
	}

	if major != "" && minor != "" {
		if patch != "" {
			return major + "." + minor + "." + patch
		}
		return major + "." + minor
	}
	return ""
}

// --- Method 2: version metadata files adjacent to the component ---

// detectVersionFromFiles looks for plain VERSION / version.txt files and
// CMakeLists.txt project() declarations inside the component's vendor directory.
func detectVersionFromFiles(root, componentName string) string {
	for _, vendorDir := range candidateVendorDirs(root, componentName) {
		for _, versionFilename := range []string{"VERSION", "version.txt", "version"} {
			if version := readFirstVersionLine(filepath.Join(vendorDir, versionFilename)); version != "" {
				return version
			}
		}
		if version := extractVersionFromCMakeFile(filepath.Join(vendorDir, "CMakeLists.txt")); version != "" {
			return version
		}
	}
	return ""
}

// readFirstVersionLine reads a plain-text version file and returns the first
// line that contains a recognisable version token (e.g. "1.13.0").
func readFirstVersionLine(filePath string) string {
	data, err := os.ReadFile(filePath)
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if version := reVersionLike.FindString(line); version != "" {
			return version
		}
	}
	return ""
}

// extractVersionFromCMakeFile finds the VERSION argument inside a CMake
// project() call, which may span multiple lines.
func extractVersionFromCMakeFile(cmakePath string) string {
	data, err := os.ReadFile(cmakePath)
	if err != nil {
		return ""
	}
	if match := reCMakeProjectVersion.FindSubmatch(data); match != nil {
		return string(match[1])
	}
	return ""
}

// --- Method 3: git submodule branch / tag ---

// detectVersionFromGitModules parses .gitmodules at the project root and
// looks for a submodule whose path contains the component name. If its
// branch field looks like a version tag (e.g. "v1.13.0"), that version
// is returned.
func detectVersionFromGitModules(root, componentName string) string {
	gitModulesPath := filepath.Join(root, ".gitmodules")
	file, err := os.Open(gitModulesPath)
	if err != nil {
		return ""
	}
	defer file.Close()

	var currentPath, currentBranch string

	flushSubmodule := func() string {
		if strings.Contains(currentPath, componentName) && currentBranch != "" {
			if version := reVersionLike.FindString(currentBranch); version != "" {
				return version
			}
		}
		return ""
	}

	lineScanner := bufio.NewScanner(file)
	for lineScanner.Scan() {
		line := lineScanner.Text()

		if strings.HasPrefix(strings.TrimSpace(line), "[submodule") {
			if version := flushSubmodule(); version != "" {
				return version
			}
			currentPath = ""
			currentBranch = ""
			continue
		}

		if match := reGitModulePath.FindStringSubmatch(line); match != nil {
			currentPath = strings.TrimSpace(match[1])
		}
		if match := reGitModuleBranch.FindStringSubmatch(line); match != nil {
			currentBranch = strings.TrimSpace(match[1])
		}
	}

	// Handle the last submodule block in the file.
	return flushSubmodule()
}
