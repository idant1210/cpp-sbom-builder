package main

import (
	"cpp-sbom-builder/output"
	"cpp-sbom-builder/scanner"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"sort"
	"strings"
)

func main() {
	format := flag.String("format", "cyclonedx", "Output format: cyclonedx (default) or spdx")
	outFile := flag.String("output", "sbom.json", "Output file path")
	flag.Parse()

	if flag.NArg() < 1 {
		fmt.Fprintf(os.Stderr, "Usage: cpp-sbom-builder [--format cyclonedx|spdx] [--output path] <project-root|git-url>\n")
		os.Exit(1)
	}

	root := flag.Arg(0)

	// If the argument looks like a Git URL, clone it into a temp directory
	// and scan that instead. The temp directory is removed when we're done.
	if isGitURL(root) {
		clonedDir, cleanup, err := cloneRepository(root)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[sbom] clone error: %v\n", err)
			os.Exit(1)
		}
		defer cleanup()
		root = clonedDir
	}

	fmt.Fprintf(os.Stderr, "[sbom] scanning %s\n", root)

	components, err := scanner.Run(root)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[sbom] scan error: %v\n", err)
		os.Exit(1)
	}

	fmt.Fprintf(os.Stderr, "[sbom] scan complete — %d unique components detected\n", len(components))

	// Sort components by name for deterministic output.
	sort.Slice(components, func(i, j int) bool {
		return components[i].Name < components[j].Name
	})

	fmt.Fprintf(os.Stderr, "[sbom] rendering %s output\n", *format)

	var data []byte
	switch *format {
	case "spdx":
		data, err = output.RenderSPDX(root, components)
	default:
		data, err = output.RenderCycloneDX(components)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "[sbom] render error: %v\n", err)
		os.Exit(1)
	}

	if err := os.WriteFile(*outFile, data, 0644); err != nil {
		fmt.Fprintf(os.Stderr, "[sbom] write error: %v\n", err)
		os.Exit(1)
	}

	fmt.Fprintf(os.Stderr, "[sbom] output written to %s\n", *outFile)

	// Also print to stdout.
	fmt.Println(string(data))
}

// isGitURL returns true if the argument looks like a remote Git URL
// rather than a local directory path.
func isGitURL(arg string) bool {
	return strings.HasPrefix(arg, "https://") ||
		strings.HasPrefix(arg, "http://") ||
		strings.HasPrefix(arg, "git@")
}

// cloneRepository performs a shallow clone of the given URL into a temporary
// directory and returns the directory path along with a cleanup function.
// A shallow clone (--depth 1) fetches only the latest commit, which is
// significantly faster than a full clone for large repositories.
func cloneRepository(url string) (dir string, cleanup func(), err error) {
	tempDir, err := os.MkdirTemp("", "cpp-sbom-*")
	if err != nil {
		return "", nil, fmt.Errorf("failed to create temp directory: %w", err)
	}

	cleanup = func() {
		fmt.Fprintf(os.Stderr, "[sbom] cleaning up temporary clone at %s\n", tempDir)
		os.RemoveAll(tempDir)
	}

	fmt.Fprintf(os.Stderr, "[sbom] cloning %s (shallow)...\n", url)

	cmd := exec.Command("git", "clone", "--depth", "1", url, tempDir)
	cmd.Stdout = os.Stderr // show git output on stderr alongside our logs
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		os.RemoveAll(tempDir)
		return "", nil, fmt.Errorf("git clone failed: %w", err)
	}

	fmt.Fprintf(os.Stderr, "[sbom] clone complete\n")
	return tempDir, cleanup, nil
}
