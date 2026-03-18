package scanner

import (
	"bufio"
	"cpp-sbom-builder/model"
	"os"
	"path/filepath"
	"strings"
)

// ConanStrategy extracts dependencies from conanfile.txt.
type ConanStrategy struct{}

func (c *ConanStrategy) Name() string { return "conan" }

func (c *ConanStrategy) Scan(root string) ([]model.Component, error) {
	conanFile := filepath.Join(root, "conanfile.txt")
	f, err := os.Open(conanFile)
	if err != nil {
		// File not present — not an error.
		return nil, nil
	}
	defer f.Close()

	var components []model.Component
	inRequires := false

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())

		if strings.HasPrefix(line, "[") {
			inRequires = strings.EqualFold(line, "[requires]")
			continue
		}
		if !inRequires || line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		// Format: name/version or name/version@user/channel
		parts := strings.SplitN(line, "/", 2)
		name := strings.ToLower(strings.TrimSpace(parts[0]))
		version := ""
		if len(parts) == 2 {
			// Strip channel suffix: "1.1.1@user/channel" → "1.1.1"
			version = strings.SplitN(strings.TrimSpace(parts[1]), "@", 2)[0]
		}
		if name != "" {
			components = append(components, model.Component{
				Name:    name,
				Version: version,
				Sources: []string{"conan"},
			})
		}
	}
	return components, nil
}
