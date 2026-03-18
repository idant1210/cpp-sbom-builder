package scanner

import (
	"bufio"
	"cpp-sbom-builder/model"
	"os"
	"path/filepath"
	"strings"
)

// PkgConfigStrategy extracts dependencies from *.pc files within the project.
type PkgConfigStrategy struct{}

func (pkgConfig *PkgConfigStrategy) Name() string { return "pkgconfig" }

func (pkgConfig *PkgConfigStrategy) Scan(root string) ([]model.Component, error) {
	paths, err := collectMatchingFiles(root, func(filename string) bool {
		return filepath.Ext(filename) == ".pc"
	})
	if err != nil {
		return nil, err
	}
	return processFilesParallel(paths, parsePkgConfigFile), nil
}

func parsePkgConfigFile(filePath string) []model.Component {
	file, err := os.Open(filePath)
	if err != nil {
		return nil
	}
	defer file.Close()

	var name, version string
	lineScanner := bufio.NewScanner(file)
	for lineScanner.Scan() {
		line := lineScanner.Text()
		if strings.HasPrefix(line, "Name:") {
			name = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(line, "Name:")))
		} else if strings.HasPrefix(line, "Version:") {
			version = strings.TrimSpace(strings.TrimPrefix(line, "Version:"))
		}
	}

	if name == "" {
		return nil
	}
	return []model.Component{{
		Name:    name,
		Version: version,
		Sources: []string{"pkgconfig"},
	}}
}
