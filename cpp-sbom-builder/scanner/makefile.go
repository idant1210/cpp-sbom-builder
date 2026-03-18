package scanner

import (
	"bufio"
	"cpp-sbom-builder/model"
	"os"
	"regexp"
	"strings"
)

// MakefileStrategy extracts -l<lib> flags from Makefiles.
type MakefileStrategy struct{}

func (makefileStrategy *MakefileStrategy) Name() string { return "makefile" }

var reLibFlag = regexp.MustCompile(`-l(\w+)`)

// libAliases maps raw -l<name> values to canonical component names.
var libAliases = map[string]string{
	"ssl":     "openssl",
	"crypto":  "openssl",
	"fmt":     "fmt",
	"z":       "zlib",
	"bz2":     "bzip2",
	"curl":    "curl",
	"xml2":    "libxml2",
	"sqlite3": "sqlite3",
}

// systemLibs are low-level OS/runtime libraries that are not SBOM components.
var systemLibs = map[string]bool{
	"pthread": true, "m": true, "c": true, "dl": true,
	"rt": true, "stdc++": true, "gcc_s": true,
}

func (makefileStrategy *MakefileStrategy) Scan(root string) ([]model.Component, error) {
	paths, err := collectMatchingFiles(root, func(filename string) bool {
		return filename == "Makefile" || filename == "makefile" || filename == "GNUmakefile"
	})
	if err != nil {
		return nil, err
	}
	return processFilesParallel(paths, parseMakefileFile), nil
}

func parseMakefileFile(filePath string) []model.Component {
	file, err := os.Open(filePath)
	if err != nil {
		return nil
	}
	defer file.Close()

	var components []model.Component
	lineScanner := bufio.NewScanner(file)
	for lineScanner.Scan() {
		line := lineScanner.Text()
		for _, libMatch := range reLibFlag.FindAllStringSubmatch(line, -1) {
			rawLib := libMatch[1]
			if systemLibs[rawLib] {
				continue
			}
			name := strings.ToLower(rawLib)
			if alias, hasAlias := libAliases[name]; hasAlias {
				name = alias
			}
			components = append(components, model.Component{
				Name:    name,
				Sources: []string{"makefile"},
			})
		}
	}
	return components
}
