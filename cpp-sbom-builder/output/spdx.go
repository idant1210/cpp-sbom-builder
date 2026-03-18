package output

import (
	"cpp-sbom-builder/model"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
)

type spdxPackage struct {
	SPDXID          string `json:"SPDXID"`
	Name            string `json:"name"`
	VersionInfo     string `json:"versionInfo,omitempty"`
	DownloadLocation string `json:"downloadLocation"`
	FilesAnalyzed   bool   `json:"filesAnalyzed"`
}

type spdxDocument struct {
	SPDXVersion       string        `json:"spdxVersion"`
	DataLicense       string        `json:"dataLicense"`
	SPDXID            string        `json:"SPDXID"`
	Name              string        `json:"name"`
	DocumentNamespace string        `json:"documentNamespace"`
	Packages          []spdxPackage `json:"packages"`
}

// RenderSPDX produces an SPDX 2.3 JSON document.
func RenderSPDX(projectRoot string, components []model.Component) ([]byte, error) {
	projectName := filepath.Base(projectRoot)

	var packages []spdxPackage
	for _, c := range components {
		// SPDX IDs must be unique and contain only letters, numbers, '.', and '-'.
		spdxID := "SPDXRef-" + sanitizeSPDXID(c.Name)
		packages = append(packages, spdxPackage{
			SPDXID:           spdxID,
			Name:             c.Name,
			VersionInfo:      c.Version,
			DownloadLocation: "NOASSERTION",
			FilesAnalyzed:    false,
		})
	}

	doc := spdxDocument{
		SPDXVersion:       "SPDX-2.3",
		DataLicense:       "CC0-1.0",
		SPDXID:            "SPDXRef-DOCUMENT",
		Name:              projectName,
		DocumentNamespace: fmt.Sprintf("https://example.org/sbom/%s-%s", projectName, newUUID()),
		Packages:          packages,
	}

	return json.MarshalIndent(doc, "", "  ")
}

// sanitizeSPDXID replaces characters not allowed in SPDX IDs with dashes.
func sanitizeSPDXID(name string) string {
	return strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '-' {
			return r
		}
		return '-'
	}, name)
}
