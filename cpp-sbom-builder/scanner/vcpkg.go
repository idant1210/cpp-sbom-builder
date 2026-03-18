package scanner

import (
	"cpp-sbom-builder/model"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
)

// VcpkgStrategy extracts dependencies from vcpkg.json.
type VcpkgStrategy struct{}

func (v *VcpkgStrategy) Name() string { return "vcpkg" }

func (v *VcpkgStrategy) Scan(root string) ([]model.Component, error) {
	vcpkgFile := filepath.Join(root, "vcpkg.json")
	data, err := os.ReadFile(vcpkgFile)
	if err != nil {
		return nil, nil
	}

	var manifest struct {
		Dependencies []json.RawMessage `json:"dependencies"`
	}
	if err := json.Unmarshal(data, &manifest); err != nil {
		return nil, nil
	}

	var components []model.Component
	for _, raw := range manifest.Dependencies {
		// Dependency is either a plain string or an object with a "name" key.
		var name string
		if err := json.Unmarshal(raw, &name); err == nil {
			name = strings.ToLower(strings.TrimSpace(name))
		} else {
			var obj struct {
				Name string `json:"name"`
			}
			if err := json.Unmarshal(raw, &obj); err == nil {
				name = strings.ToLower(strings.TrimSpace(obj.Name))
			}
		}
		if name != "" {
			components = append(components, model.Component{
				Name:    name,
				Sources: []string{"vcpkg"},
			})
		}
	}
	return components, nil
}
