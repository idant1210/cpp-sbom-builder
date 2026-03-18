package model

import "strings"

// Component represents a detected third-party dependency.
type Component struct {
	Name    string   // normalized lowercase name
	Version string   // empty if unknown
	Sources []string // which strategies detected it
}

// sourcePriority defines version precedence (higher = preferred).
var sourcePriority = map[string]int{
	"conan":     6,
	"vcpkg":     5,
	"pkgconfig": 4,
	"cmake":     3,
	"makefile":  2,
	"includes":  1,
}

// Deduplicate merges components by normalized lowercase name, keeping the
// highest-priority version and unioning the source lists.
func Deduplicate(components []Component) []Component {
	type entry struct {
		version      string
		bestPriority int
		sources      []string
		sourceSet    map[string]bool
	}
	seen := make(map[string]*entry)

	for _, c := range components {
		name := strings.ToLower(strings.TrimSpace(c.Name))
		if name == "" {
			continue
		}

		e, ok := seen[name]
		if !ok {
			e = &entry{sourceSet: make(map[string]bool)}
			seen[name] = e
		}

		for _, s := range c.Sources {
			if !e.sourceSet[s] {
				e.sourceSet[s] = true
				e.sources = append(e.sources, s)
			}
		}

		if c.Version != "" {
			for _, s := range c.Sources {
				if p := sourcePriority[s]; p > e.bestPriority {
					e.version = c.Version
					e.bestPriority = p
				}
			}
		}
	}

	result := make([]Component, 0, len(seen))
	for name, e := range seen {
		result = append(result, Component{
			Name:    name,
			Version: e.version,
			Sources: e.sources,
		})
	}
	return result
}
