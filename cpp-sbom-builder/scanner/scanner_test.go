package scanner

import (
	"testing"
)

func TestRunAgainstFixture(t *testing.T) {
	components, err := Run("../../cpp-sbom-test")
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}

	// Index by name for easy lookup.
	byName := make(map[string]struct {
		version string
		sources map[string]bool
	})
	for _, c := range components {
		srcs := make(map[string]bool)
		for _, s := range c.Sources {
			srcs[s] = true
		}
		byName[c.Name] = struct {
			version string
			sources map[string]bool
		}{c.Version, srcs}
	}

	// Assert all 5 expected components are present.
	expected := []string{"openssl", "fmt", "boost", "spdlog", "googletest"}
	for _, name := range expected {
		if _, ok := byName[name]; !ok {
			t.Errorf("expected component %q not found in results", name)
		}
	}

	// Assert correct versions for openssl and fmt.
	if v := byName["openssl"].version; v != "1.1.1" {
		t.Errorf("openssl: expected version 1.1.1, got %q", v)
	}
	if v := byName["fmt"].version; v != "9.1.0" {
		t.Errorf("fmt: expected version 9.1.0, got %q", v)
	}

	t.Logf("Detected %d components:", len(components))
	for _, c := range components {
		t.Logf("  %-20s version=%-10s sources=%v", c.Name, c.Version, c.Sources)
	}
}
