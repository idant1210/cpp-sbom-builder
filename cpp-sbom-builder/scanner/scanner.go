package scanner

import (
	"cpp-sbom-builder/model"
	"fmt"
	"os"
	"sync"
)

// Strategy is a single detection approach.
type Strategy interface {
	Name() string
	Scan(root string) ([]model.Component, error)
}

// all registered strategies.
var strategies = []Strategy{
	&CMakeStrategy{},
	&ConanStrategy{},
	&VcpkgStrategy{},
	&PkgConfigStrategy{},
	&MakefileStrategy{},
	&IncludesStrategy{},
}

// strategyResult holds the output of a single strategy execution.
type strategyResult struct {
	components []model.Component
}

// logf writes a formatted progress message to stderr so it does not
// interfere with the JSON written to stdout.
func logf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "[sbom] "+format+"\n", args...)
}

// Run executes all strategies concurrently against root, collects their
// results, and deduplicates the merged component list.
func Run(root string) ([]model.Component, error) {
	logf("launching %d strategies concurrently", len(strategies))

	resultChannel := make(chan strategyResult, len(strategies))

	var waitGroup sync.WaitGroup
	for _, strategy := range strategies {
		waitGroup.Add(1)
		go func(strategy Strategy) {
			defer waitGroup.Done()
			logf("  [%-10s] starting", strategy.Name())
			components, err := strategy.Scan(root)
			if err != nil {
				logf("  [%-10s] error: %v", strategy.Name(), err)
				return
			}
			logf("  [%-10s] done — %d components found", strategy.Name(), len(components))
			resultChannel <- strategyResult{components: components}
		}(strategy)
	}

	// Close the channel once all goroutines finish so the range below exits.
	go func() {
		waitGroup.Wait()
		close(resultChannel)
	}()

	var all []model.Component
	for result := range resultChannel {
		all = append(all, result.components...)
	}

	logf("deduplication — %d raw detections across all strategies", len(all))
	components := model.Deduplicate(all)
	logf("deduplication complete — %d unique components", len(components))

	unversioned := 0
	for _, component := range components {
		if component.Version == "" {
			unversioned++
		}
	}
	if unversioned > 0 {
		logf("version fallback — checking %d components without a version", unversioned)
	}

	components = resolveVersions(root, components)
	return components, nil
}
