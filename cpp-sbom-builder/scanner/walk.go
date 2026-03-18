package scanner

import (
	"cpp-sbom-builder/model"
	"os"
	"path/filepath"
	"runtime"
	"sync"
)

// collectMatchingFiles walks root and returns all file paths where
// match(filename) returns true. Directories in skipDirs are skipped.
func collectMatchingFiles(root string, match func(filename string) bool) ([]string, error) {
	var paths []string
	err := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return nil
		}
		if info.IsDir() {
			if skipDirs[info.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if match(info.Name()) {
			paths = append(paths, path)
		}
		return nil
	})
	return paths, err
}

// processFilesParallel distributes filePaths across a fixed worker pool
// (sized to the number of logical CPUs) and returns all components found.
// This avoids spawning an unbounded number of goroutines on large repos.
func processFilesParallel(paths []string, processor func(filePath string) []model.Component) []model.Component {
	if len(paths) == 0 {
		return nil
	}

	numWorkers := runtime.NumCPU()
	if numWorkers > len(paths) {
		numWorkers = len(paths)
	}

	jobChannel := make(chan string, len(paths))
	resultChannel := make(chan []model.Component, len(paths))

	var waitGroup sync.WaitGroup
	for workerID := 0; workerID < numWorkers; workerID++ {
		waitGroup.Add(1)
		go func() {
			defer waitGroup.Done()
			for filePath := range jobChannel {
				components := processor(filePath)
				if len(components) > 0 {
					resultChannel <- components
				}
			}
		}()
	}

	for _, filePath := range paths {
		jobChannel <- filePath
	}
	close(jobChannel)

	go func() {
		waitGroup.Wait()
		close(resultChannel)
	}()

	var all []model.Component
	for components := range resultChannel {
		all = append(all, components...)
	}
	return all
}
