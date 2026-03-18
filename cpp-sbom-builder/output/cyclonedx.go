package output

import (
	"crypto/rand"
	"cpp-sbom-builder/model"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

type cycloneDXProperty struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type cycloneDXComponent struct {
	Type       string              `json:"type"`
	Name       string              `json:"name"`
	Version    string              `json:"version,omitempty"`
	Properties []cycloneDXProperty `json:"properties,omitempty"`
}

type cycloneDXMetadataTools struct {
	Name string `json:"name"`
}

type cycloneDXMetadata struct {
	Timestamp string                   `json:"timestamp"`
	Tools     []cycloneDXMetadataTools `json:"tools"`
}

type cycloneDXDocument struct {
	BOMFormat    string               `json:"bomFormat"`
	SpecVersion  string               `json:"specVersion"`
	SerialNumber string               `json:"serialNumber"`
	Version      int                  `json:"version"`
	Metadata     cycloneDXMetadata    `json:"metadata"`
	Components   []cycloneDXComponent `json:"components"`
}

// RenderCycloneDX produces a CycloneDX 1.4 JSON document.
func RenderCycloneDX(components []model.Component) ([]byte, error) {
	var cdxComponents []cycloneDXComponent
	for _, c := range components {
		cdxC := cycloneDXComponent{
			Type:    "library",
			Name:    c.Name,
			Version: c.Version,
		}
		if len(c.Sources) > 0 {
			cdxC.Properties = []cycloneDXProperty{
				{Name: "detected-by", Value: strings.Join(c.Sources, ",")},
			}
		}
		cdxComponents = append(cdxComponents, cdxC)
	}

	doc := cycloneDXDocument{
		BOMFormat:    "CycloneDX",
		SpecVersion:  "1.4",
		SerialNumber: "urn:uuid:" + newUUID(),
		Version:      1,
		Metadata: cycloneDXMetadata{
			Timestamp: time.Now().UTC().Format(time.RFC3339),
			Tools:     []cycloneDXMetadataTools{{Name: "cpp-sbom-builder"}},
		},
		Components: cdxComponents,
	}

	return json.MarshalIndent(doc, "", "  ")
}

func newUUID() string {
	var b [16]byte
	rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40 // version 4
	b[8] = (b[8] & 0x3f) | 0x80 // variant RFC 4122
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}
