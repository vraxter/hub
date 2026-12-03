package main

import (
	"encoding/json"
	"fmt"
	"strings"
)

type normalizedComponent struct {
	Name        string
	Version     string
	PURL        string
	HasHash     bool
	Licenses    []string
	HasSupplier bool
}

func parseSBOM(raw []byte) (format string, comps []normalizedComponent, metaOK bool, err error) {
	var probe struct {
		BomFormat   string `json:"bomFormat"`
		SpecVersion string `json:"specVersion"`
		SPDXVersion string `json:"spdxVersion"`
	}
	if err := json.Unmarshal(raw, &probe); err != nil {
		return "", nil, false, fmt.Errorf("invalid SBOM JSON: %w", err)
	}
	if strings.EqualFold(probe.BomFormat, "CycloneDX") {
		comps, ok, err := parseCycloneDX(raw)
		return "CycloneDX " + strings.TrimSpace(probe.SpecVersion), comps, ok, err
	}
	if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(probe.SPDXVersion)), "SPDX-") {
		comps, ok, err := parseSPDX(raw)
		return strings.TrimSpace(probe.SPDXVersion), comps, ok, err
	}
	return "", nil, false, fmt.Errorf("unsupported SBOM format (expected CycloneDX bomFormat or SPDX spdxVersion)")
}

func parseCycloneDX(raw []byte) ([]normalizedComponent, bool, error) {
	var doc struct {
		Metadata struct {
			Timestamp string `json:"timestamp"`
			Component *struct {
				Name string `json:"name"`
			} `json:"component"`
		} `json:"metadata"`
		Components []struct {
			Name     string `json:"name"`
			Version  string `json:"version"`
			PURL     string `json:"purl"`
			Supplier *struct {
				Name string `json:"name"`
			} `json:"supplier"`
			Hashes []struct {
				Alg     string `json:"alg"`
				Content string `json:"content"`
			} `json:"hashes"`
			Licenses []struct {
				Expression string `json:"expression"`
				License    *struct {
					ID   string `json:"id"`
					Name string `json:"name"`
				} `json:"license"`
			} `json:"licenses"`
		} `json:"components"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, false, err
	}
	metaOK := strings.TrimSpace(doc.Metadata.Timestamp) != "" && doc.Metadata.Component != nil && strings.TrimSpace(doc.Metadata.Component.Name) != ""
	out := make([]normalizedComponent, 0, len(doc.Components))
	for _, c := range doc.Components {
		nc := normalizedComponent{
			Name:        strings.TrimSpace(c.Name),
			Version:     strings.TrimSpace(c.Version),
			PURL:        strings.TrimSpace(c.PURL),
			HasSupplier: c.Supplier != nil && strings.TrimSpace(c.Supplier.Name) != "",
		}
		for _, h := range c.Hashes {
			if strings.TrimSpace(h.Alg) != "" && len(strings.TrimSpace(h.Content)) >= 32 {
				nc.HasHash = true
				break
			}
		}
		for _, l := range c.Licenses {
			if exp := strings.TrimSpace(l.Expression); exp != "" {
				nc.Licenses = append(nc.Licenses, exp)
			} else if l.License != nil {
				if id := strings.TrimSpace(l.License.ID); id != "" {
					nc.Licenses = append(nc.Licenses, id)
				} else if nm := strings.TrimSpace(l.License.Name); nm != "" {
					nc.Licenses = append(nc.Licenses, nm)
				}
			}
		}
		out = append(out, nc)
	}
	return out, metaOK, nil
}

func parseSPDX(raw []byte) ([]normalizedComponent, bool, error) {
	var doc struct {
		Name         string `json:"name"`
		CreationInfo struct {
			Created string `json:"created"`
		} `json:"creationInfo"`
		Packages []struct {
			Name             string `json:"name"`
			VersionInfo      string `json:"versionInfo"`
			Supplier         string `json:"supplier"`
			LicenseConcluded string `json:"licenseConcluded"`
			LicenseDeclared  string `json:"licenseDeclared"`
			Checksums        []struct {
				Algorithm     string `json:"algorithm"`
				ChecksumValue string `json:"checksumValue"`
			} `json:"checksums"`
			ExternalRefs []struct {
				ReferenceType    string `json:"referenceType"`
				ReferenceLocator string `json:"referenceLocator"`
			} `json:"externalRefs"`
		} `json:"packages"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, false, err
	}
	metaOK := strings.TrimSpace(doc.Name) != "" && strings.TrimSpace(doc.CreationInfo.Created) != ""
	out := make([]normalizedComponent, 0, len(doc.Packages))
	for _, p := range doc.Packages {
		nc := normalizedComponent{
			Name:        strings.TrimSpace(p.Name),
			Version:     strings.TrimSpace(p.VersionInfo),
			HasSupplier: strings.TrimSpace(p.Supplier) != "" && !strings.EqualFold(p.Supplier, "NOASSERTION"),
		}
		for _, cs := range p.Checksums {
			if strings.TrimSpace(cs.Algorithm) != "" && len(strings.TrimSpace(cs.ChecksumValue)) >= 32 {
				nc.HasHash = true
				break
			}
		}
		for _, er := range p.ExternalRefs {
			if strings.EqualFold(er.ReferenceType, "purl") && strings.TrimSpace(er.ReferenceLocator) != "" {
				nc.PURL = strings.TrimSpace(er.ReferenceLocator)
				break
			}
		}
		for _, lic := range []string{p.LicenseConcluded, p.LicenseDeclared} {
			l := strings.TrimSpace(lic)
			if l != "" && !strings.EqualFold(l, "NOASSERTION") && !strings.EqualFold(l, "NONE") {
				nc.Licenses = append(nc.Licenses, l)
				break
			}
		}
		out = append(out, nc)
	}
	return out, metaOK, nil
}
