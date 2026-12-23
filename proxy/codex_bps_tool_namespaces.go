package proxy

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

type bpsNamespaceRepairDiagnostic struct {
	ScanTruncated            bool                           `json:"scan_truncated,omitempty"`
	ScanTruncatedReason      string                         `json:"scan_truncated_reason,omitempty"`
	Repaired                 int                            `json:"repaired"`
	Unresolved               int                            `json:"unresolved"`
	Samples                  []toolProtocolItem             `json:"samples,omitempty"`
	DefaultNamespaceCalls    int                            `json:"default_namespace_calls,omitempty"`
	NeedsNamespaceReview     int                            `json:"needs_namespace_review,omitempty"`
	UnresolvedReasons        map[string]int                 `json:"unresolved_reasons,omitempty"`
	UnresolvedSamples        []bpsNamespaceUnresolvedSample `json:"unresolved_samples,omitempty"`
	OmittedUnresolvedSamples int                            `json:"omitted_unresolved_samples,omitempty"`
}

type bpsNamespaceDeclarationSample struct {
	toolProtocolItem
	EffectiveNamespaceState string `json:"effective_namespace_state"`
	EffectiveNamespaceHash  string `json:"effective_namespace_hash,omitempty"`
	NamespaceDepth          int    `json:"namespace_depth"`
	RepairShapeSupported    bool   `json:"repair_shape_supported"`
}

type bpsNamespaceUnresolvedSample struct {
	toolProtocolItem
	DeclarationCount        int                             `json:"declaration_count"`
	NamespaceCandidateCount int                             `json:"namespace_candidate_count"`
	HasDefaultDeclaration   bool                            `json:"has_default_declaration"`
	Declarations            []bpsNamespaceDeclarationSample `json:"declarations,omitempty"`
	OmittedDeclarations     int                             `json:"omitted_declarations,omitempty"`
}

// Diagnostic evidence deliberately recognizes more declaration shapes than
// the existing repairer. It explains skipped input without broadening repair
// policy or retaining descriptions, parameters, call IDs, or tool results.
type bpsNamespaceDeclarationEvidence struct {
	count           int
	namespaces      map[string]bool
	defaultDeclared bool
	nested          bool
	samples         []bpsNamespaceDeclarationSample
}

// Some clients round-trip calls without namespace. Restore it only when every
// declaration for that name and call kind agrees on one explicit namespace.
// Never rewrite arguments, results, qualified calls, or ambiguous/default tools.
func repairBPSToolNamespaces(body []byte) ([]byte, *bpsNamespaceRepairDiagnostic, error) {
	type binding struct {
		namespace string
		ambiguous bool
	}
	bindings := map[string]binding{}
	evidence := map[string]*bpsNamespaceDeclarationEvidence{}
	visited, truncated := 0, false
	truncatedReason := ""
	var collect func(gjson.Result, string, string, int)
	collect = func(tools gjson.Result, namespace, path string, depth int) {
		tools.ForEach(func(index, tool gjson.Result) bool {
			visited++
			if visited > 4096 {
				truncated = true
				truncatedReason = "declaration_limit"
				return false
			}
			kind, name := tool.Get("type").String(), tool.Get("name").String()
			toolPath := fmt.Sprintf("%s[%d]", path, index.Int())
			if kind == "namespace" {
				if depth < 8 {
					collect(tool.Get("tools"), name, toolPath+".tools", depth+1)
				} else {
					truncated = true
					truncatedReason = "namespace_depth_limit"
				}
				return true
			}
			ns := namespace
			if explicit := tool.Get("namespace"); explicit.Type == gjson.String {
				ns = explicit.String()
			}
			diagnosticKind, diagnosticName := kind, name
			if diagnosticKind == "" && (tool.Get("function").IsObject() || tool.Get("name").Exists()) {
				diagnosticKind = "function"
			}
			if diagnosticName == "" && (diagnosticKind == "function" || diagnosticKind == "custom") {
				diagnosticName = tool.Get(diagnosticKind + ".name").String()
			}
			shapeSupported := (kind == "function" || kind == "custom") && strings.TrimSpace(name) != ""
			if (diagnosticKind == "function" || diagnosticKind == "custom") && strings.TrimSpace(diagnosticName) != "" {
				key := diagnosticKind + ":" + diagnosticName
				entry := evidence[key]
				if entry == nil {
					entry = &bpsNamespaceDeclarationEvidence{namespaces: map[string]bool{}}
					evidence[key] = entry
				}
				entry.count++
				entry.nested = entry.nested || depth > 1
				if strings.TrimSpace(ns) != "" {
					entry.namespaces[ns] = true
				} else if depth == 0 && shapeSupported {
					entry.defaultDeclared = true
				}
				if len(entry.samples) < 4 {
					state, hash := "absent", ""
					if ns != "" {
						state, hash = toolIdentifierState(gjson.Result{Type: gjson.String, Str: ns})
					}
					entry.samples = append(entry.samples, bpsNamespaceDeclarationSample{
						toolProtocolItem:        toolProtocolShape(tool, toolPath, diagnosticKind),
						EffectiveNamespaceState: state, EffectiveNamespaceHash: hash,
						NamespaceDepth: depth, RepairShapeSupported: shapeSupported,
					})
				}
			}
			if !shapeSupported {
				return true
			}
			key := kind + ":" + name
			candidate := binding{namespace: ns, ambiguous: depth > 1 || strings.TrimSpace(ns) == ""}
			if previous, ok := bindings[key]; ok {
				candidate.ambiguous = candidate.ambiguous || previous.ambiguous || previous.namespace != ns
			}
			bindings[key] = candidate
			return true
		})
	}
	root := gjson.ParseBytes(body)
	collect(root.Get("tools"), "", "tools", 0)
	items := root.Get("input").Array()
	for i, item := range items {
		if kind := item.Get("type").String(); kind == "additional_tools" || kind == "tool_search_output" {
			collect(item.Get("tools"), "", fmt.Sprintf("input[%d].tools", i), 0)
		}
	}
	d := &bpsNamespaceRepairDiagnostic{}
	if truncated {
		d.ScanTruncated = true
		d.ScanTruncatedReason = truncatedReason
		return body, d, nil
	}
	sampledUnresolved := map[string]bool{}
	out := make([]json.RawMessage, len(items))
	for i, item := range items {
		out[i] = json.RawMessage(item.Raw)
		kind := item.Get("type").String()
		if kind != "function_call" && kind != "custom_tool_call" || item.Get("namespace").Exists() {
			continue
		}
		declarationKind := "function"
		if kind == "custom_tool_call" {
			declarationKind = "custom"
		}
		key := declarationKind + ":" + item.Get("name").String()
		candidate, ok := bindings[key]
		if !ok || candidate.ambiguous {
			d.Unresolved++
			entry := evidence[key]
			reason := "declaration_not_found"
			switch {
			case entry != nil && entry.defaultDeclared:
				reason = "default_namespace"
			case entry != nil && !ok:
				reason = "unsupported_declaration_shape"
			case entry != nil && len(entry.namespaces) > 1:
				reason = "ambiguous_namespace"
			case entry != nil && entry.nested:
				reason = "nested_namespace"
			case entry != nil && len(entry.namespaces) == 0:
				reason = "missing_declaration_namespace"
			case entry != nil:
				reason = "ambiguous_declaration"
			default:
				otherKind := "custom"
				if declarationKind == "custom" {
					otherKind = "function"
				}
				if other := evidence[otherKind+":"+item.Get("name").String()]; other != nil {
					entry, reason = other, "call_kind_mismatch"
				}
			}
			if d.UnresolvedReasons == nil {
				d.UnresolvedReasons = map[string]int{}
			}
			d.UnresolvedReasons[reason]++
			if reason == "default_namespace" {
				d.DefaultNamespaceCalls++
				continue
			}
			d.NeedsNamespaceReview++
			sampleKey := key + ":" + reason
			if sampledUnresolved[sampleKey] {
				continue
			}
			if len(d.UnresolvedSamples) >= 8 {
				d.OmittedUnresolvedSamples++
				continue
			}
			sampledUnresolved[sampleKey] = true
			sample := bpsNamespaceUnresolvedSample{toolProtocolItem: toolProtocolShape(item, fmt.Sprintf("input[%d]", i), kind)}
			sample.Issue = reason
			if entry != nil {
				sample.DeclarationCount = entry.count
				sample.NamespaceCandidateCount = len(entry.namespaces)
				sample.HasDefaultDeclaration = entry.defaultDeclared
				sample.Declarations = entry.samples
				sample.OmittedDeclarations = entry.count - len(entry.samples)
			}
			d.UnresolvedSamples = append(d.UnresolvedSamples, sample)
			continue
		}
		updated, err := sjson.SetBytes(out[i], "namespace", candidate.namespace)
		if err != nil {
			return nil, nil, err
		}
		out[i] = updated
		d.Repaired++
		if len(d.Samples) < 8 {
			entry := toolProtocolShape(gjson.ParseBytes(updated), fmt.Sprintf("input[%d]", i), kind)
			entry.Issue = "namespace_restored_from_unique_declaration"
			d.Samples = append(d.Samples, entry)
		}
	}
	if d.Repaired == 0 {
		return body, d, nil
	}
	encoded, err := json.Marshal(out)
	if err != nil {
		return nil, nil, err
	}
	updated, err := sjson.SetRawBytes(body, "input", encoded)
	return updated, d, err
}
