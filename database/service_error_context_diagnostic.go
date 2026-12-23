package database

// Search input positions and protocol enums only. Do not add raw field names,
// bodies, tool payloads, ciphertext or credentials to this diagnostic.
type SearchInputDiagnostic struct {
	Reason             string `json:"reason"`
	Action             string `json:"action"`
	ItemIndex          int    `json:"item_index"`
	ItemType           string `json:"item_type"`
	Field              string `json:"field,omitempty"`
	ContentType        string `json:"content_type,omitempty"`
	OpaquePartsOmitted int    `json:"opaque_parts_omitted,omitempty"`
}

func normalizeServiceErrorContext(event *ServiceErrorEvent) {
	event.DiagnosticCause = serviceErrorString(event.DiagnosticCause, 192)
	if event.SearchInput != nil {
		d := *event.SearchInput
		for _, value := range []*string{&d.Reason, &d.Action, &d.ItemType, &d.Field, &d.ContentType} {
			*value = serviceErrorString(*value, 64)
		}
		event.SearchInput = &d
	}
}
