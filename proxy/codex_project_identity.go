package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/codex2api/auth"
	"github.com/codex2api/database"
	"github.com/google/uuid"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

var projectUUIDPattern = regexp.MustCompile(`(?i)(?:[0-9a-f]|\\u00[0-9a-f]{2}){8}(?:-|\\u002d)(?:[0-9a-f]|\\u00[0-9a-f]{2}){4}(?:-|\\u002d)(?:[0-9a-f]|\\u00[0-9a-f]{2}){4}(?:-|\\u002d)(?:[0-9a-f]|\\u00[0-9a-f]{2}){4}(?:-|\\u002d)(?:[0-9a-f]|\\u00[0-9a-f]{2}){12}`)
var projectLabelPattern = regexp.MustCompile(`(?i)(?:project[_ -]?id|项目\s*(?:id|标识))\s*["'` + "`" + `：:=*\s]*([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})`)

var projectBusinessPaths = []string{"input", "instructions", "tools", "additional_tools", "tool_choice", "text", "metadata", "prompt.variables"}

type projectIdentityContextKey struct{}
type projectIdentityChange struct {
	Original         string   `json:"original"`
	Outbound         string   `json:"outbound"`
	Sources          []string `json:"sources,omitempty"`
	SourcesTruncated bool     `json:"sources_truncated,omitempty"`
	Replaced         int      `json:"replaced"`
	Restored         int      `json:"restored"`
}
type projectIdentityDiagnostic struct {
	Version         string                  `json:"version"`
	AccountID       int64                   `json:"account_id"`
	ScopeHash       string                  `json:"scope_hash"`
	Changes         []projectIdentityChange `json:"changes"`
	OmittedChanges  int                     `json:"omitted_changes,omitempty"`
	OmittedReplaced int                     `json:"omitted_replaced,omitempty"`
	OmittedRestored int                     `json:"omitted_restored,omitempty"`
}
type projectIdentityState struct {
	db        *database.DB
	binding   database.CodexTurnStateBinding
	mu        sync.Mutex
	forward   map[string]string
	reverse   map[string]string
	changes   map[string]*projectIdentityChange
	active    bool
	control   *projectControlSnapshot
	projected map[string]bool
}

func projectIdentityFrom(ctx context.Context) *projectIdentityState {
	if ctx == nil {
		return nil
	}
	s, _ := ctx.Value(projectIdentityContextKey{}).(*projectIdentityState)
	return s
}

func projectIdentityError() error {
	return &Error{Code: "codex_project_identity_unavailable", Type: ErrorTypeServerError, HTTPStatus: http.StatusBadGateway, Message: "项目标识映射暂时不可用，请重试。"}
}

func projectOpaqueField(key string) bool {
	switch privacyField(key) {
	case "encryptedcontent", "encryptedfunctionargs", "signature", "attestation", "xoaiattestation", "authorization", "cookie", "imagedata", "imageurl", "audiourl":
		return true
	}
	return false
}

// Preserve raw numbers, duplicate business keys, and unchanged JSON bytes.
// JSON-encoded text is interpreted only for finding/replacing registered UUIDs.
func rewriteProjectJSON(raw []byte, path string, depth int, rewrite func(string, string) (string, error)) ([]byte, error) {
	text := borrowedJSONString(raw)
	next, err := rewriteProjectValue(gjson.Parse(text), text, path, depth, rewrite)
	if err == nil && next == nil {
		return raw, nil
	}
	return next, err
}

// A nil successful result means unchanged. Pass through parsed children and
// borrow their raw strings synchronously. Only UUIDs and independently built
// paths can enter the persistent mapping or the diagnostic.
func rewriteProjectValue(v gjson.Result, raw, path string, depth int, rewrite func(string, string) (string, error)) ([]byte, error) {
	if depth > 64 {
		// Never silently transmit a known value beyond the structural depth limit.
		probe, err := rewrite(raw, path+"::<depth-limit>")
		if err != nil {
			return nil, err
		}
		if probe != raw {
			return nil, projectIdentityError()
		}
		return nil, nil
	}
	if v.Type == gjson.String {
		text := v.String()
		if gjson.Valid(text) {
			if inner := gjson.Parse(text); inner.IsObject() || inner.IsArray() {
				next, err := rewriteProjectValue(inner, text, path+"::<json>", depth+1, rewrite)
				if err != nil {
					return nil, err
				}
				// Do not scan opaque fields inside a JSON-encoded string a second time.
				if next == nil || string(next) == text {
					return nil, nil
				}
				return json.Marshal(string(next))
			}
		}
		next, err := rewrite(text, path)
		if err != nil {
			return nil, err
		}
		if next == text {
			return nil, nil
		}
		return json.Marshal(next)
	}
	object := v.IsObject()
	if !object && !v.IsArray() {
		return nil, nil
	}
	// A changed container must retain its old compact separators, raw siblings
	// and duplicate keys. Plan differences only. A second walk serializes them
	// without repeating any mapping, collision check or diagnostic side effect.
	type change struct {
		index      int
		key, value []byte
	}
	var changes []change
	keySources := make(map[string]string)
	var failure error
	index := 0
	v.ForEach(func(key, child gjson.Result) bool {
		c := change{index: index}
		var childPath string
		if object {
			name := key.String()
			nextKey, err := rewrite(name, path+"::<key>")
			if err != nil {
				failure = err
				return false
			}
			if prev, ok := keySources[nextKey]; ok && prev != name {
				failure = projectIdentityError()
				return false
			}
			keySources[nextKey] = name
			if nextKey != name {
				c.key, _ = json.Marshal(nextKey)
			}
			childPath = path + "." + name
		} else {
			childPath = fmt.Sprintf("%s[%d]", path, index)
		}
		if !object || !projectOpaqueField(key.String()) {
			c.value, failure = rewriteProjectValue(child, child.Raw, childPath, depth+1, rewrite)
			if failure != nil {
				return false
			}
		}
		if c.key != nil || c.value != nil && string(c.value) != child.Raw {
			changes = append(changes, c)
		}
		index++
		return true
	})
	if failure != nil || len(changes) == 0 {
		return nil, failure
	}
	var out bytes.Buffer
	out.Grow(len(raw))
	if object {
		out.WriteByte('{')
	} else {
		out.WriteByte('[')
	}
	index = 0
	v.ForEach(func(key, child gjson.Result) bool {
		var c change
		if len(changes) > 0 && changes[0].index == index {
			c = changes[0]
			changes = changes[1:]
		}
		if index > 0 {
			out.WriteByte(',')
		}
		if object {
			if c.key == nil {
				out.WriteString(key.Raw)
			} else {
				out.Write(c.key)
			}
			out.WriteByte(':')
		}
		if c.value == nil {
			out.WriteString(child.Raw)
		} else {
			out.Write(c.value)
		}
		index++
		return true
	})
	if object {
		out.WriteByte('}')
	} else {
		out.WriteByte(']')
	}
	return out.Bytes(), nil
}

// Discovery is intentionally semantic: explicit project fields/objects or a
// project-ID label. A bare UUID is only rewritten after caller-scoped enrollment.
func collectProjectIDs(raw []byte, path string, projectObject bool, depth int, found map[string][]string) {
	collectProjectValue(gjson.Parse(borrowedJSONString(raw)), path, projectObject, depth, found)
}

func collectProjectValue(v gjson.Result, path string, projectObject bool, depth int, found map[string][]string) {
	if depth > 64 {
		return
	}
	add := func(value, source string) {
		if id, err := uuid.Parse(value); err == nil && len(value) == 36 && id != uuid.Nil {
			found[id.String()] = append(found[id.String()], source)
		}
	}
	if v.Type == gjson.String {
		text := v.String()
		if projectObject {
			add(text, path)
		}
		if gjson.Valid(text) {
			collectProjectValue(gjson.Parse(text), path+"::<json>", projectObject, depth+1, found)
			return
		}
		if len(text) < 36 || !strings.Contains(text, "-") {
			return
		}
		for _, match := range projectLabelPattern.FindAllStringSubmatch(text, -1) {
			add(match[1], path)
		}
		return
	}
	if v.IsArray() {
		for i, child := range v.Array() {
			collectProjectValue(child, fmt.Sprintf("%s[%d]", path, i), projectObject, depth+1, found)
		}
		return
	}
	if !v.IsObject() {
		return
	}
	v.ForEach(func(key, child gjson.Result) bool {
		name := privacyField(key.String())
		source := path + "." + key.String()
		if projectOpaqueField(key.String()) {
			return true
		}
		if projectControlField(key.String()) != "" || projectObject && name == "id" {
			if child.Type == gjson.String {
				add(child.String(), source)
			}
		}
		collectProjectValue(child, source, name == "project" || name == "projects", depth+1, found)
		return true
	})
}

func replaceProjectUUIDs(text string, rewrite func(string) (string, error)) (string, error) {
	// A UUID has four dashes. An escaped dash may also be carried by a
	// literal reverse solidus. Keep the full matcher on all such strings.
	if len(text) < 36 || (!strings.Contains(text, "\\") && strings.Count(text, "-") < 4) {
		return text, nil
	}
	var out strings.Builder
	offset := 0
	for _, at := range projectUUIDPattern.FindAllStringIndex(text, -1) {
		wire := text[at[0]:at[1]]
		var decoded strings.Builder
		for i := 0; i < len(wire); i++ {
			if wire[i] == '\\' {
				n, e := strconv.ParseUint(wire[i+2:i+6], 16, 8)
				if e != nil {
					return "", e
				}
				decoded.WriteByte(byte(n))
				i += 5
			} else {
				decoded.WriteByte(wire[i])
			}
		}
		id, parseErr := uuid.Parse(decoded.String())
		if parseErr != nil || id == uuid.Nil {
			continue
		}
		next, err := rewrite(id.String())
		if err != nil {
			return "", err
		}
		if next == "" {
			continue
		}
		out.WriteString(text[offset:at[0]])
		// Keep the occurrence's escape shape and length, including UUIDs in paths.
		j := 0
		for i := 0; i < len(wire); i++ {
			if wire[i] == '\\' {
				fmt.Fprintf(&out, `\u%04x`, next[j])
				i += 5
			} else {
				out.WriteByte(next[j])
			}
			j++
		}
		offset = at[1]
	}
	if offset == 0 {
		return text, nil
	}
	out.WriteString(text[offset:])
	return out.String(), nil
}

const (
	projectDiagnosticMaxChanges     = 8
	projectDiagnosticMaxSources     = 2
	projectDiagnosticMaxSourceRunes = 160
)

// Bound only the local diagnostic snapshot. Every mapping, replacement and
// restoration remains active even if its detail is omitted from the log.
func (s *projectIdentityState) diagnostic() *projectIdentityDiagnostic {
	d := &projectIdentityDiagnostic{Version: "project-account-v1", AccountID: s.binding.AccountID, ScopeHash: s.binding.Scope}
	keys := make([]string, 0, len(s.changes))
	for original := range s.changes {
		keys = append(keys, original)
	}
	sort.Strings(keys)
	for index, original := range keys {
		change := s.changes[original]
		if index >= projectDiagnosticMaxChanges {
			d.OmittedChanges++
			d.OmittedReplaced += change.Replaced
			d.OmittedRestored += change.Restored
			continue
		}
		copy := *change
		copy.Sources = nil
		seen := make(map[string]bool)
		for _, source := range change.Sources {
			if seen[source] {
				continue
			}
			seen[source] = true
			if len(copy.Sources) >= projectDiagnosticMaxSources {
				copy.SourcesTruncated = true
				continue
			}
			runes := []rune(source)
			if len(runes) > projectDiagnosticMaxSourceRunes {
				source = string(runes[:projectDiagnosticMaxSourceRunes-1]) + "…"
				copy.SourcesTruncated = true
			}
			copy.Sources = append(copy.Sources, source)
		}
		d.Changes = append(d.Changes, copy)
	}
	return d
}

func (s *projectIdentityState) publish(ctx context.Context) {
	d := s.diagnostic()
	if len(d.Changes) > 0 {
		observer := UpstreamTransportObserver(ctx)
		if observer != nil && observer.attempt.accountID == s.binding.AccountID {
			observer.updateOutboundIdentity(func(identity *outboundIdentityDiagnostic) { identity.ProjectMapping = d })
		}
	}
}

func (s *projectIdentityState) change(original, alias, source string, restored bool) {
	entry := s.changes[original]
	if entry == nil {
		entry = &projectIdentityChange{Original: original, Outbound: alias}
		s.changes[original] = entry
	}
	if restored {
		entry.Restored++
	} else {
		entry.Replaced++
	}
	for _, existing := range entry.Sources {
		if existing == source {
			return
		}
	}
	if len(entry.Sources) < 64 {
		entry.Sources = append(entry.Sources, source)
	}
}

// Called after routing/restart expansion, before protocol metadata is stripped.
// Re-application (HTTP -> WS, retries) recognizes this attempt's own aliases.
func PrepareCodexProjectOutbound(ctx context.Context, account *auth.Account, body []byte, headers http.Header) (context.Context, []byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	db, binding := protocolIdentityBinding(ctx, account)
	found := make(map[string][]string)
	collectProjectIDs(body, "body", false, 0, found)
	for key, values := range headers {
		if !strings.EqualFold(key, "X-Codex-Turn-Metadata") && projectControlField(key) == "" {
			continue
		}
		for _, value := range values {
			if field := projectControlField(key); field != "" {
				b, _ := json.Marshal(map[string]string{field: value})
				collectProjectIDs(b, "headers", false, 0, found)
			} else {
				collectProjectIDs([]byte(value), "headers."+key, false, 0, found)
			}
		}
	}
	if db == nil || binding.Scope == "" || account == nil {
		// Legacy direct executor embeddings have no durable ownership scope.
		// Metadata-only IDs are still stripped; identified business IDs fail closed.
		if len(found) > 0 {
			for _, field := range projectBusinessPaths {
				v := gjson.Get(borrowedJSONString(body), field)
				_, err := rewriteProjectValue(v, v.Raw, field, 0, func(text, _ string) (string, error) {
					return replaceProjectUUIDs(text, func(id string) (string, error) {
						if _, exists := found[id]; exists {
							return "", projectIdentityError()
						}
						return "", nil
					})
				})
				if err != nil {
					return ctx, nil, projectIdentityError()
				}
			}
		}
		return ctx, body, nil
	}
	s := projectIdentityFrom(ctx)
	if s == nil || s.binding.Scope != binding.Scope || s.binding.AccountID != binding.AccountID || s.binding.AccountHash != binding.AccountHash {
		s = &projectIdentityState{db: db, binding: binding, forward: make(map[string]string), reverse: make(map[string]string), changes: make(map[string]*projectIdentityChange), projected: make(map[string]bool)}
		ctx = context.WithValue(ctx, projectIdentityContextKey{}, s)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.control == nil {
		var err error
		s.control, err = readProjectControlSnapshot(body, headers)
		if err != nil {
			return ctx, nil, err
		}
	}
	ownerHasProjects, lookupErr := db.IsKnownCodexProjectID(ctx, binding.Scope, "registered-projects")
	if lookupErr != nil {
		return ctx, nil, projectIdentityError()
	}
	for id, sources := range found {
		if s.reverse[id] != "" {
			continue
		}
		pair, alreadyMapped, err := db.RestoreCodexProjectID(ctx, binding, id)
		if err != nil {
			return ctx, nil, projectIdentityError()
		}
		if alreadyMapped {
			s.forward[pair.Public], s.reverse[id] = id, pair.Public
			if s.changes[pair.Public] == nil {
				s.changes[pair.Public] = &projectIdentityChange{Original: pair.Public, Outbound: id, Sources: append([]string(nil), sources...)}
			}
			continue
		}
		if err := db.RegisterCodexProjectID(ctx, binding.Scope, id); err != nil {
			return ctx, nil, projectIdentityError()
		}
		pair, err = db.ResolveCodexProjectID(ctx, binding, id)
		if err != nil {
			return ctx, nil, projectIdentityError()
		}
		s.forward[id], s.reverse[pair.Upstream] = pair.Upstream, id
		if s.changes[id] == nil {
			s.changes[id] = &projectIdentityChange{Original: id, Outbound: pair.Upstream, Sources: append([]string(nil), sources...)}
		}
	}
	for _, field := range projectBusinessPaths {
		if !ownerHasProjects && len(found) == 0 {
			break
		}
		v := gjson.Get(borrowedJSONString(body), field)
		if !v.Exists() {
			continue
		}
		next, err := rewriteProjectValue(v, v.Raw, "body."+field, 0, func(text, path string) (string, error) {
			return replaceProjectUUIDs(text, func(id string) (string, error) {
				if s.reverse[id] != "" {
					return "", nil
				}
				alias, ok := s.forward[id]
				if !ok {
					known, err := db.IsKnownCodexProjectID(ctx, binding.Scope, id)
					if err != nil {
						return "", err
					}
					if known {
						pair, err := db.ResolveCodexProjectID(ctx, binding, id)
						if err != nil {
							return "", err
						}
						alias = pair.Upstream
						s.reverse[alias] = id
					}
					s.forward[id] = alias
				}
				if alias != "" {
					s.change(id, alias, path, false)
				}
				return alias, nil
			})
		})
		if err != nil {
			return ctx, nil, projectIdentityError()
		}
		if next != nil && string(next) != v.Raw {
			body, err = sjson.SetRawBytes(body, field, next)
			if err != nil {
				return ctx, nil, projectIdentityError()
			}
		}
	}
	var err error
	s.active, err = db.HasCodexProjectMappings(ctx, binding)
	if err != nil {
		return ctx, nil, projectIdentityError()
	}
	s.publish(ctx)
	return ctx, body, nil
}

func restoreProjectText(ctx context.Context, account *auth.Account, text, path string) (string, error) {
	s := projectIdentityFrom(ctx)
	if s == nil || !s.active || account == nil || s.binding.AccountID != account.ID() || s.binding.AccountHash != turnStateAccountHash(account) {
		return text, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	out, err := replaceProjectUUIDs(text, func(id string) (string, error) {
		original, ok := s.reverse[id]
		if !ok {
			pair, found, err := s.db.RestoreCodexProjectID(ctx, s.binding, id)
			if err != nil {
				return "", err
			}
			if found {
				original = pair.Public
			}
			s.reverse[id] = original
		}
		if original != "" {
			s.change(original, id, path, true)
		}
		return original, nil
	})
	s.publish(ctx)
	if err != nil {
		return "", projectIdentityError()
	}
	return out, nil
}

func restoreProjectResponse(ctx context.Context, account *auth.Account, data []byte) ([]byte, error) {
	if s := projectIdentityFrom(ctx); s == nil || !s.active {
		return data, nil
	}
	return rewriteProjectJSON(data, "response", 0, func(text, path string) (string, error) { return restoreProjectText(ctx, account, text, path) })
}
