package proxy

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/codex2api/security/promptfilter"
	"github.com/tidwall/gjson"
)

const swTaskRedeliveryPrefix = "补发任务 "
const swMissingTask = "智能体任务正文缺失，本轮未执行。请提供原始任务文本。"

// The reference is a correlation key, not a credential. Both items must be in
// the current caller's transcript. Unrelated user turns stay at their positions.
func swTaskReference(item gjson.Result, part int, token string) string {
	digest := sha256.Sum256([]byte(token))
	identity, _ := json.Marshal([]any{item.Get("author").Str, item.Get("recipient").Str, item.Get("id").Str, part, digest})
	key := sha256.Sum256(identity)
	return hex.EncodeToString(key[:12])
}

type swTaskCopy struct {
	index              int
	text               string
	fromAgent, newTask bool
	author, recipient  string
	id, header         string
}

type swTaskRedeliveries struct {
	redelivered, reused, unavailable int
	duplicates                       int
	placeholders                     int
	prefix                           []json.RawMessage
	unverifiedIDs                    map[string]bool
	frame                            string
	failure                          *swTaskFailure
	lastFinal, lastIndependentUser   int
	strictReview                     bool
	ambiguousTasks                   map[swTaskIdentity]bool
	compaction                       bool
	lastCheckpoint                   int
	unexecuted                       *swUnexecutedTask
	latestTask                       map[[2]string]int
	readable                         map[swTaskIdentity]*swReadableCopies
	memory                           *swTaskMemory
	scope                            string
	confirmed                        map[[sha256.Size]byte]string
	items                            []json.RawMessage
	offset                           int
	copies                           map[string][]swTaskCopy
	consumed                         map[int]bool
}

type swTaskIdentity struct {
	id, author, recipient, audience string
	invalidAudience                 bool
}
type swReadableCopies struct {
	first      swTaskCopy
	positions  []int
	conflict   bool
	claimedRef string
}

// Only structural information goes into an incident. No user strings, IDs,
// task references or ciphertext are needed to explain a preflight decision.
type swTaskFailure struct {
	Repeated        uint64 `json:"repeated,omitempty"`
	group           string
	Reason          string `json:"reason"`
	Frame           string `json:"frame"`
	Index           int    `json:"index"`
	Part            int    `json:"part"`
	InputItems      int    `json:"input_items"`
	WireOffset      int    `json:"wire_offset"`
	HasID           bool   `json:"has_id"`
	ReadableCopies  int    `json:"readable_copies"`
	ExplicitCopies  int    `json:"explicit_copies"`
	LaterFinal      bool   `json:"later_final"`
	IndependentUser bool   `json:"later_independent_user"`
	NewTask         bool   `json:"later_new_task"`
	StrictHistory   bool   `json:"strict_history"`
}

type swUnverifiedTaskIDsKey struct{}

// A caller may explicitly import an authorized response into another thread.
// Its content can be replayed, but a reused ID at that join is not proof that
// the two threads delivered the same task.
func swOverlappingTaskIDs(history, input []json.RawMessage) map[string]bool {
	incoming := make(map[string]bool)
	for _, raw := range input {
		item := gjson.Parse(borrowedJSONString(raw))
		if item.Get("type").Str == "agent_message" {
			if id := item.Get("id").Str; id != "" {
				incoming[id] = true
			}
		}
	}
	if len(incoming) == 0 {
		return nil
	}
	var shared map[string]bool
	for _, raw := range history {
		item := gjson.Parse(borrowedJSONString(raw))
		if item.Get("type").Str != "agent_message" {
			continue
		}
		id := item.Get("id").Str
		if incoming[id] {
			if shared == nil {
				shared = make(map[string]bool)
			}
			shared[id] = true
		}
	}
	return shared
}

func swIdentity(item gjson.Result) swTaskIdentity {
	key := swTaskIdentity{id: item.Get("id").Str, author: item.Get("author").Str, recipient: item.Get("recipient").Str}
	others := item.Get("other_recipients")
	if others.Type == gjson.Null {
		return key
	}
	if !others.IsArray() {
		key.invalidAudience = true
		return key
	}
	var recipients []string
	for _, v := range others.Array() {
		if v.Type != gjson.String || v.Str == "" {
			key.invalidAudience = true
			return key
		}
		recipients = append(recipients, v.Str)
	}
	if len(recipients) > 0 {
		encoded, _ := json.Marshal(recipients)
		key.audience = string(encoded)
	}
	return key
}

// Inspect only protocol message bodies. A quoted error, tool result, or
// runtime environment update does not start a new task.
func swTaskCandidate(item gjson.Result) swTaskCopy {
	content := item.Get("content")
	var c swTaskCopy
	switch item.Get("type").Str {
	case "", "message":
		if item.Get("role").Str != "user" || item.Get("encrypted_content").Exists() {
			return c
		}
		if content.Type == gjson.String {
			c.text = content.Str
		} else if parts := content.Array(); content.IsArray() && len(parts) == 1 && parts[0].Get("type").Str == "input_text" {
			c.text = parts[0].Get("text").Str
		} else if content.IsArray() {
			// Native user turns may contain attachments alongside their
			// instructions. Never consume a mixed message as a repair command.
			for _, part := range content.Array() {
				if part.Get("type").Str == "input_text" && swIndependentText(part.Get("text").Str) {
					c.newTask = true
				}
			}
		}
	case "agent_message":
		c.fromAgent = true
		c.author, c.recipient = item.Get("author").Str, item.Get("recipient").Str
		text, single := swSingleAgentText(content)
		if item.Get("encrypted_content").Exists() || !single {
			// A current addressed task may also contain files or opaque
			// fragments. Its readable body establishes a new task, but is
			// never used as the exact plaintext copy of another packet.
			head := text
			parts := content.Array()
			if !single && len(parts) > 0 && parts[0].Get("type").Str == "input_text" {
				head = parts[0].Get("text").Str
			}
			header, payload, ok := swAgentPayload(head, c.author, c.recipient)
			if ok && strings.HasPrefix(header, "Message Type: NEW_TASK\n") {
				c.newTask = swIndependentText(payload) && !strings.HasPrefix(payload, siwcAgentTextPrefix)
				for i := 1; i < len(parts) && !c.newTask; i++ {
					if parts[i].Get("type").Str == "input_text" {
						c.newTask = swIndependentText(parts[i].Get("text").Str)
					}
				}
			}
			if item.Get("encrypted_content").Exists() || c.newTask {
				return c
			}
		}
		var localPacket string
		if !single {
			parts := content.Array()
			if !content.IsArray() || len(parts) != 2 || parts[0].Get("type").Str != "input_text" || parts[1].Get("type").Str != "encrypted_content" {
				return c
			}
			text = parts[0].Get("text").Str
			localPacket = parts[1].Get("encrypted_content").Str
		}
		header, payload, ok := swAgentPayload(text, c.author, c.recipient)
		if !ok {
			return c
		}
		c.id, c.header = item.Get("id").Str, header
		switch {
		case single:
			c.text = payload
			if strings.HasPrefix(payload, siwcAgentTextPrefix) {
				if strings.ContainsAny(payload, "\r\n") {
					c.text = ""
					return c
				}
				c.text, _ = decodeSIWCAgentText(payload)
			}
		case payload == "":
			c.text, _ = decodeSIWCAgentText(localPacket)
		}
		c.newTask = strings.HasPrefix(header, "Message Type: NEW_TASK\n") && swIndependentText(c.text)
	}
	return c
}

func swIndependentText(text string) bool {
	text = strings.TrimSpace(text)
	if len(text) <= 80 {
		switch strings.ToLower(strings.TrimRight(text, ".!?。！？")) {
		case "continue previous work", "continue the current task", "return the current result", "继续之前的任务", "继续上一个任务":
			return false
		}
	}
	if text == "" || strings.Contains(text, swTaskRedeliveryPrefix) || (len(text) <= 512 && promptfilter.IsContinuationOnly(text)) {
		return false
	}
	for _, prefix := range []string{"<environment_context>", "<turn_aborted>", "<subagent_notification>", "<user_instructions>", "<permissions instructions>", "# AGENTS.md instructions for ", "You are performing a CONTEXT CHECKPOINT COMPACTION."} {
		if strings.HasPrefix(text, prefix) {
			return false
		}
	}
	return true
}

func (r *swTaskRedeliveries) indexMessages(start int) {
	r.copies = make(map[string][]swTaskCopy)
	r.consumed = make(map[int]bool)
	r.lastFinal, r.lastIndependentUser, r.lastCheckpoint = -1, -1, -1
	for at := r.offset - len(r.prefix); at < r.offset+len(r.items); at++ {
		var raw json.RawMessage
		if at < r.offset {
			raw = r.prefix[at]
		} else {
			raw = r.items[at-r.offset]
		}
		item := gjson.Parse(borrowedJSONString(raw))
		// Before the first unresolved item, only native, identified messages
		// can provide evidence. Never interpret a historical user correction.
		if at <= start && (item.Get("type").Str != "agent_message" || r.readable[swIdentity(item)] == nil) {
			continue
		}
		if item.Get("role").Str == "assistant" && (item.Get("type").Str == "message" || item.Get("type").Str == "") {
			phase, status := item.Get("phase").Str, item.Get("status").Str
			// A completed output item may still be an intermediate message.
			// Only an explicit final answer closes the earlier task here.
			if phase == "final_answer" && (status == "" || status == "completed") {
				content := item.Get("content")
				if content.Type == gjson.String && strings.TrimSpace(content.Str) != "" || strings.TrimSpace(content.Get(`#(type=="output_text").text`).Str) != "" {
					r.lastFinal = at
				}
			}
		}
		if r.compaction && isEncryptedCompactionItemType(item.Get("type").Str) && item.Get("encrypted_content").Str != "" {
			r.lastCheckpoint = at
		}
		c := swTaskCandidate(item)
		c.index = at
		if command, ok := strings.CutPrefix(c.text, swTaskRedeliveryPrefix); ok {
			if at <= start {
				continue
			}
			line, body, ok := strings.Cut(command, "\n")
			ref := strings.TrimSuffix(line, "\r")
			if ok && len(ref) == 24 && strings.TrimSpace(body) != "" {
				if _, err := hex.DecodeString(ref); err == nil {
					c.text = body
					r.copies[ref] = append(r.copies[ref], c)
				}
			}
			continue
		}
		if c.id != "" && strings.TrimSpace(c.text) != "" {
			if g := r.readable[swIdentity(item)]; g != nil {
				if len(g.positions) == 0 {
					g.first = c
				} else if g.first.text != c.text || g.first.header != c.header {
					g.conflict = true
				}
				g.positions = append(g.positions, at)
			}
		}
		if at <= start {
			continue
		}
		if !c.fromAgent && (c.newTask || swIndependentText(c.text)) {
			r.lastIndependentUser = at
		} else if c.fromAgent && c.newTask {
			route := swIdentity(item)
			if route.invalidAudience || route.audience != "" {
				continue
			}
			if r.latestTask == nil {
				r.latestTask = make(map[[2]string]int)
			}
			r.latestTask[[2]string{c.author, c.recipient}] = c.index
		}
	}
}

// Plan affected wire items before rendering any of them: an equivalent native
// copy can occur before the opaque item, and conflicts can occur after it.
// Ordinary requests and portable packets stay on their existing single pass.
func (r *swTaskRedeliveries) prepare(ctx context.Context, diag *siwcRequestAdaptation, indices []int) (map[int]json.RawMessage, error) {
	if len(indices) == 0 {
		return nil, nil
	}
	r.bind(ctx)
	fingerprint, revision, memo := r.rejectionKey(diag)
	if memo && r.failure != nil {
		return nil, swTaskInvalid(r.failure.Index)
	}
	for _, i := range indices {
		raw := r.items[i]
		key := swIdentity(gjson.Parse(borrowedJSONString(raw)))
		if key.id != "" && key.author != "" && key.recipient != "" && !key.invalidAudience {
			if r.readable == nil {
				r.readable = make(map[swTaskIdentity]*swReadableCopies)
			}
			if r.readable[key] == nil {
				r.readable[key] = &swReadableCopies{}
			} else if r.strictReview {
				if r.ambiguousTasks == nil {
					r.ambiguousTasks = make(map[swTaskIdentity]bool)
				}
				r.ambiguousTasks[key] = true
			}
		}
	}
	prepared := make(map[int]json.RawMessage, len(indices))
	for _, i := range indices {
		item := r.items[i]
		result, err := swAgentMessageForReplay(item, diag, r.offset+i, r)
		if err != nil {
			if memo {
				r.rememberRejection(fingerprint, revision)
			}
			return nil, err
		}
		prepared[i] = result
	}
	return prepared, nil
}

func swHasForeignAgentPart(raw json.RawMessage) bool {
	item := gjson.Parse(borrowedJSONString(raw))
	if item.Get("type").Str != "agent_message" {
		return false
	}
	foreign := false
	visitEncryptedItem(item, func(_, token string) {
		if !strings.HasPrefix(token, siwcAgentTextPrefix) {
			foreign = true
		}
	})
	return foreign
}

func (r *swTaskRedeliveries) original(item gjson.Result, index, part int, token string, needsInstruction *bool) (string, error) {
	if r.copies == nil {
		r.indexMessages(index)
	}
	key := swIdentity(item)
	group := r.readable[key]
	if group != nil && len(group.positions) == 0 {
		group = nil
	}
	ref := swTaskReference(item, part, token)
	next := r.latestTask[[2]string{key.author, key.recipient}]
	fail := func(reason, message string) (string, error) {
		d := &swTaskFailure{
			Reason: reason, Frame: r.frame, Index: index, Part: part,
			InputItems: r.offset + len(r.items), WireOffset: r.offset, HasID: key.id != "",
			LaterFinal: r.lastFinal > index, IndependentUser: r.lastIndependentUser > index,
			NewTask: next > index, StrictHistory: r.strictReview,
		}
		if group != nil {
			d.ReadableCopies = len(group.positions)
		}
		for _, copy := range r.copies[ref] {
			if copy.index > index && (!copy.fromAgent || copy.author == key.author && copy.recipient == key.recipient) {
				d.ExplicitCopies++
			}
		}
		r.failure = d
		if reason == "strict_history" {
			d.group = r.groupTaskFailure(ref)
		}
		if message == swMissingTask {
			return "", swTaskInvalidWithRef(index, ref)
		}
		return "", siwcToolError(fmt.Sprintf("input[%d]", index), message)
	}
	if token == "" {
		return fail("empty_cipher", swMissingTask)
	}
	var original, implicitHeader string
	keepNative := false
	if group != nil && !r.unverifiedIDs[key.id] {
		if group.conflict {
			return fail("conflicting_copies", swMissingTask)
		}
		if swCopyCoversTask(item, group.first.header) {
			if group.claimedRef == ref {
				// The same ciphertext and identity already have a verified copy in this frame.
				r.duplicates++
				return "", nil
			}
			if group.claimedRef != "" {
				return fail("ambiguous_target", swMissingTask)
			}
			group.claimedRef = ref
			original = group.first.text
			if part <= 0 {
				implicitHeader = group.first.header
			}
			// Preserve the earliest copy if already present (also in a proven
			// WS prefix). An adjacent later copy is already at the delivery
			// position once the opaque item is omitted.
			first := group.first.index
			keepNative = first < index || first == index+1
			for _, pos := range group.positions {
				if pos >= r.offset && (!keepNative || pos != first) {
					r.consumed[pos] = true
					r.duplicates++
				}
			}
		}
	}
	for _, copy := range r.copies[ref] {
		if copy.index <= index || copy.fromAgent && (copy.author != item.Get("author").Str || copy.recipient != item.Get("recipient").Str) {
			continue
		}
		if r.consumed[copy.index] {
			return fail("ambiguous_target", swMissingTask)
		}
		if original != "" && original != copy.text {
			return fail("conflicting_copies", swMissingTask)
		}
		r.consumed[copy.index] = true
		original = copy.text
	}
	if implicitHeader != "" {
		original = implicitHeader + original
	}
	if r.memory != nil && !key.invalidAudience && !r.unverifiedIDs[key.id] && (group == nil || original != "") {
		// Keep the existing key for the common, single-recipient delivery.
		key := sha256.Sum256([]byte(r.scope + "/" + ref + key.audience))
		if original == "" {
			original = r.memory.get(key)
			if original != "" {
				r.reused++
				return original, nil
			}
		} else {
			if r.confirmed == nil {
				r.confirmed = make(map[[sha256.Size]byte]string)
			}
			r.confirmed[key] = original
		}
	}
	if original == "" {
		if r.unverifiedIDs[key.id] {
			return fail("unverified_copy_scope", swMissingTask)
		}
		if group != nil {
			return fail("copy_shape_mismatch", swMissingTask)
		}
		separateTask := next > index && (item.Get("id").Str == "" || item.Get("id").Str != gjson.GetBytes(r.items[next-r.offset], "id").Str)
		if r.strictReview {
			if prior := r.priorReadable(item, key, part, token); prior != "" {
				r.reused++
				return prior, nil
			}
			return fail("strict_history", swMissingTask)
		}
		// Once superseded, the old packet stays historical on full HTTP
		// replays, including after the newer task has received its answer.
		newerUser := r.lastIndependentUser > index
		newerTask := separateTask && !r.consumed[next] && !key.invalidAudience && key.audience == ""
		closedHistory := r.compaction && (r.lastFinal > index || r.lastCheckpoint > index)
		r.unavailable++
		if !newerUser && !newerTask && !closedHistory {
			*needsInstruction = true
		}
		return "", nil
	}
	if keepNative {
		r.duplicates++
		return "", nil
	}
	r.redelivered++
	return original, nil
}
