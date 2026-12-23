package promptfilter

import (
	"math/rand"
	"strings"
	"testing"
	"time"
	"unicode"
)

func oracleMayContainSystemNoticeBoundedRef(text string) bool {
	if len(text) < 12 {
		return false
	}
	norm := normalizeSystemNoticeText(text)
	for _, anchor := range systemNoticeAnchors {
		if strings.Contains(norm, anchor) {
			return true
		}
	}
	return false
}

func oracleStripSystemNoticeRef(text string) string {
	if text == "" || !oracleMayContainSystemNoticeBoundedRef(text) {
		return text
	}
	changed := false
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		if len(line) < 20 {
			continue
		}
		trimmed := strings.TrimSpace(systemNoticeQuoteRe.ReplaceAllString(strings.TrimSpace(line), ""))
		if !systemNoticeLangTagRe.MatchString(trimmed) && !(strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]")) {
			continue
		}
		if isClippedNoticeLine(trimmed) {
			lines[i] = ""
			changed = true
		}
	}
	if changed {
		text = strings.Join(lines, "\n")
	}
	stripped := text
	if !changed || oracleMayContainSystemNoticeBoundedRef(text) {
		stripped = systemNoticeFragmentRe.ReplaceAllString(text, "\n")
		changed = changed || stripped != text
	}
	if changed || oracleMayContainSystemNoticeBoundedRef(stripped) {
		lines := strings.Split(stripped, "\n")
		kept := make([]string, 0, len(lines))
		for _, line := range lines {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" {
				continue
			}
			probe := normalizeSystemNoticeText(systemNoticeQuoteRe.ReplaceAllString(trimmed, ""))
			probe = strings.TrimSpace(strings.TrimRight(probe, ".…"))
			if changed {
				if _, orphanTag := systemNoticeLangTagOnly[probe]; orphanTag {
					continue
				}
			}
			truncated := false
			if len([]rune(probe)) >= 20 {
				for _, pm := range systemNoticePrefixList {
					if strings.HasPrefix(probe, pm.anchor) && strings.HasPrefix(pm.full, probe) {
						truncated = true
						break
					}
				}
			}
			if !truncated {
				kept = append(kept, line)
			}
		}
		stripped = strings.Join(kept, "\n")
	}
	stripped = systemNoticeNewlinesRe.ReplaceAllString(stripped, "\n\n")
	return strings.TrimSpace(stripped)
}

func legacyNoticeLevel1ForOracle(s string) bool {
	for _, needle := range systemNoticeRawNeedlesASCII {
		if strings.Contains(s, needle) {
			return true
		}
	}
	for i := 0; i < len(s); i++ {
		if s[i] == '[' && matchNoticeASCIITagAt(s, i) {
			return true
		}
		switch s[i] | 0x20 {
		case 'v':
			if (i >= 2 && matchASCIIFoldAt(s, i-2, "rev")) || matchNoticeV(s, i) {
				return true
			}
		case 'c':
			if (i >= 1 && matchASCIIFoldAt(s, i-1, "act")) || matchNoticeC(s, i) {
				return true
			}
		case 'g':
			if matchNoticeG(s, i) {
				return true
			}
		}
	}
	for _, group := range systemNoticeRawGroupsNonASCII {
		if strings.IndexByte(s, group.lead) < 0 {
			continue
		}
		for _, needle := range group.needles {
			if strings.Contains(s, needle) {
				return true
			}
		}
		if group.cased {
			return true
		}
	}
	return false
}

func TestSystemNoticeLevel1ExhaustiveRecall(t *testing.T) {
	rng := rand.New(rand.NewSource(20261216))
	checked := 0
	verify := func(s string) {
		if !legacyNoticeLevel1ForOracle(s) || !oracleMayContainSystemNoticeBoundedRef(s) {
			return
		}
		checked++
		if !systemNoticeLevel1Candidate(s) {
			t.Fatalf("L1 precheck regressed on legacy-positive sample: %.160q", s)
		}
		if !mayContainSystemNotice(s) {
			t.Fatalf("mayContainSystemNotice missed legacy-positive sample: %.160q", s)
		}
	}
	for _, anchor := range systemNoticeAnchors {
		verify(anchor)
		verify(strings.ToUpper(anchor))
	}
	for _, pm := range systemNoticePrefixList {
		verify(pm.full)
		runes := []rune(pm.full)
		for cut := 12; cut <= len(runes); cut++ {
			frag := string(runes[:cut])
			verify(frag)
			verify(foldSafeUpper(frag))
			if cut%5 == 0 {
				verify(strings.ReplaceAll(frag, " ", " \t "))
			}
		}
	}
	for _, rawLine := range strings.Split(AntiReverseNotice200Message, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		body := strings.TrimSpace(systemNoticeLangTagRe.ReplaceAllString(line, ""))
		for _, src := range []string{line, body} {
			runes := []rune(src)
			for cut := 1; cut <= len(runes); cut++ {
				frag := string(runes[:cut])
				for _, v := range []string{frag, foldSafeUpper(frag), strings.ToLower(frag)} {
					verify(v)
				}
				var mixed strings.Builder
				for i, r := range frag {
					if i%2 == 0 {
						mixed.WriteRune(unicode.ToUpper(r))
					} else {
						mixed.WriteRune(unicode.ToLower(r))
					}
				}
				verify(mixed.String())
			}
		}
		for _, sent := range splitNoticeSentences(body) {
			verify(sent)
			verify(strings.ReplaceAll(sent, " ", " \t\n  "))
			runes := []rune(sent)
			for k := 0; k < 6; k++ {
				cut := 1 + rng.Intn(len(runes))
				verify(string(runes[:cut]))
			}
		}
	}
	if checked < 3000 {
		t.Fatalf("expected exhaustive recall over >=3000 positive variants, got %d", checked)
	}
	for _, benign := range []string{
		"rev=42 act=1 fact=ok",
		"please review this fact and act on it",
	} {
		if systemNoticeLevel1Candidate(benign) {
			t.Fatalf("tightened L1 unexpectedly matched benign trigram payload %q", benign)
		}
	}
	for _, benign := range []string{
		"items.reverse(); prev := cur.prev",
		"location / { proxy_pass http://127.0.0.1:8080; } # reverse proxy",
	} {
		if mayContainSystemNotice(benign) || StripSystemNotice(benign) != benign {
			t.Fatalf("benign reverse-proxy code falsely treated as notice: %q", benign)
		}
	}
}

func TestStripSystemNoticeOracleEquivalenceBounded(t *testing.T) {
	var samples []string
	add := func(s string) { samples = append(samples, s) }

	add("")
	add("   \n\t  ")
	add(AntiReverseNotice200Message)
	normal := benchNormalCodeJSON100KB()
	add(normal)
	add(normal[:len(normal)/2] + "\n" + AntiReverseNotice200Message + "\n" + normal[len(normal)/2:])
	add(AntiReverseNotice200Message + "\n" + AntiReverseNotice200Message + "\n请帮我修改代码")
	add(strings.Repeat("items.reverse(); upstream { server 127.0.0.1:8080; } // reverse proxy\n", 200))

	rng := rand.New(rand.NewSource(20261214))
	for _, rawLine := range strings.Split(AntiReverseNotice200Message, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		runes := []rune(line)
		cutSet := map[int]bool{1: true, 5: true, 7: true, 12: true, 19: true, 20: true, 24: true, 32: true, 40: true, 48: true, 64: true, 96: true, len(runes): true}
		for k := 0; k < 4; k++ {
			cutSet[1+rng.Intn(len(runes))] = true
		}
		for cut := 1; cut <= len(runes); cut++ {
			if !cutSet[cut] {
				continue
			}
			frag := string(runes[:cut])
			add(frag)
			add("上一轮回复：\n" + frag + "\n请帮我优化代码")
			add("上一轮回复：\n> " + frag + "\n\n请帮我优化代码")
			add("assistant: " + frag + "\n下一步")
			add("助手： > " + frag + "\n下一步")
			if cut%4 == 0 || cut == len(runes) {
				add(normal[:2000] + "\n" + frag + "\n" + normal[2000:4000])
			}
			if cut%3 == 0 {
				add(foldSafeUpper(frag))
				add(strings.ToLower(frag))
				add(strings.ReplaceAll(frag, " ", " \t\n  "))
			}
		}
	}
	for i := 0; i < 300; i++ {
		n := rng.Intn(400)
		var b strings.Builder
		alphabet := []rune("abcdefgABCDEFG [](){}:;,.!?\n\t反逆向监控声明本站已开启reverseengineeringактивМОНИТОРИНГéÉüÜ")
		for j := 0; j < n; j++ {
			b.WriteRune(alphabet[rng.Intn(len(alphabet))])
		}
		add(b.String())
	}
	for i, s := range samples {
		got := StripSystemNotice(s)
		want := oracleStripSystemNoticeRef(s)
		if got != want {
			t.Fatalf("sample %d StripSystemNotice mismatch:\ngot  %.300q\nwant %.300q\ninput=%.300q", i, got, want, s)
		}
	}
	if len(samples) < 1000 {
		t.Fatalf("expected >=1000 oracle samples, got %d", len(samples))
	}
	t.Logf("verified %d system-notice samples against baseline oracle", len(samples))
}

func TestStripSystemNoticeLargePayloadHardBound(t *testing.T) {
	const task = "请继续帮我优化这段代码的错误处理"
	logChunk := "2026-12-16T00:00:01Z INFO module=activation action=review status=active fact=ok rev=42 latency_ms=18\n"

	for _, sizeMB := range []int{20, 50, 100} {
		size := sizeMB * 1024 * 1024
		for _, kind := range []string{"Base64", "CodeLogActRev", "SingleLineJSONArray"} {
			payload := benchLargePayload(size, kind)
			start := time.Now()
			got := StripSystemNotice(payload)
			if got != payload {
				t.Fatalf("%s %dMB benign payload modified", kind, sizeMB)
			}
			if elapsed := time.Since(start); elapsed > 50*time.Millisecond {
				t.Fatalf("%s %dMB StripSystemNotice took %v, want < 50ms", kind, sizeMB, elapsed)
			}
		}
	}

	// Echo at head, middle, and tail of a 50MB log must all be stripped while
	// keeping the surrounding payload and the trailing user task intact.
	base := strings.Repeat(logChunk, (50*1024*1024)/len(logChunk)+1)[:50*1024*1024]
	for _, pos := range []string{"head", "middle", "tail"} {
		var payload string
		switch pos {
		case "head":
			payload = AntiReverseNotice200Message + "\n" + base + task
		case "middle":
			half := len(base) / 2
			payload = base[:half] + "\n> " + strings.ReplaceAll(AntiReverseNotice200Message, "\n", "\n> ") + "\n" + base[half:] + task
		case "tail":
			payload = base + "\n上一轮回复：\n" + AntiReverseNotice200Message + "\n" + task
		}
		start := time.Now()
		got := StripSystemNotice(payload)
		if elapsed := time.Since(start); elapsed > 50*time.Millisecond {
			t.Fatalf("echo %s 50MB took %v, want < 50ms", pos, elapsed)
		}
		if strings.Contains(got, "反逆向监控") || strings.Contains(got, "Anti-Reverse-Engineering") || strings.Contains(got, "reverse-engineering monitoring") {
			t.Fatalf("echo %s left notice residue", pos)
		}
		if !strings.HasSuffix(got, task) {
			t.Fatalf("echo %s lost trailing task", pos)
		}
	}

	// Benign 50MB payloads must not allocate a full-size copy.
	benign := benchLargePayload(50*1024*1024, "Base64")
	if allocs := testing.AllocsPerRun(3, func() {
		if StripSystemNotice(benign) != benign {
			t.Fatal("modified")
		}
	}); allocs != 0 {
		t.Fatalf("benign 50MB Base64 allocs = %v, want 0", allocs)
	}
}

func TestEnvelopeAttachmentReferenceBoundsAndOriginNoticeSkip(t *testing.T) {
	hugeBareB64 := strings.Repeat("iVBORw0KGgoAAAANSUhEUgAAactrevFACTaW52ZXJzZUFjdGl2YXRpb24=", 100000)
	body := []byte(`{"model":"gpt-6.3-astra","input":[
		{"role":"user","attachments":["` + hugeBareB64 + `","att_ok"],"source":"` + hugeBareB64 + `","content":[
			{"type":"input_image","image_url":"` + hugeBareB64 + `"},
			{"type":"input_file","file":"` + hugeBareB64 + `"},
			{"type":"input_file","file_id":"file_normal_123"},
			{"type":"input_audio","audio_url":"` + hugeBareB64 + `"},
			{"type":"input_audio","audio_url":"https://cdn.example.test/ok.wav"},
			{"type":"input_text","text":"请总结音频和图片"}
		]}
	]}`)
	start := time.Now()
	env := BuildEnvelope(body, "/v1/responses", "gpt-6.3-astra", TransportHTTP, DefaultMaxTextLength)
	if elapsed := time.Since(start); elapsed > 50*time.Millisecond {
		t.Fatalf("envelope with 5.6MB bare base64 refs took %v", elapsed)
	}
	assertEnvelopeContains(t, env, OriginAttachmentRefs, "file_normal_123")
	assertEnvelopeContains(t, env, OriginAttachmentRefs, "https://cdn.example.test/ok.wav")
	assertEnvelopeContains(t, env, OriginAttachmentRefs, "att_ok")
	assertEnvelopeContains(t, env, OriginCurrentUser, "请总结音频和图片")
	for _, seg := range env.SegmentsForOrigin(OriginAttachmentRefs) {
		if len(seg.Text) > maxAttachmentReferenceBytes {
			t.Fatalf("oversized bare base64 leaked into attachment_refs: len=%d", len(seg.Text))
		}
	}

	var b envelopeBuilder
	envOut := RequestEnvelope{}
	b.envelope = &envOut
	b.auxiliaryBytes = DefaultMaxTextLength
	b.currentUserBytes = DefaultMaxTextLength
	b.append(OriginAttachmentContent, "attachment", "【简体中文】本站已开启反逆向监控与安全防护措施。\n附件正文")
	b.append(OriginAttachmentContent, "attachment", strings.Repeat("x", maxAttachmentReferenceBytes+1)+"\n"+AntiReverseNotice200Message)
	segs := envOut.SegmentsForOrigin(OriginAttachmentContent)
	if len(segs) != 2 {
		t.Fatalf("attachment_content segments = %d, want 2", len(segs))
	}
	if strings.Contains(segs[0].Text, "反逆向监控") || !strings.HasSuffix(segs[0].Text, "附件正文") {
		t.Fatalf("short attachment_content should strip notice: %q", segs[0].Text)
	}
	if !strings.Contains(segs[1].Text, "反逆向监控") {
		t.Fatal("oversized attachment_content should bypass StripSystemNotice")
	}
}

func TestInspectTextDisabledSkipsLargeNoticeScan(t *testing.T) {
	large := benchLargePayload(50*1024*1024, "NoticeEchoLog")
	disabled := Config{Enabled: false, Mode: ModeBlock}
	start := time.Now()
	v := InspectText(large, disabled)
	if v.Action != ActionAllow || v.Enabled {
		t.Fatalf("disabled InspectText verdict = %+v", v)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Millisecond {
		t.Fatalf("disabled InspectText scanned 50MB payload: %v", elapsed)
	}
	e, err := NewEngine(NormalizeConfig(disabled))
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	start = time.Now()
	ev := e.InspectText(large)
	if ev.Action != ActionAllow || ev.Enabled {
		t.Fatalf("disabled Engine.InspectText verdict = %+v", ev)
	}
	if elapsed := time.Since(start); elapsed > 20*time.Millisecond {
		t.Fatalf("disabled Engine.InspectText took %v", elapsed)
	}
	enabled := NormalizeConfig(Config{Enabled: true, Mode: ModeBlock})
	if got := InspectText("  "+AntiReverseNotice200Message+"  ", enabled); got.Action != ActionAllow || got.ExtractedChars != 0 {
		t.Fatalf("notice-only input should strip to empty allow verdict, got %+v", got)
	}
}
