package promptfilter

import (
	"strings"
	"testing"
	"unicode"
)

func TestStripSystemNoticeFullFragmentsTruncatedAndBenign(t *testing.T) {
	if got := StripSystemNotice(AntiReverseNotice200Message); got != "" {
		t.Fatalf("full notice should strip to empty, got %.160q", got)
	}
	for _, line := range strings.Split(AntiReverseNotice200Message, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		runes := []rune(line)
		for _, cut := range []int{len(runes), min(len(runes), 48)} {
			frag := string(runes[:cut])
			got := StripSystemNotice("上一轮回复：\n" + frag + "\n请帮我优化代码")
			if got != "上一轮回复：\n请帮我优化代码" && got != "上一轮回复：\n\n请帮我优化代码" {
				t.Fatalf("fragment %q not stripped cleanly: %q", frag, got)
			}
		}
	}
	benign := []string{
		"请帮我用 Go 实现 OAuth 授权回调",
		"我想了解逆向工程的学习路线",
		"This site has enabled a new dashboard, please review it.",
		"本站已开启新功能，请帮忙写个公告",
	}
	for _, b := range benign {
		if got := StripSystemNotice(b); got != b {
			t.Fatalf("benign text modified: got %q want %q", got, b)
		}
	}
	cfg := NormalizeConfig(Config{Enabled: true, Mode: ModeBlock})
	if got := InspectText(AntiReverseNotice200Message+"\n请帮我优化这段 Go 代码", cfg); got.Action == ActionBlock {
		t.Fatal("replayed system notice must not block the following user task")
	}
	body := []byte(`{"model":"gpt-5.5","input":[{"role":"assistant","content":"` + strings.ReplaceAll(AntiReverseNotice200Message, "\n", `\n`) + `"},{"role":"user","content":"请帮我优化这段 Go 代码"}]}`)
	env := BuildEnvelope(body, "/v1/responses", "gpt-5.5", TransportHTTP, 98304)
	if current := env.SegmentsForOrigin(OriginCurrentUser); len(current) != 1 || current[0].Text != "请帮我优化这段 Go 代码" {
		t.Fatal("response envelope did not preserve the user task")
	}
	for _, seg := range env.Segments {
		if strings.Contains(seg.Text, "反逆向监控") || strings.Contains(seg.Text, "bypassing licensing/activation") {
			t.Fatalf("envelope retained notice text in segment %+v", seg)
		}
	}
}

func foldSafeUpper(s string) string {
	return strings.Map(func(r rune) rune {
		u := unicode.ToUpper(r)
		if unicode.ToLower(u) == unicode.ToLower(r) {
			return u
		}
		return r
	}, s)
}

func TestMayContainSystemNoticeMultilingualSentencesWhitespaceAndCase(t *testing.T) {
	checked := 0
	for _, rawLine := range strings.Split(AntiReverseNotice200Message, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		body := strings.TrimSpace(systemNoticeLangTagRe.ReplaceAllString(line, ""))
		sents := splitNoticeSentences(body)
		for idx, sent := range sents {
			if idx >= 2 {
				break
			}
			expanded := strings.ReplaceAll(sent, " ", " \t\n  ")
			for _, variant := range []string{sent, foldSafeUpper(sent), strings.ToLower(sent), expanded} {
				checked++
				if !mayContainSystemNotice(variant) {
					t.Fatalf("mayContainSystemNotice missed sentence %d variant %.120q", idx, variant)
				}
				wrapped := "user prefix\n" + variant + "\nuser suffix"
				got := StripSystemNotice(wrapped)
				if strings.TrimSpace(got) != "user prefix\nuser suffix" && strings.TrimSpace(got) != "user prefix\n\nuser suffix" {
					t.Fatalf("sentence variant not stripped cleanly: %.120q -> %.160q", variant, got)
				}
			}
		}
		runes := []rune(line)
		bodyRunes := []rune(body)
		for srcIdx, src := range [][]rune{runes, bodyRunes} {
			cuts := []int{20, 21, 24, 28, 32, 40, 48}
			if srcIdx == 1 {
				cuts = []int{48, 56, 64}
			}
			for _, cut := range cuts {
				if len(src) < cut {
					continue
				}
				frag := string(src[:cut])
				if len([]rune(normalizeSystemNoticeText(frag))) < 20 {
					continue
				}
				for _, variant := range []string{frag, foldSafeUpper(frag), strings.ToLower(frag)} {
					if !mayContainSystemNotice(variant) {
						t.Fatalf("mayContainSystemNotice missed truncated line (%d): %q", cut, variant)
					}
				}
				got := StripSystemNotice("上一轮回复：\n> " + frag + "\n请帮我优化代码")
				if strings.Contains(got, frag) {
					t.Fatalf("truncated line (%d) not stripped: %q -> %q", cut, frag, got)
				}
			}
		}
	}
	if checked < 70 {
		t.Fatalf("expected at least 70 sentence variants across 37 languages, got %d", checked)
	}

	benign := []string{
		"items.reverse()\nreverse_list = list.reverse()",
		"location / {\n  proxy_pass http://127.0.0.1:8080; # reverse proxy\n}",
		`{"feature":"reverse_proxy","notice":"routine health check passed","items":[1,2,3]}`,
		"[TRACE] RecordServer.2026-12-12 status=200 latency_ms=18 module=reverse_proxy",
		"Please stop all related activities immediately. Thank you for your cooperation.",
		"Merci de votre coopération. Bonne journée !",
	}
	for _, b := range benign {
		if got := StripSystemNotice(b); got != b {
			t.Fatalf("benign text modified: got %q want %q", got, b)
		}
	}

	for pad := 0; pad < 35; pad++ {
		prefix := strings.Repeat("x", pad) + "\n"
		for _, probe := range []string{
			"[english] this site has en",
			"this site has enabled anti-reverse-engineering",
			"este sitio ha activado la supervisión",
			"tento web aktivoval monitorování",
			"kejuruteraan songsang, pemecahan",
			"pinagana ng site na ito ang anti-reverse",
			"laman ini telah mengaktifkan pemantauan",
			"REVERSE ENGINEERING, SOFTWARE CRACKING",
			"【简体中文】本站已开启反逆向监控",
		} {
			if !mayContainSystemNotice(prefix + probe) {
				t.Fatalf("alignment pad=%d missed %q", pad, probe)
			}
		}
	}
}

func TestNormalizeSystemNoticeTextFastPathEquivalence(t *testing.T) {
	ref := func(s string) string {
		var b strings.Builder
		inSpace := false
		for _, r := range s {
			if unicode.IsSpace(r) {
				if !inSpace && b.Len() > 0 {
					b.WriteByte(' ')
				}
				inSpace = true
				continue
			}
			inSpace = false
			b.WriteRune(unicode.ToLower(r))
		}
		return strings.TrimSpace(b.String())
	}
	samples := []string{
		"", "  ", "\t\r\n\v\f", "ABC def\x00GHI\x7f", "This\tSite\nHas  Enabled ANTI-REVERSE-ENGINEERING",
		"本站已开启\u3000反逆向监控\u00a0声明", "МОНИТОРИНГ\u2003Против РЕВЕРС-ИНЖИНИРИНГА", AntiReverseNotice200Message,
	}
	for _, s := range samples {
		if got, want := normalizeSystemNoticeText(s), ref(s); got != want {
			t.Fatalf("normalizeSystemNoticeText(%q) = %q, want %q", s, got, want)
		}
	}
}

func TestSystemNoticePreservesTaskAfterClippedLine(t *testing.T) {
	for _, rawLine := range strings.Split(AntiReverseNotice200Message, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		runes := []rune(line)
		for _, cut := range []int{len(runes), len(runes) - 1, len(runes) / 2} {
			if cut < 20 {
				continue
			}
			frag := string(runes[:cut])
			if !mayContainSystemNotice(frag) {
				t.Fatalf("missed notice prefix %.70q", frag)
			}
			got := StripSystemNotice("> " + frag + "\n请检查接口日志")
			if got != "请检查接口日志" {
				t.Fatalf("clipped line cut=%d: %.80q", cut, got)
			}
		}
	}
}

// Mixed complete lines and inline fragments must keep the second pass active.
func TestSystemNoticePreservesTaskAfterMixedEcho(t *testing.T) {
	var other string
	for _, line := range strings.Split(AntiReverseNotice200Message, "\n") {
		if strings.HasPrefix(line, "[English]") {
			other = splitNoticeSentences(strings.TrimSpace(systemNoticeLangTagRe.ReplaceAllString(line, "")))[0]
			break
		}
	}
	if other == "" {
		t.Fatal("missing notice fixture")
	}
	const task = "请优化错误处理"
	text := AntiReverseNotice200Message + "\n说明 " + other + "\n" + task
	if got := StripSystemNotice(text); strings.Contains(got, other) || !strings.HasPrefix(got, "说明") || !strings.HasSuffix(got, task) {
		t.Fatalf("mixed echo: %.120q", got)
	}
}

func TestSystemNoticeNegativeFilterPreservesEveryAnchor(t *testing.T) {
	if systemNoticeLookup == nil || len(systemNoticePrefixList) == 0 {
		t.Fatal("index not initialized")
	}
	for _, p := range systemNoticePrefixList {
		for _, s := range []string{p.anchor, p.full, strings.ToUpper(p.anchor), strings.ReplaceAll(p.anchor, " ", " \t\n ")} {
			input := "previous content\n" + s + "\nfollowing task"
			if oracleMayContainSystemNoticeBoundedRef(input) && !mayContainSystemNotice(input) {
				t.Fatalf("missed notice anchor %q", p.anchor)
			}
		}
	}
	line := strings.Split(AntiReverseNotice200Message, "\n")[0]
	if got := StripSystemNotice(line + "\n请检查接口日志"); got != "请检查接口日志" {
		t.Fatalf("lost ordinary user task %q", got)
	}
}
