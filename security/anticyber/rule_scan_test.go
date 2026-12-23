package anticyber

import (
	"math/rand"
	"regexp"
	"strings"
	"testing"
	"unicode"
)

func TestRuleScanRechecksAfterEveryChange(t *testing.T) {
	var scan ruleScan
	long := strings.Repeat("archive review notes. ", 440)
	inputs := []string{
		long, long + "<environment_context>test</environment_context>\n<task>summary</task>",
		long + "\nuser: review the result\n", long + "\nFrom: user\n[Sheet: build]\n<image data=\"1\">",
		"https://demo.example.test:443/info " + long, "HTTPſ://demo.example.net " + long,
		long + "\nabc.Kd 203.0.113.1 🌤", long + "\xff\xf0\x97",
		strings.Repeat("构建已完成。数值已记录，阶段 2。", 320),
	}
	for re, req := range l1Literals {
		if req == nil {
			continue
		}
		for _, s := range inputs {
			if !scan.possible(s, re) && re.MatchString(s) {
				t.Fatal("required expression incorrectly excluded")
			}
		}
	}
	unknown := regexp.MustCompile("archive")
	if !scan.matches(long, unknown) {
		t.Fatal("unregistered expression must still run")
	}
	s := long + "<task>x</task>"
	if !scan.matches(s, taskTagRe) {
		t.Fatal("expected task tag")
	}
	s = scan.replace(s, taskTagRe, "<image data=\"1\">")
	if scan.matches(s, taskTagRe) || !scan.matches(s, learnImageTagRe) {
		t.Fatal("stale frame index")
	}
	if scan.matches(long, learnImageTagRe) {
		t.Fatal("unexpected image")
	}
}

func TestRuleScanFoldWidthExact(t *testing.T) {
	ref := func(s string) string {
		var out strings.Builder
		for _, r := range s {
			switch {
			case r == 0x3000:
				out.WriteByte(' ')
			case r >= 0xFF01 && r <= 0xFF5E:
				out.WriteRune(unicode.ToLower(r - 0xFEE0))
			case r == 0x200B || r == 0x200C || r == 0x200D || r == 0xFEFF:
			default:
				out.WriteRune(unicode.ToLower(r))
			}
		}
		return out.String()
	}
	rng := rand.New(rand.NewSource(16))
	var all strings.Builder
	for r := rune(0); r <= unicode.MaxRune; r++ {
		all.WriteRune(r)
	}
	inputs := []string{"\xff\xaa\uFFFD", "a\x80b\xfe", "１２３　Ｈｅｌｌｏ K ſ \u200b Σ", all.String()}
	for range 256 {
		raw := make([]byte, rng.Intn(180))
		rng.Read(raw)
		inputs = append(inputs, string(raw))
	}
	for i, s := range inputs {
		if foldWidthAndCase(s) != ref(s) {
			t.Fatalf("folding differs, case %d", i)
		}
	}
}

func checkRuleScanSeparators(t *testing.T, s string) {
	t.Helper()
	domain, ip := targetSeparators(s)
	if !domain && bareDomainRe.MatchString(s) || !ip && ipv4PatternRe.MatchString(s) {
		t.Fatal("separator check hid a target")
	}
}

func TestRuleScanTargetSeparators(t *testing.T) {
	prefix := strings.Repeat("build.stage(42) ", 160)
	for _, s := range strings.Split(bareDomainSuffixes, "|") {
		for _, v := range []string{s, strings.ToUpper(s), strings.ReplaceAll(s, "s", "ſ")} {
			checkRuleScanSeparators(t, prefix+"name."+v)
			checkRuleScanSeparators(t, "test."+v+" "+prefix)
		}
	}
	for _, v := range []string{"0.0.0.0", "203.0.113.1", ".1.2.3.4", "a.b.c.d", "host.ſite", "repo.ſhop", "demo.中国", "report.md", "x\xff.y", "a.1.0.0.255"} {
		checkRuleScanSeparators(t, prefix+v)
	}
}

func FuzzRuleScanSeparators(f *testing.F) {
	for _, s := range []string{"A.Example", "host.ſite", "0.0.0.0", "notes.dev", "report.log", "例子.中国"} {
		f.Add(s)
	}
	prefix := strings.Repeat(" ", 2048)
	f.Fuzz(func(t *testing.T, s string) {
		if len(s) > 4096 {
			t.Skip()
		}
		checkRuleScanSeparators(t, prefix+s)
	})
}
