package sim

import (
	"archive/zip"
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestGeneratorsProduceValidChecksums(t *testing.T) {
	g := NewGen(1)
	for i := 0; i < 500; i++ {
		if c := g.CreditCard(); !LuhnValid(c) || (len(c) != 15 && len(c) != 16) {
			t.Fatalf("card %q fails Luhn or length", c)
		}
		if n := g.TFN(); !TFNValid(n) {
			t.Fatalf("TFN %q fails its checksum", n)
		}
		if n := g.Medicare(); !MedicareValid(n) {
			t.Fatalf("Medicare %q fails its check digit", n)
		}
	}
}

func TestValidatorsRejectBadNumbers(t *testing.T) {
	// Known-good public examples, then the same with one digit changed.
	if !LuhnValid("4242 4242 4242 4242") || LuhnValid("4242 4242 4242 4243") {
		t.Error("Luhn check is wrong")
	}
	if !TFNValid("123 456 782") || TFNValid("123 456 789") {
		t.Error("TFN check is wrong")
	}
	if !MedicareValid("2123 45670 1") || MedicareValid("2123 45671 1") {
		t.Error("Medicare check is wrong")
	}
}

func TestCardsUseTestPrefixesOnly(t *testing.T) {
	g := NewGen(7)
	for i := 0; i < 200; i++ {
		c := g.CreditCard()
		ok := false
		for _, p := range cardPrefixes {
			ok = ok || strings.HasPrefix(c, p.prefix)
		}
		if !ok {
			t.Fatalf("card %q is not on a published test prefix", c)
		}
	}
}

func TestSameSeedSameData(t *testing.T) {
	a, b := Export(NewGen(42).Records(20), DataKinds), Export(NewGen(42).Records(20), DataKinds)
	if !bytes.Equal(a, b) {
		t.Error("same seed gave different data")
	}
	if bytes.Equal(a, Export(NewGen(43).Records(20), DataKinds)) {
		t.Error("different seeds gave the same data")
	}
	for _, doc := range [][]byte{a, JSON(NewGen(1).Records(3), DataKinds)} {
		if !bytes.Contains(doc, []byte("SYNTHETIC TEST DATA")) {
			t.Error("document is not labelled synthetic")
		}
	}
	if !strings.Contains(NewGen(3).Record().Email, "@example.com") {
		t.Error("email is not on the reserved example.com domain")
	}
}

// The DLP simulation must have no way to read a user's files: nothing in
// this package may touch the filesystem at all.
func TestPackageNeverTouchesFiles(t *testing.T) {
	files, _ := filepath.Glob("*.go")
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, banned := range []string{`"os"`, `"io/ioutil"`, `"io/fs"`, `"path/filepath"`, `"embed"`, `"os/exec"`, `"syscall"`} {
			if bytes.Contains(src, []byte(banned)) {
				t.Errorf("%s imports %s", f, banned)
			}
		}
		if bytes.Contains(src, []byte("InsecureSkipVerify")) {
			t.Errorf("%s disables certificate verification", f)
		}
	}
}

func TestContainsEICAR(t *testing.T) {
	file := append(append([]byte{}, eicarHead...), eicarTail...)
	zipOf := func(name string, data []byte) []byte {
		var b bytes.Buffer
		w := zip.NewWriter(&b)
		f, _ := w.Create(name)
		f.Write(data)
		w.Close()
		return b.Bytes()
	}
	once := zipOf("eicar.com", file)
	if !ContainsEICAR(file, 0) || !ContainsEICAR(append(file, '\r', '\n'), 0) {
		t.Error("plain test file not recognised")
	}
	if !ContainsEICAR(once, 0) || !ContainsEICAR(zipOf("eicar_com.zip", once), 0) {
		t.Error("zipped test file not recognised")
	}
	if ContainsEICAR([]byte("<html>Blocked: EICAR-STANDARD-ANTIVIRUS-TEST-FILE detected</html>"), 0) {
		t.Error("a block page that names the file was taken for the file")
	}
	if ContainsEICAR(zipOf("readme.txt", []byte("hello")), 0) || ContainsEICAR(nil, 0) {
		t.Error("false positive")
	}
}

func TestParsePorts(t *testing.T) {
	got, err := ParsePorts(" 443, 22,80 , 8000-8002,80")
	if err != nil || len(got) != 6 || got[0] != 22 || got[5] != 8002 {
		t.Errorf("got %v, %v", got, err)
	}
	for _, bad := range []string{"0", "70000", "90-80", "ssh", "1-", "-5"} {
		if _, err := ParsePorts(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestPlanSafetyRules(t *testing.T) {
	env := Env{MaxPorts: 10, PortRate: 20}
	bad := map[string]Test{
		"port scan with no target":       {Type: PortScan, Ports: "80"},
		"port scan of a range":           {Type: PortScan, Targets: []string{"10.0.0.0/24"}, Ports: "80"},
		"port scan with no ports":        {Type: PortScan, Targets: []string{"127.0.0.1"}},
		"port scan over the cap":         {Type: PortScan, Targets: []string{"127.0.0.1"}, Ports: "1-11"},
		"dlp to a non-http target":       {Type: DLP, Targets: []string{"file:///etc/passwd"}},
		"beacon faster than twice a sec": {Type: Beacon, Targets: []string{"http://sink.example/"}, Interval: 1},
		"dns with no domain":             {Type: DNS},
		"unknown type":                   {Type: "wipe"},
	}
	for name, tc := range bad {
		if _, err := Plan(tc, env); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	steps, err := Plan(Test{Type: PortScan, Targets: []string{"127.0.0.1", "localhost"}, Ports: "1-10"}, env)
	if err != nil || len(steps) != 20 {
		t.Fatalf("port scan plan: %d steps, %v", len(steps), err)
	}
	if steps[0].Wait.Milliseconds() != 50 {
		t.Errorf("rate limit not applied: wait %s", steps[0].Wait)
	}
	if steps, err := Plan(Test{Type: EICAR}, env); err != nil || len(steps) != len(DefaultEICARURLs) {
		t.Errorf("eicar plan: %d steps, %v", len(steps), err)
	}
	if a, b := RandomLabel(), RandomLabel(); a == b || len(a) != 32 {
		t.Errorf("labels %q %q", a, b)
	}
}

// Every DLP upload carries valid numbers of the type it is named for, and
// the per-type uploads carry no other type.
func TestDLPVariants(t *testing.T) {
	valid := map[string]func(string) bool{"card": LuhnValid, "tfn": TFNValid, "medicare": MedicareValid, "passport": PassportValid}
	g := NewGen(7)
	for _, k := range DataKinds {
		vals := g.Values(k, 6)
		forms := map[bool]bool{}
		for _, v := range vals {
			if !valid[k.Key](v) {
				t.Errorf("%s: %q is not valid", k.Key, v)
			}
			forms[strings.ContainsAny(v, " -")] = true
		}
		if k.Key == "passport" {
			forms[true] = true // a passport number is written one way
		}
		if len(forms) != 2 {
			t.Errorf("%s: want both separated and unseparated forms, got %v", k.Key, vals)
		}
		doc := string(g.Text(k, 4))
		if !strings.Contains(doc, Notice) || strings.Count(doc, k.Label+": ") != 4 {
			t.Errorf("%s text document:\n%s", k.Key, doc)
		}
	}
	if !strings.Contains(DataKinds[1].Label, "TFN") {
		t.Error("the tax file number label must carry the keyword TFN")
	}

	number := regexp.MustCompile(`\b[A-Z]{1,2}\d{7}\b|\d[\d -]{7,18}\d`)
	for _, keys := range [][]string{nil, {"tfn"}, {"medicare", "card"}, {"passport"}, {"passport", "tfn", "card"}} {
		kinds, err := kindsFor(keys)
		if err != nil {
			t.Fatalf("kindsFor(%v): %v", keys, err)
		}
		all, _ := methodsFor(nil)
		if n := len(dlpVariants(kinds, all)); n != 4*len(kinds)+map[bool]int{true: 2}[len(kinds) > 1] {
			t.Errorf("%v: %d variants with every method", keys, n)
		}
		for _, v := range dlpVariants(kinds, all) {
			sent := v.sent(NewGen(5))
			isForm, hasFile := strings.Contains(v.shape, "web form"), strings.Contains(sent.Body, `filename="`)
			if isForm && (hasFile || !strings.Contains(sent.ContentType, "form")) {
				t.Errorf("%s: not a plain web form (%s)", v.name, sent.ContentType)
			}
		}
		// One method alone gives only that method.
		for _, m := range DLPMethods {
			only, _ := methodsFor([]string{m})
			want := len(kinds)
			if len(kinds) > 1 && (m == "file" || m == "json") {
				want++
			}
			if n := len(dlpVariants(kinds, only)); n != want {
				t.Errorf("%v, method %s: %d variants, want %d", keys, m, n, want)
			}
		}
		// The checks below are for the unencoded methods.
		plain, _ := methodsFor([]string{"file", "json"})
		vs := dlpVariants(kinds, plain)
		want := 2 * len(kinds)
		if len(kinds) > 1 {
			want += 2
		}
		if len(vs) != want {
			t.Errorf("%v: %d variants, want %d", keys, len(vs), want)
		}
		chosen := map[string]bool{}
		for _, k := range kinds {
			chosen[k.Key] = true
		}
		for _, v := range vs {
			sent := v.sent(NewGen(11))
			if sent.ContentType == "" || sent.Shape == "" || len(sent.Data) == 0 {
				t.Errorf("%s: %+v", v.name, sent)
			}
			// Multipart boundary lines are random hex, not data.
			body := regexp.MustCompile(`(?m)^--.*$`).ReplaceAllString(sent.Body, "")
			// Labels reach the DLP engine as plain words: nothing is
			// URL-encoded and no code-style field name is used.
			if isFile := strings.Contains(sent.Body, `filename="`); isFile != strings.HasPrefix(sent.ContentType, "multipart/") {
				t.Errorf("%s: a multipart upload must be a file upload, nothing else may be multipart", v.name)
			}
			if strings.Contains(sent.ContentType, "urlencoded") || regexp.MustCompile(`[a-z]_[a-z]`).MatchString(body) {
				t.Errorf("%s: encoded or code-style content:\n%s", v.name, body)
			}
			for _, k := range DataKinds {
				has := strings.Contains(body, k.Label)
				carries := false
				for _, d := range sent.Data {
					carries = carries || d == k.Key
				}
				if has != carries {
					t.Errorf("%s: label %q present=%v, want %v", v.name, k.Label, has, carries)
				}
			}
			// Every number in it is valid for one of the kinds it carries.
			nums := number.FindAllString(body, -1)
			if len(nums) == 0 {
				t.Errorf("%s: no numbers", v.name)
			}
			for _, num := range nums {
				ok := false
				for _, d := range sent.Data {
					ok = ok || valid[d](num)
				}
				if !ok {
					t.Errorf("%s carries %q, which is none of %v", v.name, num, sent.Data)
				}
			}
		}
	}
	if _, err := kindsFor([]string{"licence"}); err == nil {
		t.Error("unknown data type accepted")
	}
	if _, err := methodsFor([]string{"ftp"}); err == nil {
		t.Error("unknown method accepted")
	}
}
