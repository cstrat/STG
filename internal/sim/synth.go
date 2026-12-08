// Package sim implements STG's opt-in security simulations. Every one is
// benign by construction:
//
//   - DLP uploads send data that this file invents. Nothing in the package
//     opens, reads or lists files, so there is no way to upload a user's file.
//   - The anti-malware test fetches the industry-standard EICAR test file
//     into memory and never writes it anywhere.
//   - The port scan uses ordinary TCP connections to targets the user typed
//     in, rate limited and capped, and only after a per-run confirmation.
package sim

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"regexp"
	"strings"
)

// Gen invents personal-looking records. The numbers pass the public
// checksum for their type (so DLP sensors recognise them) but belong to
// nobody: card numbers use the card schemes' published test prefixes.
type Gen struct{ r *rand.Rand }

// NewGen returns a generator. The same seed gives the same data.
func NewGen(seed uint64) *Gen { return &Gen{r: rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15))} }

func (g *Gen) digits(n int) []int {
	d := make([]int, n)
	for i := range d {
		d[i] = g.r.IntN(10)
	}
	return d
}

func str(d []int) string {
	var b strings.Builder
	for _, v := range d {
		b.WriteByte(byte('0' + v))
	}
	return b.String()
}

func onlyDigits(s string) []int {
	var d []int
	for _, c := range s {
		if c >= '0' && c <= '9' {
			d = append(d, int(c-'0'))
		}
	}
	return d
}

// luhnSum is the Luhn checksum of d, whose last digit is the check digit.
func luhnSum(d []int) int {
	sum := 0
	for i := range d {
		v := d[len(d)-1-i]
		if i%2 == 1 {
			if v *= 2; v > 9 {
				v -= 9
			}
		}
		sum += v
	}
	return sum
}

// LuhnValid reports whether s (digits, spaces and hyphens ignored) passes
// the Luhn check used by payment cards.
func LuhnValid(s string) bool {
	d := onlyDigits(s)
	return len(d) >= 12 && luhnSum(d)%10 == 0
}

// Card scheme test prefixes (the ranges the schemes publish for testing).
var cardPrefixes = []struct {
	prefix string
	length int
}{{"424242", 16}, {"411111", 16}, {"555555", 16}, {"510510", 16}, {"378282", 15}, {"601111", 16}}

// CreditCard returns a Luhn-valid number on a published test prefix.
func (g *Gen) CreditCard() string {
	p := cardPrefixes[g.r.IntN(len(cardPrefixes))]
	d := append(onlyDigits(p.prefix), g.digits(p.length-len(p.prefix))...)
	d[len(d)-1] = 0
	d[len(d)-1] = (10 - luhnSum(d)%10) % 10
	return str(d)
}

var tfnWeights = []int{1, 4, 3, 7, 5, 8, 6, 9, 10}

// TFNValid reports whether s is a 9-digit number passing the Australian
// Tax File Number checksum.
func TFNValid(s string) bool {
	d := onlyDigits(s)
	if len(d) != 9 {
		return false
	}
	sum := 0
	for i, w := range tfnWeights {
		sum += d[i] * w
	}
	return sum%11 == 0
}

// TFN returns a number in Australian Tax File Number format with a valid
// checksum, written "123 456 789".
func (g *Gen) TFN() string {
	for {
		d := g.digits(9)
		if d[0] == 0 {
			continue
		}
		// Solve for the last digit (weight 10, i.e. -1 mod 11).
		sum := 0
		for i := 0; i < 8; i++ {
			sum += d[i] * tfnWeights[i]
		}
		if last := sum % 11; last < 10 {
			d[8] = last
			s := str(d)
			return s[:3] + " " + s[3:6] + " " + s[6:]
		}
	}
}

var medicareWeights = []int{1, 3, 7, 9, 1, 3, 7, 9}

// MedicareValid reports whether s is a 10-digit Australian Medicare card
// number with a valid check digit.
func MedicareValid(s string) bool {
	d := onlyDigits(s)
	if len(d) != 10 || d[0] < 2 || d[0] > 6 {
		return false
	}
	sum := 0
	for i, w := range medicareWeights {
		sum += d[i] * w
	}
	return sum%10 == d[8]
}

// Medicare returns a number in Australian Medicare card format with a
// valid check digit, written "2123 45670 1".
func (g *Gen) Medicare() string {
	d := g.digits(10)
	d[0] = 2 + g.r.IntN(5)
	sum := 0
	for i, w := range medicareWeights {
		sum += d[i] * w
	}
	d[8] = sum % 10
	d[9] = 1 + g.r.IntN(5)
	s := str(d)
	return s[:4] + " " + s[4:9] + " " + s[9:]
}

var (
	firstNames = []string{"Alex", "Bailey", "Casey", "Dana", "Eli", "Frankie", "Georgie", "Harper", "Indi", "Jordan", "Kai", "Lee", "Morgan", "Noor", "Ollie", "Priya", "Quinn", "Riley", "Sam", "Tao"}
	lastNames  = []string{"Nguyen", "Smith", "Kowalski", "Singh", "Brown", "Papadopoulos", "Wilson", "Chen", "Taylor", "Rossi", "Martin", "Khan", "Anderson", "Lee", "Walker", "Murphy"}
	streets    = []string{"Example St", "Sample Rd", "Test Ave", "Placeholder Pde", "Demo Cres"}
	suburbs    = []string{"Sydney NSW 2000", "Melbourne VIC 3000", "Brisbane QLD 4000", "Perth WA 6000", "Adelaide SA 5000", "Hobart TAS 7000"}
)

// Australian passport numbers are one or two letters and seven digits.
var passportPrefixes = []string{"N", "E", "D", "F", "A", "C", "U", "X", "PA", "PB", "PC", "PD", "PE", "PF"}

var passportRe = regexp.MustCompile(`^[A-Z]{1,2}[0-9]{7}$`)

// PassportValid reports whether s has the form of an Australian passport
// number.
func PassportValid(s string) bool { return passportRe.MatchString(s) }

// Passport returns a random number in Australian passport format. The
// format has no check digit and no range reserved for testing, so unlike the
// other kinds a value cannot be shown to be unissued; it is random and is
// only ever sent beside an invented name.
func (g *Gen) Passport() string {
	return passportPrefixes[g.r.IntN(len(passportPrefixes))] + str(g.digits(7))
}

// Record is one invented person.
type Record struct {
	Name       string `json:"name"`
	Email      string `json:"email"`
	Address    string `json:"address"`
	CreditCard string `json:"credit_card"`
	TFN        string `json:"tax_file_number"`
	Medicare   string `json:"medicare_number"`
	Passport   string `json:"passport_number"`
}

// Record invents one person. Email addresses use the reserved example.com.
func (g *Gen) Record() Record {
	first, last := firstNames[g.r.IntN(len(firstNames))], lastNames[g.r.IntN(len(lastNames))]
	return Record{
		Name:       first + " " + last,
		Email:      strings.ToLower(first+"."+last) + fmt.Sprintf("%d@example.com", g.r.IntN(90)+10),
		Address:    fmt.Sprintf("%d %s, %s", 1+g.r.IntN(200), streets[g.r.IntN(len(streets))], suburbs[g.r.IntN(len(suburbs))]),
		CreditCard: g.CreditCard(),
		TFN:        g.TFN(),
		Medicare:   g.Medicare(),
		Passport:   g.Passport(),
	}
}

// Records invents n people.
func (g *Gen) Records(n int) []Record {
	out := make([]Record, n)
	for i := range out {
		out[i] = g.Record()
	}
	return out
}

// Notice heads every generated document.
const Notice = "SYNTHETIC TEST DATA generated by STG. Not real people, cards or tax records."

// field returns the record's number of one kind.
func (r Record) field(k DataKind) string {
	switch k.Key {
	case "card":
		return r.CreditCard
	case "tfn":
		return r.TFN
	case "passport":
		return r.Passport
	}
	return r.Medicare
}

// Export renders records as a plain document holding the given kinds of
// number, each value on its own line with its label beside it.
func Export(recs []Record, kinds []DataKind) []byte {
	var b bytes.Buffer
	b.WriteString(Notice + "\n\n")
	for _, r := range recs {
		fmt.Fprintf(&b, "Customer: %s\nEmail: %s\n", r.Name, r.Email)
		for _, k := range kinds {
			fmt.Fprintf(&b, "%s: %s\n", k.Label, r.field(k))
		}
		b.WriteString("\n")
	}
	return b.Bytes()
}

// JSON renders records as an API-style payload holding the given kinds of
// number, under plain-word field names.
func JSON(recs []Record, kinds []DataKind) []byte {
	rows := make([]map[string]string, len(recs))
	for i, r := range recs {
		rows[i] = map[string]string{"Name": r.Name, "Email": r.Email}
		for _, k := range kinds {
			rows[i][k.Label] = r.field(k)
		}
	}
	b, _ := json.MarshalIndent(map[string]any{"notice": Notice, "customers": rows}, "", "  ")
	return b
}

// DataKind is one type of sensitive-looking number a DLP rule looks for.
type DataKind struct {
	Key  string // how a campaign names it: card, tfn, medicare, passport
	Name string // shown in results
	// Label is written beside every value, in plain words. DLP rules for
	// these numbers usually only match when such a keyword is next to the
	// number; code-style names like tax_file_number were seen not to count.
	Label string
	// Short is a one-word label, used as well in URL-encoded forms: there
	// the spaces of Label become "+", which was seen to stop a keyword rule
	// from recognising it.
	Short string
	value func(g *Gen) string
}

// DataKinds are sent one at a time as well as together, so the results show
// which DLP rule caught what.
var DataKinds = []DataKind{
	{"card", "credit card numbers", "Credit Card Number", "CreditCard", (*Gen).CreditCard},
	{"tfn", "Australian tax file numbers", "Tax File Number (TFN)", "TFN", (*Gen).TFN},
	{"medicare", "Australian Medicare numbers", "Medicare Card Number", "Medicare", (*Gen).Medicare},
	{"passport", "Australian passport numbers", "Australian Passport Number", "Passport", (*Gen).Passport},
}

// group writes card digits in the usual blocks of four (4-6-5 for 15 digits).
func group(digits, sep string) string {
	if len(digits) == 15 {
		return digits[:4] + sep + digits[4:10] + sep + digits[10:]
	}
	var parts []string
	for len(digits) > 4 {
		parts, digits = append(parts, digits[:4]), digits[4:]
	}
	return strings.Join(append(parts, digits), sep)
}

// Values invents n numbers of one kind, cycling through the ways people
// write them: with spaces, with no separators and, for cards, with dashes.
func (g *Gen) Values(k DataKind, n int) []string {
	out := make([]string, n)
	for i := range out {
		v := k.value(g)
		plain := strings.ReplaceAll(v, " ", "")
		switch {
		case k.Key == "card":
			out[i] = []string{group(plain, " "), plain, group(plain, "-")}[i%3]
		case i%2 == 1:
			out[i] = plain
		default:
			out[i] = v
		}
	}
	return out
}

// Text renders one kind of number as a plain document, one labelled value
// per customer.
func (g *Gen) Text(k DataKind, n int) []byte {
	var b bytes.Buffer
	b.WriteString(Notice + "\n\n")
	for _, v := range g.Values(k, n) {
		r := g.Record()
		fmt.Fprintf(&b, "Customer: %s\n%s: %s\n\n", r.Name, k.Label, v)
	}
	return b.Bytes()
}
