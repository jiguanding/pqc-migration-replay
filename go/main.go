// Independent reader for the public fixtures. Never reads the JavaScript
// decisions. An observation contains a case ID, normalized input hash and bit.
package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	d44 "github.com/cloudflare/circl/sign/mldsa/mldsa44"
	d65 "github.com/cloudflare/circl/sign/mldsa/mldsa65"
	d87 "github.com/cloudflare/circl/sign/mldsa/mldsa87"
)

func must(e error) {
	if e != nil {
		panic(e)
	}
}
func check(ok bool, what string) {
	if !ok {
		panic(what)
	}
}
func unhex(s string) []byte  { v, e := hex.DecodeString(s); must(e); return v }
func digest(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }

type Entry struct {
	SHA256 string
	Bytes  int
}
type Result struct {
	ID, InputID string
	Valid       bool
}

var rows []Result
var ids = make(map[string]bool)
var manifest map[string]Entry

func read(name string, out any) {
	b, e := os.ReadFile(filepath.Join(os.Args[1], name+".json"))
	must(e)
	item := manifest[name]
	check(digest(b) == item.SHA256 && len(b) == item.Bytes, name+" input mismatch")
	must(json.Unmarshal(b, out))
}

func test(id, alg, p, m, s string, c *string) bool {
	check(!ids[id], "duplicate "+id)
	ids[id] = true
	pk, msg, sig := unhex(p), unhex(m), unhex(s)
	var ctx []byte
	if c != nil {
		ctx = unhex(*c)
	}
	var valid bool
	switch alg {
	case "ML-DSA-44":
		var key d44.PublicKey
		must(key.UnmarshalBinary(pk))
		valid = d44.Verify(&key, msg, ctx, sig)
	case "ML-DSA-65":
		var key d65.PublicKey
		must(key.UnmarshalBinary(pk))
		valid = d65.Verify(&key, msg, ctx, sig)
	case "ML-DSA-87":
		var key d87.PublicKey
		must(key.UnmarshalBinary(pk))
		valid = d87.Verify(&key, msg, ctx, sig)
	case "Ed25519":
		check(c == nil, "Ed25519 takes no context")
		valid = ed25519.Verify(pk, msg, sig)
	default:
		panic("unknown algorithm")
	}
	b, e := json.Marshal([]string{alg, strings.ToLower(p), strings.ToLower(m), strings.ToLower(s), hex.EncodeToString(ctx)})
	must(e)
	rows = append(rows, Result{id, digest(b), valid})
	return valid
}

type ACVP struct {
	VsID                      int
	Algorithm, Mode, Revision string
	TestGroups                []struct {
		TgID                                      int
		SignatureInterface, PreHash, ParameterSet string
		Tests                                     []struct {
			TcID                   int
			PK, Message, Signature string
			Context                *string
			TestPassed             *bool
		}
	}
}

func acvp() {
	var prompt, answer ACVP
	read("prompt", &prompt)
	read("expectedResults", &answer)
	exp := map[string]bool{}
	for _, d := range []*ACVP{&prompt, &answer} {
		check(d.VsID == 42 && d.Algorithm == "ML-DSA" && d.Mode == "sigVer" && d.Revision == "FIPS204", "vector set")
	}
	for _, g := range answer.TestGroups {
		for _, t := range g.Tests {
			id := fmt.Sprintf("a%d.%d", g.TgID, t.TcID)
			_, seen := exp[id]
			check(!seen && t.TestPassed != nil, id+" answer")
			exp[id] = *t.TestPassed
		}
	}
	check(len(exp) == 180, "unexpected answer count")
	for _, g := range prompt.TestGroups {
		if g.SignatureInterface != "external" || g.PreHash != "pure" {
			continue
		}
		for _, t := range g.Tests {
			id := fmt.Sprintf("a%d.%d", g.TgID, t.TcID)
			want, exists := exp[id]
			check(exists && t.Context != nil, id+" fields")
			got := test(id, g.ParameterSet, t.PK, t.Message, t.Signature, t.Context)
			check(got == want, id+" mismatch")
		}
	}
	check(len(rows) == 45, "pure/external count")
}

type Item struct {
	TcID             int
	Msg, Sig, Result string
	Ctx              *string
}
type WY struct {
	Algorithm  string
	TestGroups []struct {
		PublicKey string
		Tests     []Item
	}
}

func wy(n string) {
	var doc WY
	read("wy"+n, &doc)
	check(doc.Algorithm == "ML-DSA-"+n, n)
	// Look up by ID within a group that contains all four controls.
	var groupCount int
	for _, g := range doc.TestGroups {
		w := map[int]Item{}
		for _, t := range g.Tests {
			if t.TcID >= 1 && t.TcID <= 4 {
				w[t.TcID] = t
			}
		}
		if len(w) == 0 {
			continue
		}
		groupCount++
		check(len(w) == 4 && w[1].Ctx == nil && *w[2].Ctx == "" && w[2].Sig == w[1].Sig, "baseline")
		for from := 1; from <= 4; from++ {
			t := w[from]
			check(t.Result == "valid" && t.Msg == w[1].Msg, "source rows")
			id := fmt.Sprintf("wy%s.%d", n, from)
			check(test(id, doc.Algorithm, g.PublicKey, t.Msg, t.Sig, t.Ctx), id)
			if from == 1 {
				continue
			}
			for to := 2; to <= 4; to++ {
				if from == to {
					continue
				}
				x := fmt.Sprintf("x%s.%d-%d", n, from, to)
				check(!test(x, doc.Algorithm, g.PublicKey, t.Msg, t.Sig, w[to].Ctx), x)
			}
		}
	}
	check(groupCount == 1, n+" group count")
}

// Replay raw observations for the separately signed migration fixtures.
type Migration struct {
	Keys     map[string]map[string]string
	Messages map[string]string
	Checks   []struct {
		ID, Signer, Alg, Msg, Sig string
		Ctx                       *string
		Expected                  *bool
	}
}

func localFixture(path string) {
	var v Migration
	b, e := os.ReadFile(path)
	must(e)
	must(json.Unmarshal(b, &v))
	check(len(v.Checks) > 0, "no migration evidence")
	for _, t := range v.Checks {
		pk := v.Keys[t.Signer][t.Alg]
		m, found := v.Messages[t.Msg]
		check(found && t.Expected != nil && len(pk) > 0 && len(t.ID) > 0, "missing data")
		check(test(t.ID, t.Alg, pk, m, t.Sig, t.Ctx) == *t.Expected, t.ID)
	}
}
func main() {
	check(len(os.Args) >= 3, "usage: go run . INPUT_DIR SOURCE_MANIFEST [LOCAL_FIXTURES...]")
	b, e := os.ReadFile(os.Args[2])
	must(e)
	must(json.Unmarshal(b, &manifest))
	acvp()
	for _, n := range []string{"44", "65", "87"} {
		wy(n)
	}
	check(len(rows) == 75, "coverage rows")
	for _, path := range os.Args[3:] {
		localFixture(path)
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].ID < rows[j].ID })
	must(json.NewEncoder(os.Stdout).Encode(rows))
}
