// Our published vector file, checked against AU-HC's OWN hash function.
//
// THIS FILE IS THE POINT OF THE VECTOR SET. Everything else in verifier/ is
// ours checking ours: SPEC-1.91.md section 4's anchors were computed by
// record/Eg.java and recomputed by verifier/Hash.java, which is two of our own
// implementations agreeing through a document. This program hands the SAME
// published file to software this project did not write, and compares.
//
// IT CALLS THEIR FUNCTION AND COPIES NOTHING. crypto.Hash is AU-HC's, from
// electionguard-verifier-go, MIT-licensed and credited in ../../../NOTICE. The
// only thing here is the glue: read the file, build their argument types, call,
// compare.
//
// WHAT IT CANNOT CHECK, counted and named rather than skipped quietly:
//   - `enc` cases. Their encoder is crypto.hashBigInt, which is unexported, so
//     it cannot be called from another package. It is exercised INDIRECTLY and
//     completely by the hash cases: h-element-0 reaches enc(0), h-element-291
//     the odd-length branch, h-element-256 the interior zero.
//   - the `digest` case. It is raw SHA-256 with no reduction, which is not their
//     function at all -- computing it here would be this program checking
//     itself.
//   - the `parameters` case, for the same reason: SHA-256 over concatenated hex
//     is not a hash function of theirs.
//   - a relation that names a case this program skipped, which is why
//     reduction-invisible-at-q is reported as skipped rather than failed.
//
// Exit status: 0 agreed, 1 a disagreement, 2 not run.
package main

import (
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"sort"
	"strconv"

	"electionguard-verifier-go/crypto"
	"electionguard-verifier-go/schema"
)

const format = "godigi.vote/vectors/1"

type part struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

type vector struct {
	ID      string   `json:"id"`
	Kind    string   `json:"kind"`
	Modulus string   `json:"modulus"`
	Parts   []part   `json:"parts"`
	Expect  string   `json:"expect"`
	Cases   []string `json:"cases"`
}

type vectorFile struct {
	Format string            `json:"format"`
	Moduli map[string]string `json:"moduli"`
	Cases  []vector          `json:"cases"`
}

var (
	checks   int
	failures int
	skipped  = map[string]string{}
	computed = map[string]*big.Int{}
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: main <vectors.json>")
		os.Exit(2)
	}
	raw, err := os.ReadFile(os.Args[1])
	if err != nil {
		fmt.Printf("cannot read %s: %v: NOTHING WAS CHECKED\n", os.Args[1], err)
		os.Exit(2)
	}
	var f vectorFile
	if err := json.Unmarshal(raw, &f); err != nil {
		fmt.Printf("cannot parse %s: %v: NOTHING WAS CHECKED\n", os.Args[1], err)
		os.Exit(2)
	}
	if f.Format != format {
		fmt.Printf("FAIL: the format is %q and this program reads %q\n", f.Format, format)
		os.Exit(1)
	}

	for _, c := range f.Cases {
		switch c.Kind {
		case "hash":
			hash(c, f.Moduli)
		case "same":
			relation(c, true)
		case "distinct":
			relation(c, false)
		default:
			skipped[c.ID] = "kind " + c.Kind + ", which is not AU-HC's hash function"
		}
	}

	fmt.Printf("%d checks, %d failures, %d skipped, against AU-HC's crypto.Hash\n",
		checks, failures, len(skipped))
	ids := make([]string, 0, len(skipped))
	for id := range skipped {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		fmt.Printf("   skipped %s: %s\n", id, skipped[id])
	}
	if failures > 0 {
		fmt.Println("A DISAGREEMENT between this file and software this project did not write.")
		os.Exit(1)
	}
	fmt.Println("agreement: AU-HC's hash function reproduces every value it can compute here")
}

func hash(c vector, moduli map[string]string) {
	hex, ok := moduli[c.Modulus]
	if !ok {
		fail(c.ID, "modulus "+c.Modulus+" is not declared in moduli")
		return
	}
	q := schema.MakeBigIntFromString(hex, 16)
	args := make([]interface{}, 0, len(c.Parts))
	for _, p := range c.Parts {
		switch p.Type {
		case "element":
			args = append(args, schema.MakeBigIntFromString(p.Value, 10))
		case "counting":
			n, err := strconv.Atoi(p.Value)
			if err != nil {
				fail(c.ID, "counting value "+p.Value+" is not an int")
				return
			}
			args = append(args, n)
		case "string":
			args = append(args, p.Value)
		default:
			fail(c.ID, "element type "+p.Type+" is not one of section 3's three")
			return
		}
	}
	got := &crypto.Hash(q, args...).Int
	computed[c.ID] = got
	want, ok := new(big.Int).SetString(c.Expect, 16)
	if !ok {
		fail(c.ID, "expect "+c.Expect+" is not hex")
		return
	}
	checks++
	if got.Cmp(want) != 0 {
		failures++
		fmt.Printf("FAIL: %s\n  expected %X\n  computed %X\n", c.ID, want, got)
	}
}

// same: these cases must collide. distinct: they must not. Over the values THEIR
// implementation produced, never over the file's expectations.
func relation(c vector, same bool) {
	var first *big.Int
	for _, ref := range c.Cases {
		v, ok := computed[ref]
		if !ok {
			skipped[c.ID] = "names " + ref + ", which this program does not compute"
			return
		}
		if first == nil {
			first = v
			continue
		}
		if same != (first.Cmp(v) == 0) {
			checks++
			failures++
			word := "collide and do not"
			if !same {
				word = "differ and do not"
			}
			fmt.Printf("FAIL: %s\n  the named cases are declared to %s: %s\n", c.ID, word, ref)
			return
		}
	}
	checks++
}

func fail(id, why string) {
	checks++
	failures++
	fmt.Printf("FAIL: %s\n  %s\n", id, why)
}
