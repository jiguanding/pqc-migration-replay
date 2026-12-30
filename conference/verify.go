// SPDX-License-Identifier: Apache-2.0
package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	d44 "github.com/cloudflare/circl/sign/mldsa/mldsa44"
	d65 "github.com/cloudflare/circl/sign/mldsa/mldsa65"
	d87 "github.com/cloudflare/circl/sign/mldsa/mldsa87"
)

func check(e error) {
	if e != nil {
		panic(e)
	}
}
func decode(s string) []byte {
	b := make([]byte, hex.DecodedLen(len(s)))
	_, e := hex.Decode(b, []byte(s))
	check(e)
	return b
}
func verify(alg string, pk, msg, ctx, sig []byte) bool {
	switch alg {
	case "ML-DSA-44":
		var k d44.PublicKey
		check(k.UnmarshalBinary(pk))
		return d44.Verify(&k, msg, ctx, sig)
	case "ML-DSA-65":
		var k d65.PublicKey
		check(k.UnmarshalBinary(pk))
		return d65.Verify(&k, msg, ctx, sig)
	case "ML-DSA-87":
		var k d87.PublicKey
		check(k.UnmarshalBinary(pk))
		return d87.Verify(&k, msg, ctx, sig)
	default:
		panic("unknown set")
	}
}
func main() {
	sc := bufio.NewScanner(os.Stdin)
	sc.Buffer(make([]byte, 4096), 1<<20)
	for sc.Scan() {
		f := strings.Split(sc.Text(), "\t")
		if len(f) != 11 {
			panic("bad record")
		}
		pk, msg, sig := decode(f[6]), decode(f[7]), decode(f[8])
		var ctx []byte
		if f[5] != "omitted" {
			ctx = decode(f[9])
		}
		shape := "nonempty"
		if ctx == nil {
			shape = "omitted"
		} else if len(ctx) == 0 {
			shape = "empty"
		}
		if shape != f[5] {
			panic("shape mismatch")
		}
		enc := hex.EncodeToString
		b, e := json.Marshal([]string{f[3], enc(pk), enc(msg), enc(sig), enc(ctx)})
		check(e)
		fp := fmt.Sprintf("%x", sha256.Sum256(b))
		if fp != f[4] {
			panic("input mismatch")
		}
		result := "reject"
		if verify(f[3], pk, msg, ctx, sig) {
			result = "accept"
		}
		fmt.Println(strings.Join([]string{f[0], f[1], f[2], "circl", fp, shape, result}, "\t"))
	}
	check(sc.Err())
}
