// SPDX-License-Identifier: MPL-2.0
package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/tidwall/sjson"
	"go.mau.fi/util/exgjson"
	"maunium.net/go/mautrix/crypto/canonicaljson"
)

func testOpenCLDevice(t *testing.T) int {
	t.Helper()
	devices, err := listOpenCLDevices()
	if err == nil {
		var selected int
		selected, err = selectOpenCLDevice(devices, -1)
		if err == nil {
			return selected
		}
	}
	if os.Getenv("MATRIX_RIG_REQUIRE_OPENCL") != "" {
		t.Fatal(err)
	}
	t.Skipf("OpenCL runtime unavailable: %v", err)
	return 0
}

func testTemplates(t *testing.T, content string) *eventTemplates {
	t.Helper()
	templates, err := makeEventTemplates("@you:example.com", 1700000000000, json.RawMessage(content))
	if err != nil {
		t.Fatal(err)
	}
	return templates
}

func referenceEvent(t *testing.T, templates *eventTemplates, nonce uint64) ([]byte, string) {
	t.Helper()
	var pdu CreatePDU
	if err := json.Unmarshal(templates.first, &pdu); err != nil {
		t.Fatal(err)
	}
	var raw [8]byte
	binary.BigEndian.PutUint64(raw[:], nonce)
	var err error
	pdu.Content, err = sjson.SetBytes(pdu.Content, exgjson.Path("fi.mau.randomness"), base64.RawURLEncoding.EncodeToString(raw[2:]))
	if err != nil {
		t.Fatal(err)
	}
	first, err := json.Marshal(pdu)
	if err != nil {
		t.Fatal(err)
	}
	contentHash := sha256.Sum256(canonicaljson.CanonicalJSONAssumeValid(first))
	pdu.Hashes = &Hashes{SHA256: base64.RawStdEncoding.EncodeToString(contentHash[:])}
	second, err := json.Marshal(pdu)
	if err != nil {
		t.Fatal(err)
	}
	second = canonicaljson.CanonicalJSONAssumeValid(second)
	digest := sha256.Sum256(second)
	return second, base64.RawURLEncoding.EncodeToString(digest[:])
}

func testSearcher(t *testing.T, device int, templates *eventTemplates, prefix string) *openCLSearcher {
	t.Helper()
	searcher, err := newOpenCLSearcher(device, templates, prefix, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(searcher.Close)
	return searcher
}

func TestEventForNonce(t *testing.T) {
	contents := []string{
		`{"room_version":"12"}`,
		`{"room_version":"12","a":"PLCEHOLD","b":"47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU","unicode":"猫😺","escaped":"\\\"","large":9007199254740993}`,
	}
	for _, content := range contents {
		templates := testTemplates(t, content)
		for _, nonce := range []uint64{0, 26, 1<<32 - 1, 1 << 32, 0xfffefdfcfbfa, nonceLimit - 1} {
			gotEvent, gotID := templates.eventForNonce(nonce)
			wantEvent, wantID := referenceEvent(t, templates, nonce)
			if string(gotEvent) != string(wantEvent) || gotID != wantID {
				t.Fatalf("nonce %012x differs from reference", nonce)
			}
			if content == contents[0] && nonce == 26 && gotID != "mc1UVvnhkFrkLnDbXpydWgyrc73rGelLJlt3BO6L8nE" {
				t.Fatalf("unexpected event ID: %s", gotID)
			}
		}
	}
}

func TestOpenCLPrefixBits(t *testing.T) {
	device := testOpenCLDevice(t)
	templates := testTemplates(t, `{"room_version":"12"}`)
	const nonce = uint64(0xfffefdfcfbfa)
	_, eventID := referenceEvent(t, templates, nonce)
	for _, length := range []int{0, 1, 2, 5, 6, 10, 11, 12} {
		t.Run(fmt.Sprint(length), func(t *testing.T) {
			searcher := testSearcher(t, device, templates, eventID[:length])
			got, found, err := searcher.Search(nonce, 1)
			if err != nil || !found || got != nonce {
				t.Fatalf("got nonce=%x found=%v err=%v", got, found, err)
			}
			if length > 0 {
				_, otherID := referenceEvent(t, templates, nonce+1)
				got, found, err = searcher.Search(nonce+1, 1)
				wantFound := strings.HasPrefix(otherID, eventID[:length])
				if err != nil || found != wantFound || (found && got != nonce+1) {
					t.Fatalf("next nonce: found=%v, want %v, err=%v", found, wantFound, err)
				}
			}
		})
	}
}

func TestOpenCLBatchBoundaries(t *testing.T) {
	device := testOpenCLDevice(t)
	templates := testTemplates(t, `{"room_version":"12"}`)
	searcher := testSearcher(t, device, templates, "A")
	for _, start := range []uint64{0, 255, 1<<32 - 127, 1 << 32, 0xfffefdfcfb00, nonceLimit - 257} {
		var want uint64
		wantFound := false
		for nonce := start; nonce < start+257; nonce++ {
			_, eventID := referenceEvent(t, templates, nonce)
			if strings.HasPrefix(eventID, "A") {
				want, wantFound = nonce, true
				break
			}
		}
		got, found, err := searcher.Search(start, 257)
		if err != nil || found != wantFound || (found && got != want) {
			t.Fatalf("start=%x: got %x/%v/%v, want %x/%v", start, got, found, err, want, wantFound)
		}
	}
	for _, batch := range []struct {
		start uint64
		count uint32
	}{{0, 0}, {nonceLimit, 1}, {nonceLimit - 1, 2}} {
		if _, _, err := searcher.Search(batch.start, batch.count); err == nil {
			t.Errorf("accepted invalid batch %+v", batch)
		}
	}
}

func TestOpenCLTemplateBoundaries(t *testing.T) {
	device := testOpenCLDevice(t)
	cases := map[string]*eventTemplates{}
	for padding := 0; padding < 128; padding++ {
		content := fmt.Sprintf(`{"a":"%s","b":"PLCEHOLD","room_version":"12","unicode":"猫"}`, strings.Repeat("x", padding))
		templates := testTemplates(t, content)
		for _, offset := range []int{0, 57, 60, 63} {
			key := fmt.Sprintf("nonce-offset-%d", offset)
			if templates.firstNonce%64 == offset && cases[key] == nil {
				cases[key] = templates
			}
		}
		for _, length := range []int{55, 56, 63} {
			key := fmt.Sprintf("padding-%d", length)
			if len(templates.second)%64 == length && cases[key] == nil {
				cases[key] = templates
			}
		}
	}
	cases["long-content"] = testTemplates(t, fmt.Sprintf(`{"a":"%s","room_version":"12"}`, strings.Repeat("x", 2048)))
	if len(cases) != 8 {
		t.Fatalf("missing boundary cases: found %d", len(cases))
	}
	for name, templates := range cases {
		t.Run(name, func(t *testing.T) {
			const target uint64 = 1<<32 + 4
			_, eventID := referenceEvent(t, templates, target)
			searcher := testSearcher(t, device, templates, eventID[:12])
			got, found, err := searcher.Search(target-7, 9)
			if err != nil || !found || got != target {
				t.Fatalf("got %x/%v/%v, want %x", got, found, err, target)
			}
		})
	}
}

func TestValidationAndSelection(t *testing.T) {
	for _, prefix := range []string{"!meow", "a+b", "a/b", "a=b", "猫", strings.Repeat("a", 13)} {
		if validatePrefix(prefix) == nil {
			t.Errorf("accepted invalid prefix %q", prefix)
		}
	}
	for _, prefix := range []string{"", "meow", "-_AZaz09", strings.Repeat("a", 12)} {
		if err := validatePrefix(prefix); err != nil {
			t.Errorf("rejected prefix %q: %v", prefix, err)
		}
	}
	for _, content := range []string{"null", "[]", `"hello"`, "{", ""} {
		if _, err := makeEventTemplates("@you:example.com", 0, json.RawMessage(content)); err == nil {
			t.Errorf("accepted invalid content %q", content)
		}
	}
	devices := []openCLDevice{{Available: true}, {GPU: true}, {GPU: true, Available: true}}
	if got, err := selectOpenCLDevice(devices, -1); err != nil || got != 2 {
		t.Fatalf("automatic device=%d, err=%v", got, err)
	}
	if got, err := selectOpenCLDevice(devices, 0); err != nil || got != 0 {
		t.Fatalf("explicit device=%d, err=%v", got, err)
	}
	for _, index := range []int{-2, 1, 3} {
		if _, err := selectOpenCLDevice(devices, index); err == nil {
			t.Errorf("accepted device %d", index)
		}
	}
	if _, err := selectOpenCLDevice(nil, -1); err == nil {
		t.Error("accepted empty device list")
	}
}

func TestOpenCLProfiling(t *testing.T) {
	device := testOpenCLDevice(t)
	templates := testTemplates(t, `{"room_version":"12"}`)
	searcher, err := newOpenCLSearcher(device, templates, "AAAAAAAAAAAA", true)
	if err != nil {
		t.Fatal(err)
	}
	defer searcher.Close()
	for i := range 2 {
		if _, _, err := searcher.Search(uint64(i*1024), 1024); err != nil {
			t.Fatal(err)
		}
		if searcher.stats.Batches != uint64(i+1) || searcher.stats.LastBatch != 1024 || searcher.stats.LastKernelTime <= 0 || searcher.stats.KernelTime < searcher.stats.LastKernelTime {
			t.Fatalf("invalid profile: %+v", searcher.stats)
		}
	}
}
