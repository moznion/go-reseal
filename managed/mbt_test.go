package managed_test

import (
	"compress/gzip"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"testing"
)

// Model-based tests replay runs of the Quint models in spec/ on the code.
//
// Quint writes a run as a trace: for every step the action that was taken
// and the state of the model after it. A test makes the code take the same
// steps and compares what the code holds with the state of the model after
// every step. A step the code cannot take, or a state that differs, fails
// the test: the model and the code disagree.
//
// testdata/mbt/<model>.json.gz holds the traces go test replays, written by
// spec/mbt-traces.sh. RESEAL_MBT_DIR names a directory of other traces
// (<model>_*.itf.json) to replay instead.

type itfTrace struct {
	States []map[string]json.RawMessage `json:"states"`
}

func itfInt(raw json.RawMessage) (int64, error) {
	var big struct {
		Value string `json:"#bigint"`
	}
	if err := json.Unmarshal(raw, &big); err == nil && big.Value != "" {
		var n int64
		_, err := fmt.Sscan(big.Value, &n)
		return n, err
	}
	var n int64
	err := json.Unmarshal(raw, &n)
	return n, err
}

func itfBoolMap(raw json.RawMessage) (map[int64]bool, error) {
	var m struct {
		Pairs [][2]json.RawMessage `json:"#map"`
	}
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	out := make(map[int64]bool, len(m.Pairs))
	for _, pair := range m.Pairs {
		k, err := itfInt(pair[0])
		if err != nil {
			return nil, err
		}
		var v bool
		if err := json.Unmarshal(pair[1], &v); err != nil {
			return nil, err
		}
		out[k] = v
	}
	return out, nil
}

// loadTraces returns the traces of one model.
func loadTraces(t *testing.T, model string) []itfTrace {
	t.Helper()
	if dir := os.Getenv("RESEAL_MBT_DIR"); dir != "" {
		names, err := filepath.Glob(filepath.Join(dir, model+"_*.itf.json"))
		if err != nil || len(names) == 0 {
			t.Fatalf("no traces of %s in %s: %v", model, dir, err)
		}
		sort.Strings(names)
		traces := make([]itfTrace, len(names))
		for i, name := range names {
			raw, err := os.ReadFile(name)
			if err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(raw, &traces[i]); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
		}
		return traces
	}
	f, err := os.Open(filepath.Join("testdata", "mbt", model+".json.gz"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	zr, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	var traces []itfTrace
	if err := json.NewDecoder(zr).Decode(&traces); err != nil {
		t.Fatal(err)
	}
	return traces
}
