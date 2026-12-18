package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestDiskState_RoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	st := LoadDiskState(path) // missing file -> empty state
	base := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
	st.AppendSample("/a", DiskSample{T: base, Total: 100, Free: 50})
	st.AppendSample("/a", DiskSample{T: base.Add(time.Hour), Total: 100, Free: 40})
	st.AppendSample("/b", DiskSample{T: base, Total: 200, Free: 100})
	if err := st.Save(); err != nil {
		t.Fatal(err)
	}

	got := LoadDiskState(path)
	if got.Path != path {
		t.Errorf("Path = %q, want %q", got.Path, path)
	}
	if len(got.Samples["/a"]) != 2 || len(got.Samples["/b"]) != 1 {
		t.Fatalf("samples lost: %+v", got.Samples)
	}
	if got.Samples["/a"][1].Free != 40 {
		t.Errorf("sample data corrupted: %+v", got.Samples["/a"][1])
	}
}

func TestLoadDiskState_CorruptFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	if err := os.WriteFile(path, []byte("{not json"), 0o644); err != nil {
		t.Fatal(err)
	}
	st := LoadDiskState(path)
	if len(st.Samples) != 0 {
		t.Fatalf("expected fresh state on corrupt file, got %+v", st.Samples)
	}
}

func TestAppendSample_Trim(t *testing.T) {
	st := LoadDiskState(filepath.Join(t.TempDir(), "state.json"))
	for i := 0; i < maxSamplesPerPath+25; i++ {
		st.AppendSample("/x", DiskSample{T: time.Now(), Free: uint64(i)})
	}
	got := st.SamplesFor("/x")
	if len(got) != maxSamplesPerPath {
		t.Fatalf("len = %d, want %d", len(got), maxSamplesPerPath)
	}
	if got[len(got)-1].Free != uint64(maxSamplesPerPath+24) {
		t.Error("trim kept oldest samples instead of newest")
	}
}

func TestAppendSample_NilMapGuard(t *testing.T) {
	st := &DiskState{Path: filepath.Join(t.TempDir(), "state.json")}
	got := st.AppendSample("/z", DiskSample{T: time.Now(), Free: 1})
	if len(got) != 1 {
		t.Fatalf("zero-value DiskState should still accept samples: %+v", got)
	}
}
