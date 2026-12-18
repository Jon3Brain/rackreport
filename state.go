package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
)

const maxSamplesPerPath = 500

// DiskState persists free-space history between runs (JSON file, no DB).
type DiskState struct {
	mu      sync.Mutex
	Path    string
	Samples map[string][]DiskSample `json:"samples"`
}

// LoadDiskState reads the state file; a missing file yields an empty state.
func LoadDiskState(path string) *DiskState {
	st := &DiskState{Path: path, Samples: map[string][]DiskSample{}}
	raw, err := os.ReadFile(path)
	if err != nil {
		return st
	}
	var loaded DiskState
	if err := json.Unmarshal(raw, &loaded); err != nil {
		return st // corrupt state: start fresh rather than fail the run
	}
	loaded.Path = path
	if loaded.Samples == nil {
		loaded.Samples = map[string][]DiskSample{}
	}
	return &loaded
}

// AppendSample records one sample for a path and trims history to maxSamplesPerPath.
func (s *DiskState) AppendSample(path string, sample DiskSample) []DiskSample {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.Samples == nil {
		s.Samples = map[string][]DiskSample{}
	}
	s.Samples[path] = append(s.Samples[path], sample)
	if len(s.Samples[path]) > maxSamplesPerPath {
		s.Samples[path] = s.Samples[path][len(s.Samples[path])-maxSamplesPerPath:]
	}
	return s.Samples[path]
}

// Samples returns the stored history for a path.
func (s *DiskState) SamplesFor(path string) []DiskSample {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.Samples[path]
}

// Save writes the state atomically (temp file + rename).
func (s *DiskState) Save() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	raw, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.Path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o644); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.Path), 0o755); err != nil {
		return err
	}
	return os.Rename(tmp, s.Path)
}
