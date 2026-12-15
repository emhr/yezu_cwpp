package main

import "testing"

func TestSample(t *testing.T) {
	h, e := sample("local")
	if e != nil || h.Name == "" || h.RAM <= 0 || h.Disk <= 0 || h.CPU < 0 || h.CPU > 100 {
		t.Fatal(h, e)
	}
}

func TestPluginSelection(t *testing.T) {
	s := collect(t.Context(), "host", "process,missing")
	if len(s.Groups) != 2 || len(s.Groups[0].Rows) == 0 || s.Groups[1].Warning == "" {
		t.Fatal("plugin selection")
	}
}
