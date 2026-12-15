package main

import "testing"

func TestSample(t *testing.T) {
	h, e := sample("local")
	if e != nil || h.Name == "" || h.RAM <= 0 || h.Disk <= 0 || h.CPU < 0 || h.CPU > 100 {
		t.Fatal(h, e)
	}
}
