package main

import (
	"fmt"
	"os"
)

// verify fails the CI job on a missed change by scan+ or eBPF, and on a planted
// bug that nothing caught. The scan baseline is allowed to miss: that is its
// result. Timing is never checked.
func verify(dir string) {
	rows := readDecisions(dir + "/decisions.tsv")
	bad := false
	for _, d := range []string{"scan+", "ebpf", gated} {
		if s := count(rows, d); len(s.missed) > 0 {
			fmt.Println(d, "missed steps", plusOne(s.missed))
			bad = true
		}
	}
	for _, d := range deciders[4:] {
		base := "scan"
		if d != "scan-without-ctime" {
			base = "ebpf"
		}
		if len(count(rows, d).missed) <= len(count(rows, base).missed) {
			fmt.Println("planted bug was not caught:", d)
			bad = true
		}
	}
	if bad {
		os.Exit(1)
	}
	fmt.Println("no misses in scan+ or eBPF; every planted bug was caught")
}

func plusOne(n []int) []int {
	for i := range n {
		n[i]++
	}
	return n
}
