// Command snapshot-only-when-needed runs scripted agent commands in a sandbox
// and asks, after each one: snapshot nothing, files, or files and processes?
package main

import (
	"flag"
	"fmt"
	"os"
)

func check(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		panic(err)
	}
}

func main() {
	if len(os.Args) < 2 {
		fmt.Println("usage: snapshot-only-when-needed run|bench|report|verify [flags]")
		os.Exit(2)
	}
	flags := flag.NewFlagSet(os.Args[1], flag.ExitOnError)
	tree := flags.String("tree", "/mnt/sandbox", "mount point of the sandbox file system")
	object := flags.String("bpf", "fs.o", "compiled eBPF object")
	out := flags.String("out", "results", "directory for result files")
	alone := flags.Bool("alone", false, "run: the pass for the plain scan, with no soft-dirty clearing")
	check(flags.Parse(os.Args[2:]))
	switch os.Args[1] {
	case "run":
		run(*tree, *object, *out, *alone)
	case "bench":
		bench(*tree, *object, *out)
	case "report":
		report(*out)
	case "verify":
		verify(*out)
	default:
		os.Exit(2)
	}
}
