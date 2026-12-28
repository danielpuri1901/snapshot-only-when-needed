package main

import (
	"maps"
	"time"
)

// The deciders, in the order of the columns in decisions.tsv. The last three
// carry a planted bug and must miss something.
var deciders = []string{"truth", "scan", "scan+", "ebpf", "scan-without-ctime", "ebpf-without-rename", "ebpf-without-mmap"}

type change struct{ files, procs bool }

type step struct {
	got   map[string]change
	cost  map[string]time.Duration
	hooks uint32
}

// state is what each decider remembers from the last decision point.
type state struct {
	scan   map[string]seen
	tree   map[string]string
	procs  map[int]string
	memory map[string]string
	mapped bool
}

func timed(f func()) time.Duration {
	start := time.Now()
	f()
	return time.Since(start)
}

// decide runs while the sandbox is frozen. All deciders see the same state,
// and all of them move their baseline before the thaw.
//
// Clearing soft-dirty bits write-protects every page, so the next write through
// a mapping faults and moves the mtime. That would help the plain scan, so it
// runs in a pass of its own (alone) where nothing clears the bits.
func decide(s *sandbox, t *tracer, last *state, alone bool) step {
	var now state
	var hooks uint32
	var dirty, sharedNow bool

	walkCost := timed(func() { now.scan = scanTree(s.tree) })
	sameFiles := sameScan(last.scan, now.scan, false)
	listCost := timed(func() { now.procs = listProcs(s.cgroup) })
	listChanged := !maps.Equal(last.procs, now.procs)
	var softCost, mapsCost, bpfCost, clearCost, resetCost time.Duration
	if !alone {
		softCost = timed(func() { dirty = memoryChanged(last.procs, now.procs) })
		mapsCost = timed(func() { sharedNow = sharedWritable(now.procs, s.tree) })
		bpfCost = timed(func() { hooks = t.fired() })
	}
	truthCost := timed(func() {
		now.tree = hashTree(s.tree)
		now.memory = hashProcs(now.procs)
	})
	// A mapping that was live at the last point can have written and gone.
	mapped := last.mapped || sharedNow
	now.mapped = sharedNow
	if !alone {
		clearCost = timed(func() { clearSoftDirty(now.procs) })
		resetCost = timed(t.reset)
	}

	r := step{hooks: hooks, got: map[string]change{
		"truth":               {!maps.Equal(last.tree, now.tree), !maps.Equal(last.memory, now.memory)},
		"scan":                {!sameFiles, listChanged},
		"scan+":               {!sameFiles || mapped, dirty},
		"ebpf":                {hooks != 0 || mapped, dirty},
		"scan-without-ctime":  {!sameScan(last.scan, now.scan, true), listChanged},
		"ebpf-without-rename": {hooks&^bitRename != 0 || mapped, dirty},
		"ebpf-without-mmap":   {hooks&^bitMmap != 0, dirty},
	}, cost: map[string]time.Duration{
		"scan":  walkCost + listCost,
		"scan+": walkCost + listCost + softCost + mapsCost + clearCost,
		"ebpf":  bpfCost + resetCost + listCost + softCost + mapsCost + clearCost,
		"truth": truthCost,
	}}
	*last = now
	return r
}
