# snapshot-only-when-needed

**Tells you whether an AI agent's command changed anything, so you save a snapshot only when you need one.**

If you save the whole machine after every command, you can always go back.
But saving costs time, and most commands change nothing.
This project checks after each command: did a file change, did a running program change, or did nothing change?
It compares two ways to look for changed files.
One goes through all files.
The other uses eBPF, a small program inside the Linux kernel that notices each change as it happens.

**Result:** 134 of 222 test commands changed nothing.
eBPF recognized 115 of them, and a careful check of all files 127.
Neither missed a real change.
With 100,000 files, the file check needs 167 ms and eBPF 0.03 ms.

**Why Go:** Go is Google's language for servers.
Docker and Kubernetes are written in it.
It has a good library for eBPF, and a Go program is one file that you copy to a server and start.

**Limit:** this makes the decision only, it does not take the snapshot.
The commands are a fixed list, not a real agent.

<details>
<summary>How to run it, all numbers, and how it was tested</summary>

To fork a running agent at any step, you need a snapshot after each command.
Most commands change nothing.
This project asks, after each command: save nothing, save files only, or save files and processes?

## Results

<!-- results:start -->
Over 222 commands, the best possible share of skipped steps is **60.4%**.
The scan baseline: **does not count (8 steps missed)**.
scan+: **57.2%**.
eBPF: **51.8%**.
eBPF skips fewer steps than the repaired scan (115 against 127).
Where eBPF wins is the cost of looking: on 100000 files, reading its flag takes 0.027 ms and the scan walk takes 167 ms.
Asking eBPF first, and walking only when it saw a change, skips 57.2% (not one of the fixed deciders).

| decider | nothing | files only | files and processes | file misses | process misses | false alarms (files / processes) | ms per command (median / p95) |
|---|---|---|---|---|---|---|---|
| truth | 60.4% | 27.5% | 12.2% | 0 | 0 | 0 / 0 | 1.40 / 5.98 |
| scan | 60.8% | 30.6% | 8.6% | 3 | 8 | 5 / 0 | 0.40 / 0.68 |
| scan+ | 57.2% | 30.6% | 12.2% | 0 | 0 | 8 / 0 | 0.40 / 0.78 |
| ebpf | 51.8% | 36.0% | 12.2% | 0 | 0 | 20 / 0 | 0.03 / 0.22 |
| ebpf, then scan+ to confirm | 57.2% | 30.6% | 12.2% | 0 | 0 | 8 / 0 | 0.19 / 0.76 |

The last row is not one of the fixed deciders. It is computed from the eBPF and scan+ rows.

### Paper and this repository

Paper: [Crab](https://arxiv.org/abs/2604.28138), Table 4 and section 7.3.

| item | paper | ours | gap |
|---|---|---|---|
| steps | 2,063 real turns, iFlow-cli on Terminal-Bench | 222 scripted commands | ours is not a sample of agent behaviour |
| truth | manual labels | content hash and memory hash | ours is mechanical, theirs covers real turns |
| steps that changed files | 27.9% (575) | 32.9% (73) | set by our command list |
| steps that changed processes | 4.8% (99) | 12.2% (27) | set by our command list |
| missed changes, eBPF | 0 | 0 | same result on a different test |
| false positive rate for files, eBPF | 2.3% | 13.4% | ours keeps one flag and does not compute the net change |
| inspection time, median | 31 to 72 ms, 16 to 96 sandboxes per host | 0.03 ms, one sandbox | different host, load and tree |
| best share of skipped steps | about 70% for this agent (section 7.2) | 60.4% | set by our command list |
| what a skip saves | measured: CRIU and ZFS checkpoints, restore | not measured: we take no snapshot | we test the decision only |

### The command mix

| category | commands | changed nothing (truth) |
|---|---|---|
| read | 93 | 93 |
| git | 25 | 15 |
| test | 8 | 4 |
| edit | 5 | 0 |
| noop | 6 | 5 |
| same-bytes | 6 | 3 |
| net-zero | 7 | 7 |
| fsops | 27 | 0 |
| mtime | 2 | 0 |
| restored-mtime | 3 | 0 |
| install | 4 | 1 |
| build | 4 | 2 |
| mmap | 3 | 2 |
| server | 10 | 2 |
| idle | 2 | 0 |
| mapper | 5 | 0 |
| late-write | 12 | 0 |

### Planted bugs

| planted bug | steps missed | first missed command |
|---|---|---|
| scan-without-ctime | 14 | `chown 65534 docs/note7.md` |
| ebpf-without-rename | 6 | `mv docs/note5.md docs/renamed.md` |
| ebpf-without-mmap | 5 | `python3 -c 'import mmap; f=open("data/mapped.bin","r+b"); m=mmap.mmap(f.fileno(),0); m[0]=65; m.close()'` |

### Steps that scan missed

| step | command |
|---|---|
| 163 | `python3 scripts/ask.py 8765 ping` |
| 165 | `python3 scripts/ask.py 8765 ping` |
| 166 | `python3 scripts/ask.py 8765 save` |
| 192 | `pkill -USR1 -f 'mapper[.]py'; sleep 0.3` |
| 194 | `pkill -USR1 -f 'mapper[.]py'; sleep 0.3` |
| 196 | `pkill -USR1 -f 'mapper[.]py'; sleep 0.3` |
| 209 | `pkill -USR1 -f 'later[.]py'` |
| 210 | `sleep 2` |

### Cost of one decision by tree size (median, ms)

| files of 1 KB | scan walk | eBPF flag | full hash |
|---|---|---|---|
| 1000 | 1.147 | 0.019 | 10.791 |
| 10000 | 15.472 | 0.027 | 124.044 |
| 100000 | 166.646 | 0.027 | 1144.690 |

### Cost of the hooks on the commands (median, ms)

| command | hooks off | hooks on |
|---|---|---|
| 200000 one-byte writes | 88 | 91 |
| 200000 one-byte reads | 58 | 61 |

Measured on kernel 7.0.0-1018-aws, runner image ubuntu24 20261129.29.1. Source files: [results/](results/).
<!-- results:end -->

## Method (fixed before the first run)

### The number

The number is the share of steps where a decider saved nothing, with zero missed changes.
We report it next to the best possible share, which comes from the truth.

### The deciders

- **scan** (the baseline): a walk over all files that compares size, mtime, ctime, inode and mode, plus a list of live processes from `/proc`.
- **scan+**: the scan, plus soft-dirty page bits for processes that survived, plus one rule: a live process with a shared writable mapping of a sandbox file means "files changed".
- **eBPF**: kernel hooks that see file changes, plus the same process checks as scan+.
- **truth**: a SHA-256 hash and metadata diff of every file, plus a hash of the writable memory of every process.

### What counts as a file change

A file change is any difference between two decision points in one of these:

- the set of paths
- the type, content, symlink target, permission bits, owner, extended attributes or hard link count of a path
- the mtime of anything that is not a directory

These are not changes: atime, ctime, inode number and directory mtime.

So a `touch` that only moves the mtime is a change.
A write of the same bytes is also a change, because the mtime moves.
A file that one command creates and deletes is not a change.
New content with the old mtime put back is a change.

### What counts as a process change

A process change is any difference in one of these:

- the set of live processes in the sandbox cgroup, by PID and start time
- the writable memory, memory layout, open file descriptors (target, offset, flags) or working directory of a process that survived

The truth does not see CPU registers, data waiting in pipes or sockets, pending signals, timers, network state, or a process that left the cgroup.

### Decision points and late writes

A decision point comes after the shell of a command exits.
The harness freezes the sandbox cgroup.
All deciders and the truth look at the same frozen state and reset their baselines before the thaw.

A background process can write after its command ended.
That write belongs to the first decision point after the write.
It counts for that step.
A decider that drops it has a miss.

### Failure rule

A miss is a step where the truth saw a file change or a process change and the decider did not.
File and process misses are counted apart.
Any miss means the decider fails, and its share does not count.
If eBPF skips no more than the scan, that is the finding, and we publish it.

A false alarm is a change that the decider reported and the truth did not see.

## How the command mix was chosen

[commands.txt](commands.txt) holds the list.
It was written by hand before the first run.
Most commands only read, because the paper found that most turns change nothing.
The other commands are ordinary agent work and cases picked to be hard.
No command was added, removed or changed after its result was seen.
The mix sets the share of skipped steps, so that share does not predict a real agent.

## The sandbox

The sandbox is one ext4 file system on a loop device and one cgroup.
All changes on that file system belong to the step that is running or to a process it left behind.
All processes in that cgroup belong to the sandbox.

It does not isolate anything else.
Commands run as root.
A command can write outside the mount point, and no decider or truth sees that.
There is no PID, mount, user or network namespace.
A process can move itself out of the cgroup.

## Why the plain scan misses

A server can change its memory with no file change and no new process.
A process list cannot show that.

A process that holds a shared writable mapping can write to the file with no system call.
The kernel moves the mtime at the first write to a clean page.
A later write to the same page can leave mtime and ctime as they were.

Clearing soft-dirty bits write-protects pages, which can make that later write visible again.
So the plain scan runs in a pass of its own, where nothing clears the bits.
The truth must be the same in both passes.

## Run it

The measurement runs in GitHub Actions on every push to main: [.github/workflows/ci.yml](.github/workflows/ci.yml).
CI fails on a missed change by scan+ or eBPF, on a planted bug that nothing catches, and on a decision that differs from [results/decisions.tsv](results/decisions.tsv).
It does not check timing.

On Ubuntu 24.04 with root, Go, clang and a kernel with BTF, follow the steps in that file.
To rebuild the results part of this page from the committed files:

```sh
go run . report
```

## What Go made easier

Go starts a command inside a cgroup in one step, so no child can get out before it is counted:

```go
cmd.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: int(s.cgroupFD.Fd())}
```

The [cilium/ebpf](https://github.com/cilium/ebpf) library loads the compiled program and attaches the hooks without cgo.

Go did not help with the kernel side.
The hooks are a short C file, [fs.bpf.c](fs.bpf.c).
Its license string is `Dual MIT/GPL`, because the kernel lets only GPL-compatible programs read kernel structs this way.

## Limits

- No snapshot is taken or restored. This tests the decision only.
- eBPF keeps one flag per step. A temporary file that comes and goes is a false alarm.
- eBPF sees nothing of process memory. It uses the same soft-dirty check as scan+.
- There is no hook for POSIX ACLs or inode flags, so `setfacl` or `chattr` can be missed.
- io_uring, splice and `mprotect` on a shared mapping have no test command.
- A process that only unmaps or discards memory may leave no soft-dirty page. No command tests this.
- All commands run on one CPU with restartable sequences (rseq) off. With rseq on, the kernel writes into idle processes, which can add false alarms. We did not measure that.
- One runner, one kernel, one file system. The cost numbers vary between runs.

## Credits and related work

[Crab](https://arxiv.org/abs/2604.28138) (Wu, Chang, Cao, Gao, Wang) is the source of the question and of the method: file events from eBPF, process changes from cgroup membership and soft-dirty bits.
The paper's code is [open-agent-infra/crab](https://github.com/open-agent-infra/crab).
Differences, from reading its source (we did not run it):

- It hooks system calls and works out the net change per file. We hook the kernel's security functions and keep one flag.
- Its list of tracked system calls has no `mmap`, `utimensat`, `fallocate` or `copy_file_range`.
- It checkpoints and restores. We do not.

[e2b-dev/runtime pull request 2586](https://github.com/e2b-dev/runtime/pull/2586) brought Crab's skip decision into an agent inside a Firecracker microVM.
It was closed without a merge: the maintainer called it complex, with uncertain benefit.
From reading its diff, it counts every `write` call in a tracked cgroup, writes to standard output too.

[e2b-dev/runtime pull request 3753](https://github.com/e2b-dev/runtime/pull/3753), open when we read it, adds only a metric.
It counts how often a pause found no dirty data in memory or disk, to see whether skipping is worth building.
It uses the hypervisor's dirty pages, not events inside the guest.

## License

MIT. See [LICENSE](LICENSE).

</details>
