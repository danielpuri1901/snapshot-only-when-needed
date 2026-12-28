Work in progress, no results yet.

# snapshot-only-when-needed

To fork a running agent at any step, you need a snapshot after each command.
Most commands change nothing.
This project asks, after each command: save nothing, save files only, or save files and processes?

## Results

<!-- results:start -->
No run yet.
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
