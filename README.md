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
