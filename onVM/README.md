# VM-side capture

`onVM/` contains the Windows launcher and Intel Pin collector.
See [How To Use](../README.md#how-to-use) for build and deployment instructions.
When changing included sources or headers, use a fresh build. The Pin
Makefile can reuse an old object file. The LLVM build script compiles both
targets on every invocation.

## Runtime contract

`run.ps1` expects the Pin kit at `..\pin\`, the collector DLLs under
`ransomflow\Build\` and three files in `..\assets\` (`crypto_api.json`,
`io_activity.json` and `dll_roles.json`).
It selects a DLL from the PE and CLR headers of `-SampleExe` and makes
one attempt without passing program arguments. Both output streams go
to `traces\trace_<sample>\`. Use `-OutputDir` to change the parent.
The launcher refuses to overwrite an existing trace.

| Setting | Launcher default |
|---|---|
| Loop trigger | 4 taken back edges per thread |
| Repeated block threshold | 4 entries |
| Key snapshot limit | 4,096 bytes |
| Memory copy tracing | Enabled |
| Child tracing | Disabled |
| System image tracing | Disabled |
| Timeout | 180 seconds |

Direct Pin invocations can have different defaults. The repeated block
threshold is internal to the collector.

The launcher requires a zero Pin exit status and compares the PID, image
and end tick in both `ransomflow_done.json` records. It checks the top-level
`io_summary_final` flag. It does not reread individual checkpoints.
On timeout it requests termination of the Pin process. Other processes
may remain active and the trace may be incomplete.

Pass the top-level trace directory to the host analyser. Keep traces,
reports and VM settings private. Captures can contain code, keys, plaintext,
adjacent memory and identifying paths.

## Trace contents

| Artifact | Purpose |
|---|---|
| `proc_info.json`, `images_*.jsonl` | Process identity and loaded images. |
| `io_summary_*.jsonl` | Cumulative file-I/O counts per process, grouped by API, group and kind. |
| `crypto_events_*.jsonl` | Cryptographic API events. |
| `loop_*.{json,bin}` | Loop metadata and code bytes at capture. |
| `loop_events.jsonl` | Per-loop counts consolidated at exit. |
| `blocks_1.{json,bin}` | Final block counts, layout and shared bytes. |
| `key_residue_snapshots_*.jsonl`, `crypto_*.bin` | Snapshot metadata and memory regions. |
| `ransomflow_done.json` | Completion marker and runtime statistics. |

## I/O counts

I/O callbacks increment 64-bit counters. They do not record arguments, thread
IDs or individual calls. The counts distinguish reads, writes and other file
operations. A single operation can cause multiple API calls.

Each numbered file holds a cumulative JSON record. After an early one-second
check the collector checks every five seconds and writes only changed totals.
A normal finish writes a final checkpoint even for zero events. A temporary
file is renamed after a complete write. Keep the latest valid checkpoint for
each PID. Adding checkpoints together would count earlier activity twice.
A forced stop may leave only intermediate counts or no checkpoint at all.
The completion record declares the version and whether publication succeeded.

A compact captured trace is included at [`onHost/example_trace/`](../onHost/example_trace/).
Its `proc_4321/` directory demonstrates the host analyser's input layout, while `expected/` contains the reference reports generated from that trace.

## Loops and repeated basic blocks

Each thread counts taken backward branches by image load, header and
branch site. Retranslation with different bytes at either endpoint
starts a separate count. Changes confined to the interior of a loop
do not establish a new identity.
Once a loop qualifies, normal capture starts on a subsequent visit to the
header. A loop body can execute without taking the back edge on its last
pass. The count does not measure cipher rounds.

In `loop_events.jsonl`, `capture_iteration` is the capturing thread's
count. Use `total_iterations` as the sum across threads only when
`iterations_final` is true. Otherwise it repeats the capture count.

The collector counts blocks automatically on x86 and x64. It uses the same
image filter as the loop collector. The default includes the main program,
non-system images and code without an image. No reference file is required.

On trace construction the collector saves the instructions of each block.
A block whose bytes change on reinstrumentation is rejected. The entry
counter is independent of loop iterations. Finalization writes blocks with
at least four entries by default. No execution order is recorded.

The collector writes one pair per process on exit. The file sequence starts at 1.
Format v4 puts the summary and block index in `blocks_1.json`.
The `columns` array defines the eight integers in each entry of `rows`.
They identify the image, image base, main flag, relative address, size,
instruction count, entry count and byte offset in `blocks_1.bin`.
Read the numbers as integers to preserve 64-bit counts and addresses.
Touching and overlapping ranges share storage only within an image.
Image ID zero denotes an absolute address. Keep both files together.
Legacy traces through v3 also need their original CSV index.
If the 131,072-block or 64 MiB registration limit is reached, additional
sites are omitted. An interrupted run may lack the final files.

## Interpreting captured metadata

Control transfers describe the captured observation. A site with multiple
targets has no unique target. The `rules` count in an image event counts
matching rules. Hook installation can succeed for a subset of them.
API events can record the caller return address and callee entry point.
An API success alone cannot establish file encryption or recovery.

Snapshot metadata includes process, thread and session identifiers.
For key buffers, `snapshot_bytes` counts the bytes copied from memory.
It can exceed the API's `reported_len`. Neither field alone establishes
the key length. Mode initialization uses the existing cipher context
as its parent. An initialization vector or counter does not create a key.

The collector stops initialization if it cannot load its required rules.
For each loop, `snapshot_complete` describes the byte copy. The host skips
incomplete copies. The separate `capture_complete` flag records whether
observation reached the matching back edge. A return can end observation
earlier even when the copy is complete. The collector compares stack
pointers to distinguish returns from nested calls.

A complete byte copy is required before a thread can reserve a loop.
A partial read can leave diagnostic metadata and allows one retry on
that thread. Other threads can still publish a complete copy.

During overlap the collector can save a bounded byte copy at the trigger
threshold. A later normal observation takes precedence. At finalization
an outstanding copy is marked `overlap_snapshot_only` with
`capture_complete=false`. It provides code bytes and a count without
claiming that a full iteration was observed.

For APIs with a known return convention, the collector keeps failures,
output size queries and invalid lengths in `api_status` rows with the API
name and kind. These rows carry no key-flow edges. For variable output
lengths, `out_len` describes the returned count and `out_capacity` records
the supplied capacity where available. An EVP update with no output buffer
sets `no_data_output`. Unrecognized return conventions leave success unset.

For a recognized digest name, successful CNG provider opens include
`digest_algorithm`. Hash creation and duplication record the parent and
returned handles. Older traces can lack this information.

Key snapshots are bounded per process. Reusing an address in a new call
does not suppress that call's observation. A matching nested provider
snapshot can satisfy its caller within the same thread and invocation.
One saved pair can therefore correspond to multiple successful API events.
When both sides of an operation are saved, they have consecutive sequence
numbers and appear together in the snapshot log. Their shared `call_id` is
the first reserved sequence number for that operation within the process.
A single saved side also has an ID. Older snapshots can lack this field.

Material provenance follows disjoint byte ranges. A partial overwrite
keeps the untouched portions. Ordinary API writes clear the previous
origin only for a successful, verified output range. A read spanning
gaps or multiple origins receives no single material tag. A completed digest replaces earlier
provenance at the output address. Nested random generators connect the
observed producer to the outer call.
