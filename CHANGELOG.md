# Changelog

Notable changes to Favonius. Format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow
[Semantic Versioning](https://semver.org/).

While the major version is 0, the wire protocol and the CLI may both change
in a minor release. See [Stability](#stability).

## Unreleased

## [0.3.1] — 2026-11-15

### Fixed

- **No transfer from a macOS sender ever carried data.** The CLI connects
  its data socket, and the macOS send backend then called `sendto` with an
  address on every packet, which macOS refuses on a connected UDP socket
  (`EISCONN`; Linux accepts it). Every data packet was dropped and logged
  only at debug level. The handshake does not use that backend, so it
  completed, and the transfer then stalled with no chunk acknowledged. The
  per-stream senders and the key-update and finish packets also name their
  destination, so on macOS the data socket is no longer connected at all;
  the send backend also writes a connected socket without an address, and
  a send failure other than a full buffer is logged as a warning.
- **A sender on a single-threaded runtime could stop reading ACKs.** The
  send loop took feedback through tokio's cached readiness, which is only
  refreshed when the task awaits, and the loop does not await while it has
  something to send. When flushing took longer than the retransmit timeout
  it resent the same chunks until the stall timeout, with every ACK unread.
  It now reads the socket directly. The `favonius` command runs a
  multi-threaded runtime, where another thread refreshes readiness; programs
  calling `send_file` from a current-thread runtime were exposed.
- **A Windows daemon refused every drive-letter destination.** It
  canonicalizes its `--dest-root` to the verbatim form (`\\?\C:\...`), and
  a destination written `C:\...` never compared as being under it, so every
  transfer to a Windows path was rejected as escaping the root. The sender
  was not told and timed out. Confinement now compares both without the
  verbatim prefix and with the drive letter in upper case; the rest of the
  path is still compared exactly.
- **A destination named through the root as configured was refused.** The
  daemon confined destinations against the canonical form of `--dest-root`
  only, so a root given through a symlink (`/var/...` on macOS, which is
  `/private/var/...`) or a Windows 8.3 short name (`C:\Users\RUNNER~1`)
  refused every sender that wrote it the way the operator did. Both
  spellings are admitted now and the daemon writes under the canonical one;
  a grant's prefix may use either. A configured root containing `..` keeps
  no second spelling, since through a symlink its lexical and real parents
  differ.
- **The CLI refused a Windows destination path.** `host:port:C:\path` (or
  `C:/path`) is now accepted; `C:path`, relative to a drive's current
  directory on the daemon's machine, is still refused.
- **A grant's path prefix did not match on a Windows daemon.** The check
  compared strings with `/` as the only separator. On Windows both slashes
  now separate and a drive letter's case does not matter; elsewhere `\` is
  still an ordinary character in a name. `favonius-daemon grant` also
  accepts a drive-letter `--prefix` on any platform, so a Linux host can
  issue a grant for a Windows daemon.

### Changed

- **macOS sends on the calling thread.** Each flush used to go through four
  worker threads sharing one socket, which the kernel serialises anyway, and
  waited for one to be scheduled. On CI runners 200 MB over loopback now
  takes 0.9 s instead of 1.7 s on arm64 and 2.3 s instead of 3.4 s on Intel.
  On a machine with its CPU overloaded, the old handoff could cut a transfer
  to about ten packets a second.
- **`favonius resume <id>` and `POST /transfers/:id/resume` now say they are
  not supported** (HTTP 501). They used to answer success and mark the
  transfer `Resuming`, but nothing was ever restarted. To continue an
  interrupted transfer, run the original `favonius send` again with
  `--resume`, which sends only what is missing and is unchanged.
- The Windows and macOS CI jobs run the end-to-end tests of `ahp-cli` and
  `ahp-crypto`. They used to run unit tests only, which is why none of the
  above showed.
- The arm64 macOS CI and release jobs run on `macos-15`; GitHub no longer
  provides `macos-14`.

## [0.3.0] — 2026-11-02

### Added

- **Sparse files: holes are not sent.** A daemon advertises the zero-runs
  capability (HELLO_ACK bit 2). A sender that sees it lists, in the
  manifest, the runs of chunks lying wholly inside holes of the source
  (`SEEK_DATA`/`SEEK_HOLE`), and both ends mark them received before data
  flows. They are not read, sent or written, and stay holes at the
  destination. The list is bounded by the manifest datagram, so only the
  runs covering the most chunks are kept; the rest are sent as data. On a
  resume the daemon punches the runs into the existing file first.
  `FAVONIUS_ZERO_RUNS=0` disables it on the sender. Older daemons and senders
  interoperate unchanged.

### Fixed

- **Sending a sparse file from tmpfs filled it in.** The sender reads through
  a memory mapping, and on tmpfs a read fault on a hole allocates the page,
  so a 32 GiB sparse image in `/dev/shm` cost 32 GiB of memory to send. Holes
  are now never read through the mapping: not sent when the daemon supports
  zero runs, skipped by the prefetcher, and hashed as zeros in resume mode.
  Against an older daemon, chunks in holes are still read to be sent.
- **A resume onto a stale copy kept the stale data.** With no valid Merkle
  cache beside the destination, the daemon built a tree from the file and
  then did not use it: it counted every chunk that was not all zeros as
  already present. A same-size older copy was therefore kept almost
  entirely, and the sender reported success, because the daemon's
  whole-file hash check runs after the sender has gone. The daemon now hands
  the sender the tree it built, exactly as for a cache hit, and only chunks
  that match are skipped. The README described this case as a per-chunk
  hash comparison; it now says what happens.

### Known limits

- The sender is not told the outcome of the daemon's final whole-file hash
  check; a mismatch is reported only in the daemon's log.

## [0.2.0] — 2026-08-23

### Added

- `favonius check <host:port>` — a connectivity pre-flight. Probes the TCP
  fallback, the UDP control port and the UDP data port, prints the firewall
  rule to request, and exits non-zero when no transfer is possible. The
  daemon answers a probe datagram with a reply of exactly the same length,
  so the check cannot be used as a reflection amplifier.
- **TCP fallback.** `--transport tcp`, and a daemon listener on the TCP
  socket bearing the control port's number, so a deployment opens one port
  rather than two. No congestion control, no multi-stream, and no
  performance claim — it exists so that "can we move a file at all" is
  always yes on a network that blocks UDP. Streams to a `.part`, verifies
  BLAKE3 before committing by rename, and reuses the same `--dest-root`
  confinement as the UDP path. Disable with `--no-tcp-fallback`.
  Senders remain unauthenticated, as on the UDP path.
- **Peer authentication.** `--require-peer-auth` on the daemon, and
  `--identity` on both ends: a sender proves which machine it is with an
  Ed25519 handshake signature, and a receiver publishes an identity a sender
  can pin. Without it, `--dest-root` answers *where* a stranger may write and
  nothing answers *who* may.
- **Run-scoped grants.** `--require-grant` (which implies
  `--require-peer-auth`), `--trust-anchor` on the daemon, and `--grant` on the
  client. A sender must carry a capability, signed by a trust anchor and
  bounded to one destination and one expiry, rather than standing permission
  to write anywhere under the root for as long as the daemon runs.
- **`--dest-root` repeats.** A machine legitimately exposes several trees, and
  one root can only cover them by being their common ancestor — often `/`.
  Confinement that has to widen to `/` to be usable is not confinement. A
  destination must fall under one of the roots given; a path under none of
  them is refused with all of them named.
- **Releases for macOS and Windows.** `x86_64` and `aarch64` macOS, and
  `x86_64` Windows, alongside the two Linux targets. Built on their own
  runners rather than cross-compiled: `ring` and `blake3` compile C and
  assembly, so each target needs a C toolchain for that target.

### Changed

- Release archives are named for the platform rather than the Rust target
  triple — `favonius-<version>-x86_64-linux.tar.gz`, not
  `favonius-<version>-x86_64-unknown-linux-gnu.tar.gz`. The triple names a
  vendor, and for most platforms that vendor is literally `unknown`.
- The systemd unit ships only in Linux archives, and the `fvn` symlink only
  where a symlink is free to create.


## [0.1.0] — 2026-08-15

First public release.

**The project was called Hespera until this release.** It was renamed
before publication because IBM holds an incontestable US registration for
**ASPERA** covering exactly this software — "high speed data and file
transfer software; server software...; client software...; software
development kit" — and *Hespera* was close enough in sound and identical
in goods to be a real problem. Nothing was published under the old name;
there is no compatibility shim to write and no user to migrate. The
protocol name is unaffected: it was and remains **AHP**.

### Added

- **Per-stream data ports.** With `--data-port-range`, a transfer reserves
  a contiguous run of daemon ports and sends stream *i* to
  `base + min(i, count-1)`, so one transfer's streams drain N kernel
  receive queues instead of one. Streams past the end of the run share the
  last port. Negotiated in the HELLO_ACK capability bitfield — no new
  packet type, no flag day, and a daemon without the range behaves exactly
  as before. Measured on a 38 ms cloud path, both arms at `--streams 4`,
  ABBA-counterbalanced: **145.6 against 131.1 MiB/s, +11%**, and
  retransmits down from 1819 to 21 — it is primarily a loss fix.
  **Open the whole range in your firewall.**
- **UDP GRO on the receive path.** The kernel coalesces consecutive
  datagrams before the daemon sees them, the receive-side counterpart of
  the `UDP_SEGMENT` batching the sender has always used. +43% on loopback
  plaintext, +13.6% on a WAN pair at ~20% less CPU per byte.
  `FAVONIUS_UDP_GRO=0` restores the old path; kernels before 5.0 fall back
  automatically. These two figures have no published per-run file; they
  were measured during development and the CSVs were not kept.
- **Real parallel transfers.** `--max-concurrent` now means what it says
  when `--data-port-range` is set: the data socket is the admission token,
  and a sender that cannot be given one is declined and retries rather than
  being quietly placed on a shared socket.
- The sender reports observed loss and names a faster profile when a
  transfer retransmits more than 1% of its packets.

- **AHP transport** — UDP file transfer with split control (7801) and data
  (7802) planes; threaded receiver; GSO / `sendmmsg` / io_uring / AF_XDP
  send paths.
- **Six congestion-control profiles** (`--congestion`): `classic`,
  `model`, `cycle`, `fair`, `wifi`, `udt`, selected by the `auto` default
  from the probed link type — `classic` on WAN, loopback and unclassified
  paths, `model` on LAN. An explicit name overrides it; an unknown name is
  rejected rather than silently falling back.
- **Encryption** (`--encrypt`) — AES-256-GCM with X25519, key rotation at
  2^30 packets, header protection (`--header-protect`), 0-RTT session
  tickets with a replay cache, optional Ed25519 server authentication with
  client-side pinning (`--server-key`).
- **Compression** (`--compression`) — per-chunk zstd with a per-packet
  flag; incompressible chunks are sent raw.
- **Resume** (`--resume`) — BLAKE3 Merkle tree diff, cached per destination.
- **Directory transfer and stateless sync** — recursive trees, glob
  filters, `--dry-run`, and one-way / mirror / append-only modes.
- **IPv4**, with hostname resolution. IPv6 is accepted on Linux only;
  the Windows and macOS send backends refuse it with an explanatory error.
- **Observability** — a progress line every two seconds with rate and ETA;
  Prometheus metrics at `GET /metrics`.
- **`--adaptive`** — per-link parameter history, used only once a stored
  record has beaten the link-type defaults on that link. The explorer does
  not draw `fair`, which loses every cell measured
  except the unimpaired baseline, by 3.8x (metro) to 19.6x
  (congested-hi).
- **Benchmark harness** — shaped container pair, reproducible from this
  repository (`benchmarks/scripts/`).

### Security

- `favonius-daemon` **requires `--dest-root`** and refuses to start without
  it. For most of its private history it warned and continued, and in that
  state any peer able to reach the control port could write to any absolute
  path the daemon's user could write — including `/etc/cron.d/`, which is remote code
  execution. The unconfined behaviour now has to be requested by name with
  `--allow-any-dest`.
- The protocol version byte is validated. A peer speaking an unknown
  version is rejected as a version mismatch instead of being decoded as if
  it were version 1.
- The HTTP control API refuses to bind a non-loopback address without
  `FAVONIUS_API_TOKEN`.
- **DATA payloads longer than the negotiated chunk size are rejected**
  before they are copied. The 64 KiB receive buffer GRO needs removed a
  bound the kernel had been enforcing implicitly, and without an explicit
  check an oversized packet could overwrite neighbouring chunks of the
  destination file — reaching a fixed-size buffer ahead of the AEAD tag
  check on an encrypted transfer.

### Fixed

- **`model` could deadlock on a lossy path and never recover.** The
  model-based controller is BBR-style: ProbeRtt clamps the congestion
  window to 16 x MTU for 200 ms in every 10 s. The exit from that phase was
  evaluated only inside `on_ack_received`, so if everything in flight was
  lost while the window was clamped — one radio burst is enough — no ack
  arrived, the exit was never re-evaluated, and the window stayed clamped
  for the rest of the transfer. The sender crawled on timeout retransmits
  at **0.02 MiB/s** until the receiver abandoned it at 300 s. A hang, not a
  slowdown: waiting does not recover it.

  Reachable by the **default** configuration, because `--congestion auto`
  resolves to `model` on a LAN or wifi link. Measured on an 802.11ac path
  to a Raspberry Pi: one transfer in six. ProbeRtt is a timer, so its
  expiry is now checked from every callback that carries a clock —
  `on_ack_received`, `on_packet_lost` and `on_packet_sent`, the last being
  the only one still firing when a path has stopped delivering entirely.
  Ten consecutive runs after the fix: no stalls, mean 41.7 MiB/s.

  Found only because the real-hardware table was re-measured on a physical
  radio. Every emulated rig and every cloud pair in this repository ran
  `model` without incident.

- **A declined transfer was told nothing, and waited out a 2 s timeout.**
  The daemon takes a data socket as its admission token, and when the pool
  is empty it declined by `continue`-ing the accept loop — sending no reply
  at all. The protocol has a signal for exactly this (a HELLO_ACK carrying
  no data port, which the sender has always understood), and the daemon
  never sent it; the code reasoned that "the sender retries every 2 s",
  which it does only by waiting out its own HELLO_ACK timeout.

  Meanwhile the ports it was waiting for came back in milliseconds: the
  daemon must advertise a port-run length before it knows `num_streams`, so
  it reserves optimistically and returns the unused tail as soon as the
  MANIFEST arrives. The sender was asleep through all of it.

  Both decline paths now answer. Measured on loopback, four concurrent
  transfers against a ten-port pool: the worst sender went from **2.39 s to
  0.82 s**, and the 2 s step disappeared. The busy retry also backs off from
  25 ms rather than polling flat at 1 s, so a sender that is told to wait
  comes back promptly instead of a second later.

- **The path probe cost ten round trips instead of one.** It sent one
  probe, blocked on that probe's reply, then sent the next — so the phase
  before the first byte of every transfer cost `PROBE_COUNT` RTTs: about
  425 ms on a 38 ms path, measured at 440 ms against a delayed echo server.
  The probes are now sent and collected concurrently over the same socket,
  which costs the spacing plus one round trip — 87 ms measured on the same
  harness, a saving of ~350 ms per transfer that scales with RTT and is
  zero on loopback.

  Sending all the probes first and reading the replies afterwards is the
  obvious version of this fix and it is wrong: the echoes then queue in the
  socket buffer while the remaining probes go out, and every RTT sample is
  inflated by its own wait. That version measured `avg_rtt=28.12ms` on
  loopback where the true figure is 0.2 ms, which would have fed a bad
  initial window and a bad link classification into every transfer. The
  shipped fix keeps each sample timestamped on arrival.

- **The probe overstated RTT by 5.8x on a link that batches its
  deliveries.** Sending the probes concurrently is only correct if each
  echo is read when it lands. On an 802.11ac path the client coalesced
  downlink delivery: the receiver echoed every probe within 0.25 ms and
  they left 6 ms apart — confirmed by a capture at the receiver — while the
  sender read eight of them at one instant ~50 ms later. Differencing each
  against its own staggered send time produces a straight-line staircase
  descending by exactly one probe interval, which read as `avg_rtt=22.9ms,
  jitter=15.4ms` where ping alongside measured 3.9 ms and 2.1 ms. That
  inflates the estimated bandwidth-delay product and the initial window.

  Batching is not ours to prevent, and interleaving the receive with the
  sends does not avoid it — that was tried. Echoes sharing an arrival
  instant are now collapsed to the one that waited least, which is the only
  one carrying path delay. Measured after the fix: 3.3-5.2 ms against
  ping's 3.1-3.8 ms.

- **A probe over an idle link could report 100% loss on a path with none.**
  A radio that has been idle drops most of a burst while it renegotiates.
  Captured after a 3 s pause: of ten probes **one** arrived, its echo was
  lost returning, and the sender saw nothing — while the HELLO sent 265 ms
  later and everything after it went through untouched. The probe phase had
  landed entirely inside the wake-up window, and the resulting "unknown
  link, 100% loss" selects a 64 KB window for a transfer about to run at
  full rate. With a 3 s gap between transfers this happened in six runs out
  of eight; it is now zero in ten. The first burst is what warms the link,
  so the retry costs an extra burst only in the case that was already
  broken.

- **The link classifier trusted a jitter figure computed from one sample.**
  Collapsing a batched delivery routinely leaves two or three samples, and
  a single sample has zero variance by definition — which selects
  `LanEthernet` over `LanWifi`, or on an unluckily low sample `Loopback`
  over both. Observed: a lone 0.46 ms sample classifying an 802.11ac path
  as loopback. Below three samples the link is now classified on base RTT
  alone, taking the jitter-tolerant reading; assuming wifi on an ethernet
  link costs little, while the reverse tells the controller to read real
  jitter as congestion.

### Fixed during development

Nothing was released before this, so these are not regressions. They are
recorded because two of the three are the kind of bug worth knowing was
possible in a tool that writes files to a path a peer chose.

- `favonius sync` addressed the HTTP control API through `--daemon`
  (default loopback) while sending data to the host in the destination
  string. With a remote destination it therefore planned against the local
  filesystem, and in `--mode mirror --confirm-delete` deleted local files.
  The API host now follows the destination unless `--daemon` is given
  explicitly.
- `--bandwidth-limit` was accepted and silently ignored. It now errors; a
  cap that does not apply is worse than an absent flag.
- Prometheus metrics were never updated by the UDP data path, so
  `/metrics` reported zeros through any amount of traffic.

### Known limitations

- **A receiver whose disk is slower than the link is paced, not
  flow-controlled.** The receive path queues writeback early and waits when
  the backlog exceeds a limit, which fixed the worst of it: a Raspberry Pi
  writing to an SD card at 17.3 MiB/s over a 46 MiB/s link went from 21% of
  transfers failing outright to completing 6 of 6. What is still missing is
  true flow control — there is no WINDOW_UPDATE, so a receiver cannot tell a
  sender to slow down, only absorb and stall.
- **`--max-concurrent` needs `--data-port-range` to mean anything.**
  Without a range the daemon has one data socket and serves one transfer at
  a time; a second sender is queued and its stall detector may abort it.
- **Daemon-side rejections are not reported to the sender.** The protocol
  specifies ERROR packets and `ahp-proto` defines the codes, but the daemon
  does not send them, so a rejected transfer looks like a network timeout
  (`deadline has elapsed`).
- **The four shaped WAN scenarios are emulated** on a single containerised
  host. The cloud-pair and physical-hardware tables in the README are not,
  but the emulated numbers have never been reproduced on a physical NIC.
- **Most published benchmark tables predate the two startup fixes below**
  and have not been re-run; treat them as a floor. The one arm that *has*
  been re-measured is four concurrent transfers on the 38 ms cloud pair,
  ABBA-counterbalanced against the pre-fix binary in a single session:
  **282.7 -> 369.9 MiB/s, +30.8%**, winning all four paired rounds
  (`benchmarks/results/wan_startup_ab_2026-08-14.csv`). The pre-fix arm
  reproduces the previously published 277.4 to within 2%. Fitting the two published campaigns that differ only in
  transfer size (4 x 256 MiB in 4.86 s, 4 x 512 MiB in 7.41 s) gives about
  402 MiB/s steady-state behind a ~2.3 s fixed cost. The same fit on
  loopback gives ~30 ms, so nearly all of it is round-trip-dependent —
  around 60 RTTs, far more than a slow start to an 18 MB BDP should need.
  Steady-state is above four TCP flows on that path; the measured rate on a
  few hundred MiB is not. Not diagnosed further.
- **No security audit and no parser fuzzing.** See `SECURITY.md`.

## Stability

- **Wire protocol.** `PROTOCOL_VERSION` is 1. A 0.x release may change it;
  when it does, the change will be listed here and mismatched peers will be
  rejected with a version error rather than failing obscurely. There is no
  compatibility guarantee between 0.x releases yet.
- **CLI.** Flags may change in a 0.x minor release. Renamed values keep
  their old spelling as an alias where it costs nothing — `--congestion rl`
  still selects `cycle`.
- **Rust.** MSRV is 1.87, verified in CI. Raising it is a minor-version
  change.

[0.3.1]: https://github.com/vantino-software/Favonius/releases/tag/v0.3.1
[0.3.0]: https://github.com/vantino-software/Favonius/releases/tag/v0.3.0
[0.2.0]: https://github.com/vantino-software/Favonius/releases/tag/v0.2.0
[0.1.0]: https://github.com/vantino-software/Favonius/releases/tag/v0.1.0
