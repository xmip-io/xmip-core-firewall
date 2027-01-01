# xmip-core-firewall

The firewall an environment declares between a cluster and its Parties' far
ends (ADR-0028 and ADR-0072, amendments 2026-12-08 and 2026-12-09). It
stands in for the network's own, so it is no part of Xmip's configuration
(the owner, 2026-12-08: *Keep it in a TOML file*), and it is a module of its
own rather than a part of `xmip-core-configure` (the owner, 2026-12-09:
*Prefer repos, modules instead of baking things into an existing module or
repo where functionality, enums or objects does not belong*).

## What it holds

- **The firewall's file.** The cluster's file names it in `[environment]
  firewall`, a path relative to itself (`named`), and it is read from
  beside it (`beside`, `Firewall::read`): `[[openings]]`, each the Node
  capability it is, its direction as its node meets it, `inbound` or
  `outbound`, the far end and the node it lets through (`from`, `to`), the
  protocol, and a `path` or a `port`. A direction that is neither word, an
  opening naming both a path and a port or neither, an empty word, or two
  openings letting the same crossing through are refused, naming the
  opening.
- **What a node's machine itself needs.** `[[infrastructure]]` in the same
  file (`src/infrastructure.rs`): a machine `[environment]` names, `to` and
  the `ports` it is reached at, each with its protocol, `53/udp` or a range,
  `49152-65535/tcp`; or `through`, the way out through it. Open to every
  node, or to those `from` names.
- **Agreement with the cluster's file.** `Firewall::agrees`: every
  opening's node is a node of the file declaring its capability, at a
  Location placed there that requires it; every node declaring a
  capability an opening names has an opening of it; every Location placed
  requiring one crosses an opening at its node; every `[[infrastructure]]`
  a machine `[environment]` names, open to nodes of the file. Placement reads the
  capabilities and never this file, so the two are held to each other.
- **Where a Location is bound.** The firewall is `configure::placed::Gate`:
  a Location placed on a node goes to the far end its node's opening of its
  path names, as it crosses, in place of the far end of its turn
  (`xmip-service --slice --bind`, the System Tests and the Systems Tests
  alike). A Work Process crosses nothing.
- **Every crossing each node makes.** `crossings` and `every_crossing`: a
  node's operate listener opened to those that operate and monitor it, a
  Storage node's listener to every other node, the witness's to the Storage
  nodes, the cluster's authority's to every other node, each Receive
  Location placed on it to the far ends that send; the operate listeners it reaches, every
  Storage node, and the far ends its Send Ports deliver to. Which of a
  node's own listeners are open is `configure::listening`'s to say, as it
  says it to `xmip-service --listening`, which the machine's firewall is
  opened by. Last, what its machine needs
  (`Need`): its name server, port 53 over UDP and TCP, which the
  `domain_controller` is; where it runs Windows, its domain controller, at the
  ports Microsoft lists for a member; and, where it is `online`, the way out
  through the `gateway`. A crossing
  inside the cluster meets no firewall. `Firewall::tried` says each open,
  closed or not declared (`Declared`), and why in one sentence.

## Who reads it

- The runtime counts each attempt a node makes or takes by the `Direction`
  it crosses in (`runtime::crossed`), and composes the crossings the
  Permission, Firewall & Proxy Report sets those counts beside (`runtime::report`).
- `xmip-core-report`'s Permission, Firewall & Proxy Quest presents every crossing,
  open or blocked, by the firewall, the proxy or both, and why, beside what
  the nodes attempted.
- `xmip-service --openings` says each opening a node's machine needs, which
  Deploy-XmipEnvironment writes as Windows Defender Firewall and firewalld
  rules, and `--slice --bind` binds each Location behind it.
- The System Tests' far ends enforce it as local processes, where nothing
  else stands between a far end and a node, and try every refused pair.

## What it does not do

It opens and closes nothing on a machine: the machine's own firewall does,
from the rules Deploy-XmipEnvironment writes. An inbound attempt a
machine's firewall drops is counted nowhere yet (open problem 465).

## Building

A module builds only inside the Xmip estate. Mounted there, it is a member of
the estate's one Cargo workspace and takes its version, edition, license,
publish setting and lints from the estate's root `Cargo.toml`, and its
toolchain from the root's `rust-toolchain.toml` (ADR-0016, amendment
2026-11-27); it writes its own only where it differs.

## Shared governance

Repository-specific licensing remains explicit in [LICENSE](LICENSE).
Contribution, security, support, issue and pull-request defaults are inherited
from [xmip-io/.github](https://github.com/xmip-io/.github) when they are
not overridden locally.

## Verification

`cargo test` in the module, or, as a landing verifies it,
`Start-XmipTest -Suite Xmip.Test.Module -Test module/core/operation/firewall`.
The included workflow is manual-only and calls the versioned shared workflow at
`xmip-io/.github@v1`. It does not run on pushes, pull requests or a
schedule.
