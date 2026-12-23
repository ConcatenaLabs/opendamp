# opendamp

The OpenDAMP covenants and the tool that drives them. OpenDAMP is network
enforcement for a regulated asset on Sequentia: the asset's policy -- who may
hold it, which coins are frozen, how much may move in one transfer, from which
height -- is enforced by Simplicity covenants that every node runs, with no
server in the path of a transfer. This crate holds the covenant programs, the
library that builds and signs transfers under them, and `opendamp`, the
command-line tool an issuer, a holder or a counterparty uses to do so offline.

Two covenants carry the scheme. `C_U(owner)` holds a holder's coins of the
asset; every spend of it must be accompanied by the asset's **verifier**,
`C_V(pi)`, at input 0 of the same transaction, and the verifier is the program
that checks the policy `pi` against every regulated input and output. The
issuer moves the verifier to a new policy with an update, and stops the asset
altogether with a halt. A policy can also list **contract templates** the
asset may enter, such as SeqDEX's guarded order: the verifier then recognises
an order owned by a whitelisted holder as that holder's coin, and checks
everything the order pays out. `programs/*.simf` are the programs;
[`DESIGN.md`](DESIGN.md) is the design, [`SPEC-dmt-v1.md`](SPEC-dmt-v1.md) is
the tree format, and [`STATUS.md`](STATUS.md) is the record of what is enforced
by consensus and proven against a node. The policy service that publishes
snapshots and issues network-enforced assets is `openampd` in
[`openamp`](https://github.com/ConcatenaLabs/openamp), which mirrors parts of
this crate in Go and pins a copy of `vectors/addresses.json` in its tests. Node
and consensus conventions live in
[`Sequentia`](https://github.com/ConcatenaLabs/Sequentia).

## Build and test

```sh
cargo build --release          # target/release/opendamp
cargo test                     # the offline tests: builder, covenants, cosigner
(cd gomirror && go test ./...) # the Go dmt-v1 mirror tests
cargo test --test regtest -- --ignored --nocapture   # the proof against a node
cargo test --test regtest_contracts -- --ignored --nocapture   # the asset in an order
```

CI (`.github/workflows/tests.yml`) runs `cargo test --locked` and the Go mirror
tests on pull requests and on `main`. The regtest proofs require a node and are
not run in CI, so run them locally before any pull request that touches a
covenant program or the transaction builder.

The regtest proof spawns `sequentiad`: `$OPENDAMP_NODE_BIN`, or
`../Sequentia/src/sequentiad`, a node checkout beside this one. It also runs
sequentia-contracts' `token-covenants` tool for the verifier asset's token:
`$OPENDAMP_TOKEN_COVENANTS`, or
`../sequentia-contracts/tools/token-covenants/target/release/token-covenants`
beside this checkout. `regtest_contracts` needs the node alone; it writes every
proof's outcome to `$OPENDAMP_CONTRACTS_RECORD` when that is set.

Transactions are read and written with Sequentia's build of `elements`, which
carries the issuance denomination byte and, in the block header, the Bitcoin
anchor and the round witness headers carry from the proof-of-stake finality
height on. `Cargo.toml` takes it with a `[patch.crates-io]` entry naming an SWK
commit, the same one smplx names; a project that depends on this crate declares
the same patch. `tests/sequentia_encoding.rs` fails on a build without it.

## The tool

Every command takes `--snapshot FILE`, the policy snapshot in its published
`snapshot/v1` form ([`DESIGN.md`](DESIGN.md) section 4), the document `openampd`
publishes and hands an issuer as `derive_snapshot`: the asset, its verifier
asset and amount `q`, `pi`, the policy sequence number and `prev_pi`, the
whitelist (bare keys, or keys with `send_after` and `recv_after` heights) and
the blacklist, each with its `root`, the transfer `limit`, `windows` (empty: no
program reads class windows; height bounds live in the whitelist entries),
`contracts` when the policy lists contract templates (their template hashes, in
ascending order) and, once published, `issuer_sig`. A blacklist entry is an outpoint's policy key,
`SHA256(txid || BE32(vout))` with the txid in internal byte order, in hex;
`opendamp outpoint-key --txid T --vout N` prints it. Beside the snapshot the
document carries what a derivation needs and the snapshot does not: the
issuer's `issuer_update_key`, the `network` (`mainnet`, also written
`sequentia`; `testnet`; or `regtest`), and on mainnet and regtest the chain's
`genesis` hash. The testnet's genesis is built in; the mainnet's is not fixed
until launch, so it is stated rather than assumed, and a network the tool does
not know is an error. `openampd`'s `derive_snapshot` and `derive_current` carry
all three; `examples/snapshot-seq0.json` is a document in this form, and
`examples/snapshot-contracts.json` the same policy listing the guarded order.

A document that leaves `network` out is read as the testnet's. That is a
compatibility default, and the only place the tool supplies a network: it has
always read such a document that way, and one written without the member goes
on deriving the addresses it always did. A document should name its network,
as `openampd`'s do. The default cannot make another chain's document read as
the testnet's with its `genesis` still in it, since the testnet refuses any
genesis but its own.

A whitelist entry is published in one of two shapes: a bare key for a holder
with no height bound, and for a holder with one an object stating exactly
`key`, `send_after` and `recv_after`, both heights, 0 for the one that does
not bind. The tool reads a hand-written object that leaves a height out as 0
for it, and refuses an object with any other member: an entry stating
`send_until`, say, would be a bound no program enforces.

**A snapshot is authenticated before anything is derived from it.** It decides
every address: with another `verifier_asset`, another `q` or one more whitelist
entry, `C_U(owner)` is a different script, and coins sent there answer to a
policy the issuer never published. So every command that reads a snapshot
takes the issuer's update key from the command line, not from the document:

```sh
opendamp derive --snapshot examples/snapshot-seq0.json \
    --issuer-key 56b328b30c8bf5839e24058747879408bdb36241dc9c2e7c619faa12b2920967
```

`--issuer-key X` requires the document to name `X` as its `issuer_update_key`
and its `issuer_sig` to be `X`'s signature over the snapshot
([`SPEC-dmt-v1.md`](SPEC-dmt-v1.md) section 10). The key is the one the asset's
registry contract commits to ([`DESIGN.md`](DESIGN.md) section 5), so it is
known from the asset id and not from whoever served the snapshot. A document
that names its own key and is signed with it proves nothing by that, since
whoever wrote it chose both; without `--issuer-key` the command stops.

`--allow-unsigned-snapshot` (a bare switch) is the explicit way past that, for
the two documents nothing can authenticate: an issuer's own draft, which
`openampd` hands out as `derive_snapshot` before it is signed, and a genesis
snapshot published unsigned, whose binding fact is the verifier output on
chain. The command says on stderr that the snapshot is used unauthenticated.
The switch waives the proof and never a disproof: an `issuer_sig` that is
present and does not cover the document, or a document naming another key than
the one pinned, is refused with or without it. `issuer-update` and `halt` pin
the key of `--issuer-privkey` when no `--issuer-key` is given, for both
snapshots, so an update cannot move the verifier to a covenant another key
updates.

The signature covers the snapshot and not the three members beside it. The key
is checked by what it verifies; a wrong `network` or `genesis` changes how an
address is written and which chain a signature is valid on, and nothing about
the policy.

The tool recomputes both roots and `pi` from the entries and refuses a
document whose declared `pi` or roots disagree with them, a list published by
`url` rather than inline, a non-empty `windows`, a contract list out of order
or naming a template this build cannot recognise, and any field it does not
know, so a document can never state a rule the programs do not enforce.
Nothing needs a node: the snapshot plus explicit coin data is enough, and what
a command prints is broadcast with `sendrawtransaction`.

Every command below that takes `--snapshot` also takes `--issuer-key X` or
`--allow-unsigned-snapshot`, as above, except `snapshot-sign`: it makes the
signature the others check, so it takes the issuer's private key, and neither
of those applies to it. An option is given once, and a second `--issuer-key`, `--snapshot`
or any other that names one thing is an error, not a value silently dropped;
only `--owner` and `--recipient`, which list, repeat.

```
opendamp <command> --snapshot FILE (--issuer-key XONLY | --allow-unsigned-snapshot) [...]
opendamp snapshot-sign --snapshot FILE --issuer-privkey HEX [--out FILE]
opendamp outpoint-key --txid TXID --vout N
```

| command | what it does |
|---|---|
| `snapshot-sign --snapshot S --issuer-privkey HEX [--out FILE]` | the snapshot with `issuer_sig` set: the issuer's signature over the document as they read it, which is what makes it the published form. It prints the snapshot hash and the signed message, and refuses a snapshot that would not load or that names another key than the one `--issuer-privkey` controls. Neither `--issuer-key` nor `--allow-unsigned-snapshot` applies to it: there is no signature to check yet |
| `derive --snapshot S [--owner X]...` | the policy's addresses and program identities: `C_V(pi)`, every `C_U(owner)`, the CMRs of the user, verifier and issuer programs, `pi` itself |
| `registry --snapshot S` | the CMR pinning document a wallet or a registrar verifies programs against (`vectors/addresses.json` is the published one) |
| `vectors --snapshot S [--out FILE]` | golden derivation vectors, so an independent implementation can check its taproot construction byte for byte |
| `transfer-build --snapshot S --request R` | an unsigned transfer from a request file, with the sighash of each sender input, the outputs it spends (`prevouts`), and the whitelist proofs resolved -- what a signer that holds the key elsewhere needs |
| `transfer-finalize --snapshot S --request R` | the same transfer built, signed with `sender_privkey` and `fee.privkey` from the request, and every covenant run locally before it is printed |
| `transfer-cosign --snapshot S --transaction T --sender-privkey HEX [--recipient X]... [--out FILE]` | sign the OpenDAMP inputs of a transaction somebody else laid out (below) |
| `issuer-update --snapshot S --next-snapshot S' --request R --issuer-privkey HEX` | move the verifier from policy `S` to policy `S'`, which must be the next version of the same policy (below) |
| `outpoint-key --txid T --vout N` | the policy key of an outpoint, as a snapshot's blacklist lists it |
| `order-address --snapshot S --owner X --terms FILE` | the guarded order this policy recognises for an owner and a maker's terms: its address, script, data leaf and control block |
| `contract-verifier --snapshot S --transaction T [--sender-privkey HEX] [--out FILE]` | the verifier's witness for a transaction somebody else laid out that moves the asset into, inside or out of a listed contract (below); with `--sender-privkey`, also the sender's signature on each of their `C_U` inputs |
| `halt --snapshot S --to-spk HEX --request R --issuer-privkey HEX` | send the verifier asset out of the covenant, which stops every transfer of the asset; a halt must burn it (an `OP_RETURN` script), for the reason in the issuer section of `src/txbuild.rs`, and records the burned verifier in V's token covenant (below) |

A **request file** (`examples/transfer-request.json`) names the sender's key
and coins, the recipient and amount, the verifier's outpoint, and the fee coin
-- an ordinary asset, since the covenant forbids paying a fee in the regulated
one -- with its key and where its change goes. `locktime` is the height the
transfer claims, which is how a lockup or a receive window is satisfied.
`examples/issuer-request.json` is the issuer's, which needs only the verifier
outpoint and a fee coin.

**An update moves the verifier to the next version of the same policy.** Both
snapshots of an `issuer-update` are authenticated, which shows each is the
issuer's and nothing about how they relate: an issuer signs a snapshot for
every asset they run and every version of each. So before a transaction is
built or signed, `S'` is held to `S`. The two must state the same `asset`,
`verifier_asset` and `q` and name the same issuer key, network and genesis:
anything else compiles to a verifier that guards another asset or expects
another coin than the one it would be handed, and the update would park V
under it for good. `S'` must carry the next sequence number, `seq + 1`, which
is the only one a publisher takes; and a `prev_pi` it states must be the `pi`
of `S`.

### Halting and resuming

V's reissuance token is held by the `sequentia/verifier-token` covenant of the
[`sequentia-contracts`](https://github.com/ConcatenaLabs/sequentia-contracts)
repository (its `docs/verifier-token.md`), from the issuance on. It reissues
exactly `q` of V, signed by the issuer key, only into the verifier covenant it
last recorded. That repository's `token-covenants` tool builds its spends; the
issuer keeps the token covenant's instance file (`token-covenants
verifier-token instance`) beside the snapshots.

**Halt.** The request carries a `verifier_token` block naming the token
covenant's coin:

```json
"verifier_token": {
  "txid": "...", "vout": 1, "asset": "<V's reissuance token>", "value": 100000000,
  "script_pubkey": "<the coin's scriptPubKey>",
  "recorded": "<scriptPubKey of the verifier the coin records now>",
  "successor_spk": "<token-covenants verifier-token address --instance I --verifier <C_V(pi) scriptPubKey>>"
}
```

`opendamp halt --to-spk 6a ...` then burns V from `C_V(pi)` at input 0 and
spends the token covenant at input 1, its successor at output 1 recording
`C_V(pi)`, and prints `{tx, prevouts, verifier}` with input 0 and the fee
input signed. The issuer key's record signature goes in with

```sh
token-covenants verifier-token record --instance I --key-file ISSUER_KEY < halt.json
```

which checks input 0 holds exactly `q` of V and output 1 records its script,
and prints the finished transaction to broadcast. A halt without the block is
refused unless `--unrecorded yes` is given, for an asset whose V token is in no
covenant: a halt that does not record leaves the covenant recording an older
verifier, and a resume would restore that older policy. `issuer-update` takes
the same block, to record the verifier an update leaves.

**Resume.** `token-covenants verifier-token build --instance I --key-file
ISSUER_KEY` with a `resume` request reissues `q` of V into the recorded
verifier and returns the transaction with its fee coins for the wallet to sign
(that tool's `README.md` gives the request). The asset resumes under the policy
it was halted at; an update moves it on. Resume only a halted asset, unless a
second verifier under the same policy is meant: a live verifier at the
recorded script would otherwise gain a parallel twin, and a halt has to burn
every one.

### Signing a transaction you did not build

A transfer is not always this tool's to lay out. A settlement of a Pignus
repurchase, for one, spends the verifier at input 0 and the lender's `C_U` at
input 2 alongside two coins that are not OpenDAMP's at all, in an order the
bond covenant dictates. `transfer-cosign` owes such a transaction exactly what
the sender owes their own transfer: a signature over each of their `C_U`
inputs, and the verifier witness proving them and every recipient. It touches
nothing else, so a party who signed before the sender loses nothing.

`--transaction T` is a JSON document with `tx`, the transaction's hex, and
`prevouts`, the outputs its inputs spend in input order, each as `{asset,
value, script_pubkey}`; whatever else the document carries comes back with it.
`transfer-build` prints `prevouts` in this form. The candidates for an output
of the asset are every whitelisted key plus any named with `--recipient`.
Before signing, the tool says what it is about to sign -- each coin of the
asset spent from the sender's `C_U`, each output of it and whose `C_U` it
pays, the totals, the height claimed -- and names what a node would only
reject: a verifier of
another policy at input 0, a regulated input that is not the sender's, an
output of the asset paying no candidate's `C_U`, a payment over the limit, a
lockup or receive window the transaction's `nLockTime` does not claim. The
figures are another party's, so they are held to each other before any of
them is shown: the sender's inputs must equal the payments to others plus the
change back to the sender, to the atom. A transaction that pays out more of
the asset than it spends, or whose change is not exactly what is left, is
refused with nothing summarised and nothing signed. Every covenant is run
locally before the result is written.

### Contracts

A policy's `contracts` list names the templates the asset may enter. The one a
policy can list is `seqdex/guarded-order`, SeqDEX's order with a guard: every
fill and refund needs exactly `q` of the asset's verifier asset at input 0, so
the order moves only beside the verifier. The template, its pruned programs
and its vectors are vendored in `contracts/` from
[`sequentia-contracts`](https://github.com/ConcatenaLabs/sequentia-contracts)
(`docs/seqdex-guarded-order.md` there). The policy fixes four of its terms: it
sells this asset, its guard is this asset's verifier asset and `q`, and its
refund key is its **owner**, a whitelisted holder. The maker chooses the rest.

The verifier treats an order as its owner's coin, and its owner is always the
sender:

- Spending an order, by a fill or by its refund, is a transfer by its owner.
  The owner's whitelist entry and lockup, the single-sender rule and the
  blacklist apply, and every output of the asset is scanned like any other.
- An output to an order is either the remainder of an order input of the
  same transaction, or a new order of the sender's in a transaction where
  the sender signs one of their `C_U` inputs.
- An order in another holder's name is refused. To give a holder the asset,
  pay their `C_U`.

A fill therefore needs nothing from the maker. Anyone holding the snapshot
builds the verifier's witness, and the order's own witness is its terms and
path, with no compiler (`contracts::guarded_order_stack`).

`order-address --terms FILE` takes the maker's terms as
`{asset_b, rate_num, rate_den, min_lot, maker, expiry}`. Here `maker` is the
SHA256 of the scriptPubKey every fill pays, and `asset_b` is in display hex.

`contract-verifier --transaction T` takes `tx` and `prevouts` as
`transfer-cosign` does, together with:

- `sender`, the key whose coins the transaction spends;
- `inputs`, every input of the asset, as `{index, role: "user"}` or
  `{index, role: "order", terms}`;
- `outputs`, every output of the asset, as `{index, role: "change"}`,
  `{index, role: "pay", owner}`, or `{index, role: "order", terms}`. An order
  output is the sender's. It is the remainder when an order input sits at
  the same script, and otherwise a new order, which needs a `user` input.

It checks every role against the transaction before it builds anything. It
then runs the verifier locally and writes the document back with input 0's
witness in place. A fill needs no key. Moving the sender's own coins into an
order does, and `--sender-privkey` signs each input whose role is `user`. The
order's own input, and the other inputs, are left as they came.

## Layout

```
programs/        the SimplicityHL covenants: user.simf, verifier.simf.in (a
                 template rendered once per transaction shape), issuer.simf,
                 and contract_guarded_order.simf.in, the verifier's recogniser
                 of the guarded order, rendered in when a policy lists it
contracts/       the guarded order's descriptor, pruned programs and vectors,
                 vendored from sequentia-contracts
src/programs.rs  compiling and parameterising them; the shape menu
src/txbuild.rs   building, signing and cosigning transfers; issuer operations
src/dmt.rs       the dmt-v1 tree behind the whitelist and blacklist proofs
src/tapscript.rs the taproot construction of C_U and C_V
src/contracts.rs the templates a policy can list, the list's commitment, and
                 the guarded order's address and spends
src/bin/         the opendamp tool
tests/           builder refusals, covenant behaviour, pruning, the cosigner,
                 the snapshot format (with openampd's own documents in
                 tests/data/), the cost profile, the contract list, and the
                 two regtest proofs
vectors/         the published CMR pinning file, and contracts.json, the same
                 vectors for a policy that lists the guarded order
gomirror/        a Go mirror of the dmt-v1 tree, for the policy server
SPEC-dmt-v1.md   the tree's specification
STATUS.md        what is consensus-enforced, proven against a node
```

## Development notes

- **A program change moves every address.** The CMRs in `vectors/addresses.json`
  are what wallets and `openampd` verify programs against, and an issued asset
  is bound to its programs for life. When changing `programs/` or
  `src/tapscript.rs`, regenerate `vectors/addresses.json` and
  `vectors/contracts.json` (`opendamp vectors --snapshot ... --out ...`), then
  update the Go mirrors in [`openamp`](https://github.com/ConcatenaLabs/openamp)
  (`openampd/internal/damp/`, `openampd/internal/elements/simplicity.go`) and
  its pinned copy of the vectors together.
- **Policies without contracts keep identical verifier addresses.** Contract
  recognisers are rendered only for listed templates, and the template list
  commits in `rules_root`'s fourth slot, which is zero when none are listed.
  Regenerating `vectors/addresses.json` from `examples/snapshot-seq0.json` must
  reproduce the file byte for byte; any difference means existing verifier
  addresses have moved.
- **Four-per-byte Simplicity budget.** The covenants require Sequentia's
  four-per-byte Simplicity execution budget
  (`SIMPLICITY_BUDGET_PER_WITNESS_BYTE` in the node's `src/script/script.h`).
  On a node without it they are unspendable by design.
- **Verifier asset confinement invariant.** `q` units of the verifier asset `V`
  must never exist outside a verifier covenant (see [`STATUS.md`](STATUS.md)
  section 2 for why no covenant of the asset can check this). A halt burns `V`
  to `OP_RETURN` and records it in `sequentia/verifier-token` (from
  [`sequentia-contracts`](https://github.com/ConcatenaLabs/sequentia-contracts)),
  the only place `V`'s reissuance token may live, which reissues `q` of `V`
  only into a recorded verifier. Never move that token into a wallet.
- **Contract template requirements.** A template joins
  `contracts::WHITELISTABLE` only if every spending path refuses a transaction
  without `q` of `V` at input 0 and the template names its owner among its
  terms, ensuring the verifier runs on every spend of the contract's coin.
  `contracts/` vendors the template's descriptor, pruned programs, and vectors
  from `sequentia-contracts`, and `tests/contracts.rs` pins the constants in
  `src/contracts.rs` to them. Templates are immutable: changing one produces a
  new template and a new entry.
- **Protocol invariants.** `dmt-v1` guards hash under domain `0x03`, never as
  key leaves; `recv_after` does not bind the sender's own change; and `pi` is a
  compile-time parameter committed in the verifier program. See
  [`STATUS.md`](STATUS.md) and [`SPEC-dmt-v1.md`](SPEC-dmt-v1.md) for details.
- **Contributing.** Pull requests target `main`. This repository is public:
  never commit issuer keys, holder keys, or request files carrying real private
  keys (`examples/` holds test material only).
