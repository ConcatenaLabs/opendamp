//! OpenDAMP CLI: derive covenant addresses, print the template registry, build
//! and finalize transfers offline, and perform issuer operations.
//!
//! Everything except broadcasting works with no node: a policy snapshot plus
//! explicit UTXO data is enough (milestone M3).
//!
//! Every command that derives from a snapshot authenticates it first:
//! `--issuer-key X` names the issuer's update key, which the snapshot must name
//! and its `issuer_sig` must verify under. `--allow-unsigned-snapshot` is the
//! explicit way to use a snapshot that nothing authenticates. `snapshot-sign`
//! takes neither: it is what makes the signature, with `--issuer-privkey`.
//!
//! An option is given once. Only `--owner` and `--recipient` repeat.
//!
//!   opendamp derive   --snapshot S [--owner X]...
//!   opendamp registry --snapshot S
//!   opendamp vectors  --snapshot S [--out FILE]
//!   opendamp transfer-build    --snapshot S --request R
//!   opendamp transfer-finalize --snapshot S --request R
//!   opendamp transfer-cosign   --snapshot S --transaction T --sender-privkey HEX \
//!                              [--recipient X]... [--out FILE]
//!   opendamp issuer-update --snapshot S --next-snapshot S' --request R \
//!                          --issuer-privkey HEX
//!   opendamp halt          --snapshot S --to-spk HEX --request R \
//!                          --issuer-privkey HEX
//!   opendamp order-address --snapshot S --owner X --terms FILE
//!   opendamp contract-verifier --snapshot S --transaction T [--sender-privkey HEX] [--out FILE]
//!   opendamp snapshot-sign --snapshot S --issuer-privkey HEX [--out FILE]

use std::collections::HashMap;
use std::str::FromStr;

use opendamp::contracts::{Contracts, OrderTerms, GUARDED_ORDER};
use opendamp::dmt;
use opendamp::elements::hashes::Hash as _;
use opendamp::elements::pset::serialize::Serialize as _;
use opendamp::elements::secp256k1_zkp::{Keypair, Secp256k1, XOnlyPublicKey};
use opendamp::elements::{AssetId, OutPoint, Script, Txid};
use opendamp::hexutil::{hex, unhex, unhex32};
use opendamp::net::Net;
use opendamp::programs::{self, AssetParams};
use opendamp::snapshot::{self, Authenticity};
use opendamp::tapscript::{
    cu_spend_info, simplicity_leaf_hash, tap_branch, tap_data_hash,
};
use opendamp::elements::{confidential, Transaction, TxOut};
use opendamp::txbuild::{
    attach_policy_verifier, budget_weight, build_transfer, complete_issuer_op,
    complete_issuer_op_recording, complete_transfer, cosign_transfer, covenant_env, reconcile_flows,
    regulated_flows, sig_all_digest, sign_user_input, AInput, AOutput, Ctx, Flow, IssuerReq, PolicySpend,
    TokenRecord, TransferReq,
};

fn main() {
    if let Err(e) = run() {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

// --------------------------------------------------------------- argument glue

struct Args {
    cmd: String,
    flags: HashMap<String, Vec<String>>,
}

fn usage() -> String {
    "usage: opendamp <derive|registry|vectors|transfer-build|transfer-finalize|\
     transfer-cosign|issuer-update|halt|order-address|contract-verifier> \
     --snapshot FILE (--issuer-key XONLY | --allow-unsigned-snapshot) [...]\n       \
     opendamp snapshot-sign --snapshot FILE --issuer-privkey HEX [--out FILE]\n       \
     opendamp outpoint-key --txid TXID --vout N"
        .to_string()
}

/// Use a snapshot that no issuer signature authenticates.
const ALLOW_UNSIGNED_SNAPSHOT: &str = "allow-unsigned-snapshot";

/// Flags that are given bare, with no value after them.
const SWITCHES: [&str; 1] = [ALLOW_UNSIGNED_SNAPSHOT];

/// Options that list: each use adds a value. Every other option names one
/// thing, and is given once.
const REPEATABLE: [&str; 2] = ["owner", "recipient"];

fn parse_args(args: impl IntoIterator<Item = String>) -> Result<Args, String> {
    let mut it = args.into_iter();
    let cmd = it.next().ok_or_else(usage)?;
    let mut flags: HashMap<String, Vec<String>> = HashMap::new();
    while let Some(a) = it.next() {
        let name = a
            .strip_prefix("--")
            .ok_or_else(|| format!("expected a --flag, got {a}"))?
            .to_string();
        // Two values for an option that names one thing are a contradiction,
        // and taking either would act on a key or a file the caller may not
        // have meant: the first `--issuer-key` of two is not the pinned one.
        if flags.contains_key(&name) && !REPEATABLE.contains(&name.as_str()) {
            return Err(format!("--{name} is given more than once"));
        }
        let values = flags.entry(name.clone()).or_default();
        if !SWITCHES.contains(&name.as_str()) {
            values.push(it.next().ok_or_else(|| format!("--{name} needs a value"))?);
        }
    }
    Ok(Args { cmd, flags })
}

impl Args {
    /// Whether a switch was given.
    fn has(&self, name: &str) -> bool {
        self.flags.contains_key(name)
    }
    fn one(&self, name: &str) -> Result<&str, String> {
        self.opt(name).ok_or_else(|| format!("missing --{name}"))
    }
    fn opt(&self, name: &str) -> Option<&str> {
        self.flags
            .get(name)
            .and_then(|v| v.first())
            .map(String::as_str)
    }
    fn many(&self, name: &str) -> Vec<&str> {
        self.flags
            .get(name)
            .map(|v| v.iter().map(String::as_str).collect())
            .unwrap_or_default()
    }
}

// ------------------------------------------------------------------- snapshot

/// A policy snapshot in the published `snapshot/v1` form (DESIGN.md section 4),
/// exactly as `openampd` publishes it and hands it out as `derive_snapshot`,
/// plus the three things a derivation needs that the snapshot does not carry:
/// the issuer's update key (a compile-time parameter of G), the network and,
/// on a regtest chain, its genesis hash.
///
/// The declared `pi` and list roots are commitments the issuer signs, so they
/// are not taken on trust and not ignored either: this tool recomputes both
/// roots and pi from the entries and refuses a snapshot whose declarations
/// disagree with what its entries hash to. A hand-written snapshot may leave
/// them out.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Snapshot {
    #[serde(default)]
    v: Option<u32>,
    /// The `pi` of the policy version this one follows, `null` at seq 0.
    /// Nothing is derived from it; `issuer-update` holds the next snapshot's
    /// to the `pi` of the one it updates.
    #[serde(default)]
    prev_pi: Option<String>,
    /// The declared policy commitment, checked against the recomputed one.
    #[serde(default)]
    pi: Option<String>,
    /// The issuer's signature over the canonical snapshot. Named here so the
    /// published document reads as it is; it is checked on the document itself,
    /// before any of this is interpreted (`SnapshotTrust::admit`).
    #[serde(default, rename = "issuer_sig")]
    _issuer_sig: Option<String>,
    asset: String,
    verifier_asset: String,
    q: u64,
    #[serde(default = "default_tree")]
    tree: String,
    issuer_update_key: String,
    #[serde(default)]
    seq: u64,
    predicates: Predicates,
    #[serde(default = "default_network")]
    network: String,
    #[serde(default)]
    genesis: Option<String>,
}

fn default_tree() -> String {
    "dmt-v1".to_string()
}

/// A compatibility default, and the only network this tool ever supplies: a
/// document with no `network` member has always been read as the testnet's,
/// and goes on deriving the addresses it did. Another chain's document does
/// not become a testnet one by losing the member while its `genesis` is still
/// there: the testnet refuses any genesis but its own.
fn default_network() -> String {
    "testnet".to_string()
}

/// `deny_unknown_fields` throughout is deliberate. A snapshot must never be able
/// to state a rule this build does not enforce: silently ignoring an unknown
/// predicate would let an issuer publish a policy that does not bind and believe
/// it does. Unrecognised fields are a hard error, not a warning.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Predicates {
    whitelist: Whitelist,
    #[serde(default)]
    blacklist: Option<Blacklist>,
    /// Maximum total payable to owners other than the sender in one transfer.
    /// Enforced by P(pi); `null` means no limit.
    #[serde(default)]
    limit: Option<u64>,
    /// The design document's class-keyed height windows. No program reads
    /// them (height bounds live in the whitelist entries), so an empty or null
    /// list is accepted and any rule in it is refused.
    #[serde(default)]
    windows: Option<Vec<serde_json::Value>>,
    /// The contract templates the asset may enter, by template hash, in
    /// ascending order with no repeat. Each must be one this build can
    /// recognise (`contracts::WHITELISTABLE`); a policy naming any other is
    /// refused rather than published with a list its verifier would not honour.
    #[serde(default)]
    contracts: Option<Vec<String>>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Whitelist {
    /// The declared dmt-v1 root, checked against the entries.
    #[serde(default)]
    root: Option<String>,
    entries: Vec<WhitelistEntry>,
    /// A list published by reference only. Refused: the root must be
    /// recomputable from inline entries.
    #[serde(default)]
    url: Option<String>,
}

/// A whitelist entry: a bare key string for an unrestricted holder, or an object
/// carrying the holder's height windows.
enum WhitelistEntry {
    Bare(String),
    Windowed(WindowedEntry),
}

/// The object form of a whitelist entry. It states a key and two heights, and
/// nothing else: a bound this build does not know (`send_until`, say) is a rule
/// the covenant would not enforce, refused like an unknown predicate and for
/// the same reason. The published form states both heights; one left out of a
/// hand-written entry is 0, no bound.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct WindowedEntry {
    key: String,
    /// Lockup: the holder cannot SPEND until this height is proven.
    #[serde(default)]
    send_after: u32,
    /// Receive window (Reg S): the holder cannot RECEIVE until this height.
    #[serde(default)]
    recv_after: u32,
}

/// Each form is read as itself, so an object that is not an entry is refused
/// for what is wrong with it (the member it should not have) and not for
/// matching neither form.
impl<'de> serde::Deserialize<'de> for WhitelistEntry {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::Error as _;
        match serde_json::Value::deserialize(deserializer)? {
            serde_json::Value::String(key) => Ok(WhitelistEntry::Bare(key)),
            object @ serde_json::Value::Object(_) => serde_json::from_value(object)
                .map(WhitelistEntry::Windowed)
                .map_err(|e| D::Error::custom(format!("a whitelist entry: {e}"))),
            other => Err(D::Error::custom(format!(
                "a whitelist entry is a key, or an object {{key, send_after, recv_after}}; got {other}"
            ))),
        }
    }
}

impl WhitelistEntry {
    fn key_str(&self) -> &str {
        match self {
            WhitelistEntry::Bare(k) => k,
            WhitelistEntry::Windowed(e) => &e.key,
        }
    }

    fn to_entry(&self) -> Result<dmt::Entry, String> {
        let key = xonly(self.key_str())?.serialize();
        Ok(match self {
            WhitelistEntry::Bare(_) => dmt::Entry::unrestricted(key),
            WhitelistEntry::Windowed(e) => dmt::Entry {
                key,
                send_after: e.send_after,
                recv_after: e.recv_after,
            },
        })
    }
}

/// Blacklisted outpoints. Each entry is an outpoint's policy key,
/// `SHA256(txid || BE32(vout))` with the txid in internal byte order, as hex:
/// the form the covenant commits to and openampd publishes.
/// `opendamp outpoint-key --txid T --vout N` prints the key of an outpoint.
#[derive(serde::Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct Blacklist {
    /// The declared dmt-v1 interval root, checked against the entries.
    #[serde(default)]
    root: Option<String>,
    #[serde(default)]
    entries: Vec<serde_json::Value>,
    /// A list published by reference only. Refused, as for the whitelist.
    #[serde(default)]
    url: Option<String>,
}

impl Blacklist {
    fn policy_keys(&self) -> Result<Vec<[u8; 32]>, String> {
        let mut out = Vec::new();
        for (i, e) in self.entries.iter().enumerate() {
            let shape = "an entry is an outpoint's policy key, 32-byte hex";
            let key = match e {
                serde_json::Value::String(k) => {
                    unhex32(k).map_err(|err| format!("predicates.blacklist.entries[{i}]: {shape}: {err}"))?
                }
                serde_json::Value::Object(o) if o.contains_key("txid") => {
                    return Err(format!(
                        "predicates.blacklist.entries[{i}]: {shape}, not an outpoint; \
                         `opendamp outpoint-key --txid {} --vout {}` prints it",
                        o["txid"].as_str().unwrap_or("TXID"),
                        o.get("vout").map(|v| v.to_string()).unwrap_or_else(|| "N".into())
                    ))
                }
                other => return Err(format!("predicates.blacklist.entries[{i}]: {shape}, got {other}")),
            };
            out.push(key);
        }
        out.sort_unstable();
        out.dedup();
        Ok(out)
    }
}

/// A declared commitment must equal the recomputed one.
fn check_declared(what: &str, declared: &Option<String>, computed: &[u8; 32]) -> Result<(), String> {
    match declared {
        Some(d) if !d.trim().eq_ignore_ascii_case(&hex(computed)) => Err(format!(
            "the snapshot declares {what} {d}, but its entries give {}: it is not the policy it claims to be",
            hex(computed)
        )),
        _ => Ok(()),
    }
}

fn xonly(s: &str) -> Result<XOnlyPublicKey, String> {
    XOnlyPublicKey::from_str(s.trim()).map_err(|e| format!("bad x-only key {s}: {e}"))
}

fn asset(s: &str) -> Result<AssetId, String> {
    AssetId::from_str(s.trim()).map_err(|e| format!("bad asset id {s}: {e}"))
}

/// The x-only public key a private key controls.
fn public_key(privkey: &[u8; 32]) -> Result<XOnlyPublicKey, String> {
    let secp = Secp256k1::new();
    Keypair::from_seckey_slice(&secp, privkey)
        .map(|pair| pair.x_only_public_key().0)
        .map_err(|e| format!("bad private key: {e}"))
}

/// What a command requires of a snapshot before it derives anything from it.
///
/// A snapshot decides every address and every witness, so one that is not the
/// issuer's is not a wrong answer but somebody else's covenant. The pinned key
/// is what ties a document to an issuer: it comes from the command line, not
/// from the document, so a document rewritten with another key and re-signed
/// with it does not pass. Without a pinned key nothing can be authenticated,
/// and the command says so and stops unless it is told to go on regardless.
struct SnapshotTrust {
    /// `--issuer-key`: the issuer's update key, as the caller knows it.
    issuer_key: Option<XOnlyPublicKey>,
    /// `--allow-unsigned-snapshot`.
    allow_unsigned: bool,
}

impl SnapshotTrust {
    fn from_args(args: &Args) -> Result<Self, String> {
        Ok(SnapshotTrust {
            issuer_key: args
                .opt("issuer-key")
                .map(|k| xonly(k).map_err(|e| format!("--issuer-key: {e}")))
                .transpose()?,
            allow_unsigned: args.has(ALLOW_UNSIGNED_SNAPSHOT),
        })
    }

    /// Check `doc`'s signature and decide whether what it establishes is
    /// enough. A signature that is present and does not verify, and a document
    /// naming another key than the pinned one, are refused whatever was
    /// allowed: `--allow-unsigned-snapshot` waives the proof, never a disproof.
    fn admit(&self, path: &str, doc: &serde_json::Value) -> Result<(), String> {
        let found = snapshot::authenticate(doc, self.issuer_key.as_ref())
            .map_err(|e| format!("{path}: {e}"))?;
        let unproven = match found {
            Authenticity::Pinned => return Ok(()),
            Authenticity::Unsigned => "it carries no issuer_sig, so nothing shows the issuer \
                                       published this policy"
                .to_string(),
            Authenticity::SelfSigned(key) => format!(
                "its issuer_sig verifies under {key}, the issuer_update_key the document itself \
                 names, and whoever wrote the document chose both"
            ),
        };
        if self.allow_unsigned {
            eprintln!("warning: {path} is used unauthenticated (--{ALLOW_UNSIGNED_SNAPSHOT}): {unproven}");
            return Ok(());
        }
        Err(format!(
            "{path}: the snapshot is not authenticated: {unproven}. Pass --issuer-key <the issuer's \
             update key, from the asset's registry contract> with a snapshot the issuer signed, or \
             --{ALLOW_UNSIGNED_SNAPSHOT} to use this one as it stands (an issuer's own draft, or a \
             genesis snapshot published unsigned, checked against the verifier output on chain)"
        ))
    }
}

fn read_document(path: &str) -> Result<serde_json::Value, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("reading {path}: {e}"))?;
    serde_json::from_str(&text).map_err(|e| format!("{path}: {e}"))
}

/// Read a snapshot, authenticate it, and derive its policy context.
fn load_snapshot(path: &str, trust: &SnapshotTrust) -> Result<(Snapshot, Ctx), String> {
    let doc = read_document(path)?;
    trust.admit(path, &doc)?;
    interpret_snapshot(path, &doc)
}

/// The policy a snapshot document states, with every declaration in it checked
/// against what its entries hash to. The document is the one that was
/// authenticated, not a second reading of the file, so what is derived here is
/// what the signature covered. Authentication itself is the caller's
/// (`load_snapshot`); only signing a snapshot has reason to skip it.
fn interpret_snapshot(path: &str, doc: &serde_json::Value) -> Result<(Snapshot, Ctx), String> {
    let snap: Snapshot = serde_json::from_value(doc.clone()).map_err(|e| format!("{path}: {e}"))?;
    if let Some(v) = snap.v {
        if v != 1 {
            return Err(format!("{path}: snapshot version {v}; this build reads snapshot/v1"));
        }
    }
    let p = &snap.predicates;
    if p.whitelist.url.is_some() || p.blacklist.as_ref().is_some_and(|b| b.url.is_some()) {
        return Err(format!(
            "{path}: a list published by url is not read; a snapshot carries its entries inline, so its roots can be recomputed"
        ));
    }
    if p.windows.as_ref().is_some_and(|w| !w.is_empty()) {
        return Err(format!(
            "{path}: predicates.windows states rules no program enforces; height bounds go in the whitelist entries (send_after, recv_after)"
        ));
    }
    if snap.tree != "dmt-v1" {
        return Err(format!(
            "unsupported tree {:?}; this build implements dmt-v1 only",
            snap.tree
        ));
    }
    let net = Net::parse(&snap.network, snap.genesis.as_deref()).map_err(|e| format!("{path}: {e}"))?;
    let params = AssetParams {
        asset_a: asset(&snap.asset)?,
        asset_v: asset(&snap.verifier_asset)?,
        q: snap.q,
    };
    let issuer = xonly(&snap.issuer_update_key)?;
    let wl: Vec<dmt::Entry> = snap
        .predicates
        .whitelist
        .entries
        .iter()
        .map(|e| e.to_entry())
        .collect::<Result<_, _>>()?;
    let bl = match &snap.predicates.blacklist {
        Some(b) => b.policy_keys()?,
        None => Vec::new(),
    };
    let limit = snap.predicates.limit.unwrap_or(opendamp::programs::NO_LIMIT);
    if limit == 0 {
        return Err(
            "a transfer limit of 0 would forbid every payment; omit `limit` for no limit"
                .into(),
        );
    }
    let mut hashes = Vec::new();
    for (i, h) in p.contracts.iter().flatten().enumerate() {
        let h = unhex32(h).map_err(|e| format!("{path}: predicates.contracts[{i}]: {e}"))?;
        if hashes.last().is_some_and(|prev: &[u8; 32]| *prev >= h) {
            return Err(format!(
                "{path}: predicates.contracts must be in ascending order with no repeat, so that a list has one encoding"
            ));
        }
        hashes.push(h);
    }
    let contracts = Contracts::from_hashes(&hashes).map_err(|e| format!("{path}: {e}"))?;
    let ctx = Ctx::with_policy_and_contracts(net, params, issuer, wl, &bl, limit, snap.seq, contracts)?;
    check_declared("a whitelist root", &snap.predicates.whitelist.root, &ctx.wl_tree.root())?;
    if let Some(b) = &snap.predicates.blacklist {
        check_declared("a blacklist root", &b.root, &ctx.bl_tree.root())?;
    }
    check_declared("pi", &snap.pi, &ctx.pi)?;
    Ok((snap, ctx))
}

/// pi for this snapshot, as the covenant commits to it.
///
/// `Ctx` derives it from the same roots, limit and sequence number and passes
/// it into every verifier leaf as a compile-time parameter, so this is a read
/// rather than a recomputation: if the snapshot and the covenant disagreed
/// about pi, the address would already be a different address.
fn pi_of(snap: &Snapshot, ctx: &Ctx) -> [u8; 32] {
    debug_assert_eq!(snap.seq, ctx.seq);
    ctx.pi
}

/// The contract templates a policy lists, each by its hash, name and root.
fn contract_docs(ctx: &Ctx) -> serde_json::Value {
    serde_json::Value::Array(
        ctx.contracts
            .templates()
            .iter()
            .map(|t| {
                serde_json::json!({
                    "template_hash": hex(&t.template_hash), "name": t.name, "cmr": hex(&t.cmr),
                })
            })
            .collect(),
    )
}

/// One document per verifier leaf: the menu, with each shape's CMR, tapleaf
/// hash and control block. A wallet picks the narrowest shape that fits its
/// transaction; every shape commits to the same policy, so they all live in one
/// C_V(pi) address.
fn verifier_leaf_docs(ctx: &Ctx) -> Result<serde_json::Value, String> {
    let vs = ctx.verifier_spend();
    let mut out = Vec::new();
    for shape in programs::SHAPES {
        let cmr = ctx.p_cmr(shape)?;
        out.push(serde_json::json!({
            "shape": shape.name(),
            "max_inputs": shape.max_inputs(),
            "max_outputs": shape.max_outputs(),
            "max_regulated_inputs": shape.max_regulated_inputs(),
            "canonical": shape == programs::CANONICAL,
            "cmr": cmr.to_string(),
            "tapleaf": hex(&simplicity_leaf_hash(cmr).to_byte_array()),
            "control_block": hex(&vs.control_for(shape)?.serialize()),
            "source": "programs/verifier.simf.in",
        }));
    }
    Ok(serde_json::Value::Array(out))
}

// ------------------------------------------------------------- transfer request

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RequestFile {
    sender: String,
    #[serde(default)]
    sender_privkey: Option<String>,
    #[serde(default)]
    sender_utxos: Vec<UtxoRef>,
    #[serde(default)]
    recipient: Option<String>,
    #[serde(default)]
    amount: u64,
    /// nLockTime the transfer commits to, which is how a height window is
    /// satisfied. Omit for 0 (no height claimed).
    #[serde(default)]
    locktime: u32,
    verifier_outpoint: OutPointRef,
    fee: FeeRef,
    /// An issuer request only: the verifier asset's token covenant, spent
    /// beside the operation so that it records the verifier at input 0.
    #[serde(default)]
    verifier_token: Option<TokenRef>,
}

/// The token covenant's coin (`sequentia/verifier-token`).
#[derive(serde::Deserialize)]
struct TokenRef {
    txid: String,
    vout: u32,
    /// V's reissuance token, display hex.
    asset: String,
    value: u64,
    /// The coin's scriptPubKey.
    script_pubkey: String,
    /// The scriptPubKey of the verifier the coin records now.
    recorded: String,
    /// The covenant recording this operation's verifier, from
    /// `token-covenants verifier-token address --verifier <C_V scriptPubKey>`.
    successor_spk: String,
}

#[derive(serde::Deserialize)]
struct UtxoRef {
    txid: String,
    vout: u32,
    value: u64,
}

#[derive(serde::Deserialize)]
struct OutPointRef {
    txid: String,
    vout: u32,
}

#[derive(serde::Deserialize)]
struct FeeRef {
    txid: String,
    vout: u32,
    asset: String,
    value: u64,
    key: String,
    #[serde(default)]
    privkey: Option<String>,
    amount: u64,
    change_spk: String,
}

fn outpoint(txid: &str, vout: u32) -> Result<OutPoint, String> {
    Ok(OutPoint::new(
        Txid::from_str(txid.trim()).map_err(|e| format!("bad txid {txid}: {e}"))?,
        vout,
    ))
}

fn load_request(path: &str) -> Result<RequestFile, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("reading {path}: {e}"))?;
    serde_json::from_str(&text).map_err(|e| format!("{path}: {e}"))
}

fn to_transfer_req(r: &RequestFile) -> Result<TransferReq, String> {
    let recipient = r
        .recipient
        .as_deref()
        .ok_or("request needs a recipient for a transfer")?;
    let mut utxos = Vec::new();
    for u in &r.sender_utxos {
        utxos.push((outpoint(&u.txid, u.vout)?, u.value));
    }
    Ok(TransferReq {
        sender: xonly(&r.sender)?,
        sender_utxos: utxos,
        recipient: xonly(recipient)?,
        amount: r.amount,
        verifier_outpoint: outpoint(&r.verifier_outpoint.txid, r.verifier_outpoint.vout)?,
        fee_utxo: (
            outpoint(&r.fee.txid, r.fee.vout)?,
            asset(&r.fee.asset)?,
            r.fee.value,
        ),
        fee_key: xonly(&r.fee.key)?,
        fee_amount: r.fee.amount,
        fee_change_spk: Script::from(unhex(&r.fee.change_spk)?),
        locktime: r.locktime,
        recipient_spk_override: None,
    })
}

// ------------------------------------------------------------------- commands

fn run() -> Result<(), String> {
    let args = parse_args(std::env::args().skip(1))?;
    match args.cmd.as_str() {
        "derive" => cmd_derive(&args),
        "registry" => cmd_registry(&args),
        "vectors" => cmd_vectors(&args),
        "transfer-build" => cmd_transfer_build(&args),
        "transfer-finalize" => cmd_transfer_finalize(&args),
        "transfer-cosign" => cmd_transfer_cosign(&args),
        "issuer-update" => cmd_issuer(&args, false),
        "halt" => cmd_issuer(&args, true),
        "outpoint-key" => cmd_outpoint_key(&args),
        "order-address" => cmd_order_address(&args),
        "contract-verifier" => cmd_contract_verifier(&args),
        "snapshot-sign" => cmd_snapshot_sign(&args),
        other => Err(format!("unknown command {other}\n{}", usage())),
    }
}

fn owner_list<'a>(args: &'a Args, snap: &'a Snapshot) -> Vec<&'a str> {
    let owners = args.many("owner");
    if owners.is_empty() {
        snap.predicates
            .whitelist
            .entries
            .iter()
            .map(WhitelistEntry::key_str)
            .collect()
    } else {
        owners
    }
}

/// The policy key of an outpoint, the form a snapshot's blacklist lists it in.
fn cmd_outpoint_key(args: &Args) -> Result<(), String> {
    let vout: u32 = args
        .one("vout")?
        .parse()
        .map_err(|e| format!("--vout: {e}"))?;
    let op = outpoint(args.one("txid")?, vout)?;
    println!("{}", hex(&opendamp::txbuild::outpoint_policy_key(&op)));
    Ok(())
}

fn cmd_derive(args: &Args) -> Result<(), String> {
    let (snap, ctx) = load_snapshot(args.one("snapshot")?, &SnapshotTrust::from_args(args)?)?;
    println!("network        {}", snap.network);
    println!("asset A        {}", ctx.params.asset_a);
    println!("verifier V     {}", ctx.params.asset_v);
    println!("q              {}", ctx.params.q);
    println!("policy seq     {}", snap.seq);
    println!("whitelist root {}", hex(&ctx.wl_tree.root()));
    println!("blacklist root {}", hex(&ctx.bl_tree.root()));
    println!(
        "transfer limit {}",
        if ctx.limit == opendamp::programs::NO_LIMIT {
            "none".to_string()
        } else {
            ctx.limit.to_string()
        }
    );
    if ctx.contracts.is_empty() {
        println!("contracts      none");
    }
    for t in ctx.contracts.templates() {
        println!("contracts      {} {} (root {})", t.name, hex(&t.template_hash), hex(&t.cmr));
    }
    println!("pi             {}", hex(&pi_of(&snap, &ctx)));
    println!("U   CMR        {}", ctx.u_cmr());
    for shape in programs::SHAPES {
        println!("P   CMR {:>5}  {}", shape.name(), ctx.p_cmr(shape)?);
    }
    println!("G   CMR        {}", ctx.g_cmr());
    let cv = ctx.cv_info();
    println!("C_V(pi) spk    {}", hex(cv.script_pubkey.as_bytes()));
    println!("C_V(pi)        {}", cv.address(ctx.net.address_params));
    for o in owner_list(args, &snap) {
        let key = xonly(o)?;
        let cu = ctx.cu_info(&key);
        let e = ctx.wl_tree.entry_of(&key.serialize());
        let windows = match e {
            Some(e) if e.send_after != 0 || e.recv_after != 0 => {
                format!(" [send_after {} recv_after {}]", e.send_after, e.recv_after)
            }
            _ => String::new(),
        };
        println!(
            "C_U({o}) {} (spk {}){windows}",
            cu.address(ctx.net.address_params),
            hex(cu.script_pubkey.as_bytes())
        );
    }
    Ok(())
}

fn cmd_registry(args: &Args) -> Result<(), String> {
    let (snap, ctx) = load_snapshot(args.one("snapshot")?, &SnapshotTrust::from_args(args)?)?;
    // Wallets and the registrar verify CMRs against this pinning, never against
    // a locally compiled artifact (design doc section 8).
    let doc = serde_json::json!({
        "v": 1,
        "tree": "dmt-v1",
        "asset": ctx.params.asset_a.to_string(),
        "verifier_asset": ctx.params.asset_v.to_string(),
        "verifier_amount": ctx.params.q,
        "policy": {
            "seq": snap.seq,
            "pi": hex(&pi_of(&snap, &ctx)),
            "whitelist_root": hex(&ctx.wl_tree.root()),
            "blacklist_root": hex(&ctx.bl_tree.root()),
            "blacklisted_outpoints": ctx.bl_tree.keys.len(),
            "transfer_limit": ctx.limit,
            "contracts": contract_docs(&ctx),
        },
        "programs": {
            format!("opendamp/user/v1/{}", ctx.params.asset_a): {
                "cmr": ctx.u_cmr().to_string(),
                "tapleaf": hex(&simplicity_leaf_hash(ctx.u_cmr()).to_byte_array()),
                "source": "programs/user.simf",
            },
            format!("opendamp/verifier/v1/{}/seq{}", ctx.params.asset_a, snap.seq):
                verifier_leaf_docs(&ctx)?,
            format!("opendamp/issuer/v1/{}", ctx.issuer_key): {
                "cmr": ctx.g_cmr().to_string(),
                "tapleaf": hex(&simplicity_leaf_hash(ctx.g_cmr()).to_byte_array()),
                "source": "programs/issuer.simf",
            },
        },
        "verifier_spk": hex(ctx.cv_info().script_pubkey.as_bytes()),
    });
    println!(
        "{}",
        serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())?
    );
    Ok(())
}

/// Golden derivation vectors, so an independent implementation (the Go policy
/// server) can check its taproot construction byte for byte.
fn cmd_vectors(args: &Args) -> Result<(), String> {
    let (snap, ctx) = load_snapshot(args.one("snapshot")?, &SnapshotTrust::from_args(args)?)?;
    // Address encoding does not depend on the chain's genesis, so both chains'
    // addresses are emitted whatever the snapshot selects.
    let testnet_params = Net::testnet().address_params;
    let regtest_params: &'static opendamp::elements::AddressParams =
        &opendamp::net::ELEMENTS_REGTEST_ADDRESS_PARAMS;
    let u_leaf = simplicity_leaf_hash(ctx.u_cmr()).to_byte_array();
    let canonical_p_cmr = ctx.p_cmr(programs::CANONICAL)?;
    let p_leaf = simplicity_leaf_hash(canonical_p_cmr).to_byte_array();
    let g_leaf = simplicity_leaf_hash(ctx.g_cmr()).to_byte_array();

    let mut owners = Vec::new();
    for o in owner_list(args, &snap) {
        let key = xonly(o)?;
        let data = tap_data_hash(&key.serialize()).to_byte_array();
        let root = tap_branch(u_leaf, data);
        let (cu, cb) = cu_spend_info(ctx.u_cmr(), &key);
        owners.push(serde_json::json!({
            "owner_xonly": o,
            "tapdata_hash": hex(&data),
            "user_tapleaf_hash": hex(&u_leaf),
            "merkle_root": hex(&root.to_byte_array()),
            "output_key": hex(&cu.output_key.serialize()),
            "output_key_parity_odd": format!("{:?}", cu.output_parity) == "Odd",
            "script_pubkey": hex(cu.script_pubkey.as_bytes()),
            "control_block": hex(&cb.serialize()),
            "address_testnet": cu.address(testnet_params).to_string(),
            "address_regtest": cu.address(regtest_params).to_string(),
            "dmt_whitelist_index": ctx.wl_tree.slot_of(&key.serialize()),
            "send_after": ctx.wl_tree.entry_of(&key.serialize()).map(|e| e.send_after),
            "recv_after": ctx.wl_tree.entry_of(&key.serialize()).map(|e| e.recv_after),
        }));
    }

    let vs = ctx.verifier_spend();
    let cv = ctx.cv_info();
    let p_cb = vs.control_for(programs::CANONICAL)?.clone();
    let g_cb = vs.issuer_control.clone();
    let doc = serde_json::json!({
        "v": 1,
        "note": "OpenDAMP taproot derivation golden vectors. TapLeaf/elements, \
                 TapBranch/elements and TapTweak/elements are BIP341-style tagged hashes \
                 (SHA256(SHA256(tag)||SHA256(tag)||msg)) with the /elements suffix; TapData \
                 is the bare string \"TapData\", tagged the same way. A Simplicity leaf \
                 hashes as H_TapLeaf(0xbe || compact_size(32) || CMR). TapBranch sorts its \
                 two children lexicographically; TapData sorts nothing. All hex is in \
                 internal byte order except asset ids and CMRs, which print reversed, as \
                 txids do.",
        "nums_internal_key": opendamp::net::NUMS_HEX,
        "simplicity_leaf_version": 0xbe,
        "asset": ctx.params.asset_a.to_string(),
        "asset_internal_bytes": hex(&programs::asset_internal_bytes(&ctx.params.asset_a)),
        "verifier_asset": ctx.params.asset_v.to_string(),
        "verifier_asset_internal_bytes": hex(&programs::asset_internal_bytes(&ctx.params.asset_v)),
        "verifier_amount": ctx.params.q,
        "issuer_key": ctx.issuer_key.to_string(),
        "policy": {
            "seq": snap.seq,
            "whitelist_entries": ctx.wl_tree.entries.iter().map(|e| serde_json::json!({
                "key": hex(&e.key), "send_after": e.send_after, "recv_after": e.recv_after,
            })).collect::<Vec<_>>(),
            "whitelist_root": hex(&ctx.wl_tree.root()),
            "blacklist_root": hex(&ctx.bl_tree.root()),
            "blacklisted_outpoint_keys": ctx.bl_tree.keys.iter()
                .map(|k| hex(k)).collect::<Vec<_>>(),
            "transfer_limit": ctx.limit,
            "pi": hex(&pi_of(&snap, &ctx)),
        },
        "programs": {
            "u_cmr": ctx.u_cmr().to_string(),
            "u_tapleaf_hash": hex(&u_leaf),
            "p_cmr_canonical": canonical_p_cmr.to_string(),
            "p_tapleaf_hash_canonical": hex(&p_leaf),
            "g_cmr": ctx.g_cmr().to_string(),
            "g_tapleaf_hash": hex(&g_leaf),
            "verifier_shapes": verifier_leaf_docs(&ctx)?,
        },
        "user_covenants": owners,
        "verifier_covenant": {
            "merkle_root": hex(&cv.merkle_root.to_byte_array()),
            "output_key": hex(&cv.output_key.serialize()),
            "output_key_parity_odd": format!("{:?}", cv.output_parity) == "Odd",
            "script_pubkey": hex(cv.script_pubkey.as_bytes()),
            "control_block_primary": hex(&p_cb.serialize()),
            "control_block_issuer": hex(&g_cb.serialize()),
            "address_testnet": cv.address(testnet_params).to_string(),
            "address_regtest": cv.address(regtest_params).to_string(),
        },
        "dmt_v1": {
            "depth": dmt::DEPTH,
            "guard_lo": hex(&dmt::GUARD_LO),
            "guard_hi": hex(&dmt::GUARD_HI),
            "leaf_of_guard_lo": hex(&dmt::leaf_hash(&dmt::Entry::unrestricted(dmt::GUARD_LO))),
            "leaf_of_guard_hi": hex(&dmt::leaf_hash(&dmt::Entry::unrestricted(dmt::GUARD_HI))),
            "empty_root": hex(&dmt::Tree::new(vec![])?.root()),
            "interval_leaf_of_guards": hex(&dmt::interval_leaf_hash(&dmt::GUARD_LO, &dmt::GUARD_HI)),
            "interval_pad_leaf": hex(&dmt::interval_leaf_hash(&dmt::GUARD_HI, &dmt::GUARD_HI)),
            "empty_blacklist_root": hex(&dmt::IntervalTree::new(vec![])?.root()),
        },
    });
    // A policy that lists contract templates carries the list and its
    // commitment; one that lists none has neither key, so its vectors read as
    // they always have.
    let mut doc = doc;
    if !ctx.contracts.is_empty() {
        doc["policy"]["contracts"] = contract_docs(&ctx);
        doc["policy"]["contracts_commitment"] = hex(&ctx.contracts.commitment()).into();
    }
    let text = serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())?;
    match args.opt("out") {
        Some(path) => {
            std::fs::write(path, format!("{text}\n"))
                .map_err(|e| format!("writing {path}: {e}"))?;
            eprintln!("wrote {path}");
        }
        None => println!("{text}"),
    }
    Ok(())
}

fn cmd_transfer_build(args: &Args) -> Result<(), String> {
    let (_, ctx) = load_snapshot(args.one("snapshot")?, &SnapshotTrust::from_args(args)?)?;
    let req_file = load_request(args.one("request")?)?;
    let req = to_transfer_req(&req_file)?;
    let built = build_transfer(&ctx, &req)?;

    // The digest each user input's owner must sign (BIP340 over sig_all_hash).
    let (_, u_cb) = cu_spend_info(ctx.u_cmr(), &req.sender);
    let mut sighashes = Vec::new();
    for idx in &built.user_inputs {
        let env = covenant_env(
            &ctx.net,
            &built.tx,
            &built.prevouts,
            *idx,
            ctx.u_cmr(),
            u_cb.clone(),
        );
        sighashes.push(serde_json::json!({
            "input": idx,
            "sig_all_hash": hex(&sig_all_digest(&env)),
        }));
    }
    // Membership proofs are resolved here too, so a missing snapshot entry is a
    // build-time error rather than a mystery at broadcast.
    let slots = opendamp::txbuild::verifier_slots(&ctx, &built)?;
    let describe = |slots: &[opendamp::programs::SlotWitness], kind: &str| {
        slots
            .iter()
            .enumerate()
            .filter_map(|(i, s)| {
                s.as_ref().map(|(key, proof)| {
                    serde_json::json!({
                        kind: i + 1,
                        "key": hex(&key.serialize()),
                        "dmt_index": proof.path.index,
                        "send_after": proof.entry.send_after,
                        "recv_after": proof.entry.recv_after,
                    })
                })
            })
            .collect::<Vec<_>>()
    };
    let output_proofs = describe(&slots.outputs, "output");
    let input_proofs: Vec<serde_json::Value> = slots
        .inputs
        .iter()
        .enumerate()
        .filter_map(|(i, s)| {
            s.as_ref().map(|interval| {
                serde_json::json!({
                    "input": i + 1,
                    "blacklist_interval": {
                        "lo": hex(&interval.lo),
                        "hi": hex(&interval.hi),
                        "dmt_index": interval.path.index,
                    },
                })
            })
        })
        .collect();
    // The sender is proven once for the whole transfer rather than once per
    // regulated input: every one of them is required to be C_U(sender), so the
    // membership fold and the lockup bound are the same fact each time.
    let sender_w = opendamp::txbuild::sender_witness(&ctx, &req.sender)?;
    let sender_proof = serde_json::json!({
        "key": hex(&sender_w.key.serialize()),
        "dmt_index": sender_w.proof.path.index,
        "send_after": sender_w.proof.entry.send_after,
        "recv_after": sender_w.proof.entry.recv_after,
    });

    let doc = serde_json::json!({
        "unsigned_tx": hex(&built.tx.serialize()),
        // The outputs the inputs spend, in input order: what any signer that
        // did not build this transaction needs alongside it.
        "prevouts": built.prevouts.iter().map(prevout_doc).collect::<Vec<_>>(),
        "a_outputs": built.a_outputs.iter()
            .map(|(i, k)| serde_json::json!({"output": i, "owner": hex(&k.serialize())}))
            .collect::<Vec<_>>(),
        "user_inputs": sighashes,
        "verifier_shape": built.shape.name(),
        "whitelist_proofs": {
            "sender": sender_proof,
            "recipients": output_proofs,
            "blacklist_non_membership": input_proofs,
        },
        "fee_input": built.fee_input,
    });
    println!(
        "{}",
        serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())?
    );
    Ok(())
}

fn cmd_transfer_finalize(args: &Args) -> Result<(), String> {
    let (_, ctx) = load_snapshot(args.one("snapshot")?, &SnapshotTrust::from_args(args)?)?;
    let req_file = load_request(args.one("request")?)?;
    let req = to_transfer_req(&req_file)?;

    let sender_sk = req_file.sender_privkey.as_deref().ok_or(
        "the CLI finalizes with request.sender_privkey; externally produced \
         signatures go through the library API (txbuild::attach_simplicity)",
    )?;
    let fee_sk = req_file
        .fee
        .privkey
        .as_deref()
        .ok_or("request.fee.privkey is required to sign the fee input")?;

    let (tx, report) =
        complete_transfer(&ctx, &req, &unhex32(sender_sk)?, &unhex32(fee_sk)?, true)?;
    eprintln!(
        "verifier input: leaf {}, witness {} B, cost {} milli-WU = {} WU, \
         budget {} WU, headroom {} WU",
        report.shape.name(),
        report.verifier_witness,
        report.verifier_cost,
        report.verifier_weight(),
        report.verifier_budget(),
        report.verifier_budget() as i64 - report.verifier_weight() as i64,
    );
    eprintln!("user inputs: {:?} B", report.user_witnesses);
    println!("{}", hex(&tx.serialize()));
    Ok(())
}

/// A transaction somebody else laid out, with the outputs its inputs spend.
/// Whatever else the composer put in the document comes back with it, so a
/// tool that wrote its own bookkeeping beside `tx` finds it there afterwards.
#[derive(serde::Deserialize, serde::Serialize)]
struct ForeignTx {
    tx: String,
    prevouts: Vec<PrevoutRef>,
    #[serde(flatten)]
    rest: serde_json::Map<String, serde_json::Value>,
}

#[derive(serde::Deserialize, serde::Serialize)]
struct PrevoutRef {
    asset: String,
    value: u64,
    script_pubkey: String,
}

fn prevout_doc(o: &TxOut) -> serde_json::Value {
    serde_json::json!({
        "asset": o.asset.explicit().map(|a| a.to_string()).unwrap_or_default(),
        "value": o.value.explicit().unwrap_or(0),
        "script_pubkey": hex(o.script_pubkey.as_bytes()),
    })
}

fn cmd_transfer_cosign(args: &Args) -> Result<(), String> {
    let (snap, ctx) = load_snapshot(args.one("snapshot")?, &SnapshotTrust::from_args(args)?)?;
    let path = args.one("transaction")?;
    let text = std::fs::read_to_string(path).map_err(|e| format!("reading {path}: {e}"))?;
    let mut doc: ForeignTx = serde_json::from_str(&text).map_err(|e| {
        format!("{path}: {e}; expected {{\"tx\": <hex>, \"prevouts\": [{{asset, value, script_pubkey}}...]}}")
    })?;
    let tx: Transaction = opendamp::elements::encode::deserialize(&unhex(&doc.tx)?)
        .map_err(|e| format!("{path}: tx is not a transaction: {e}"))?;
    let mut prevouts = Vec::with_capacity(doc.prevouts.len());
    for (i, p) in doc.prevouts.iter().enumerate() {
        prevouts.push(TxOut {
            asset: confidential::Asset::Explicit(
                asset(&p.asset).map_err(|e| format!("prevout {i}: {e}"))?,
            ),
            value: confidential::Value::Explicit(p.value),
            nonce: confidential::Nonce::Null,
            script_pubkey: Script::from(unhex(&p.script_pubkey)?),
            witness: Default::default(),
        });
    }
    let sk = unhex32(args.one("sender-privkey")?)?;
    // Every whitelisted key is a candidate owner of an output of A, plus any
    // the caller names; a recipient the snapshot does not list cannot be
    // proven whichever way they are named.
    let mut candidates: Vec<XOnlyPublicKey> = snap
        .predicates
        .whitelist
        .entries
        .iter()
        .map(|e| xonly(e.key_str()))
        .collect::<Result<_, _>>()?;
    for r in args.many("recipient") {
        candidates.push(xonly(r)?);
    }
    // What is being signed, said before it is: a signer reads this the way
    // they would read a transaction their own wallet showed them. The values
    // are another party's, read from a file, so the figures are held to each
    // other first: nothing is said, and nothing signed, about a transaction
    // whose inputs do not equal its payments and change.
    let sender = public_key(&sk).map_err(|e| format!("--sender-privkey: {e}"))?;
    let flows = regulated_flows(&ctx, &tx, &prevouts, &sender, &candidates)?;
    let totals = reconcile_flows(&flows).map_err(|e| format!("{path}: {e}"))?;
    for flow in &flows {
        match flow {
            Flow::Input { index, value } => {
                eprintln!("input {index}: {value} atoms of the asset from C_U({sender})");
            }
            Flow::Change { index, value } => {
                eprintln!("output {index}: {value} atoms back to C_U({sender}) (change)");
            }
            Flow::Payment { index, to, value } => {
                eprintln!("output {index}: {value} atoms of the asset to C_U({to})");
            }
        }
    }
    eprintln!(
        "signing as {sender}: {} atoms spent, {} paid to others, {} kept, nLockTime {}",
        totals.spent,
        totals.paid,
        totals.kept,
        tx.lock_time.to_consensus_u32()
    );
    let (signed, report) = cosign_transfer(&ctx, &tx, &prevouts, &sk, &candidates, true)?;
    eprintln!(
        "verifier input 0: leaf {}, witness {} B, cost {} milli-WU = {} WU, budget {} WU, \
         headroom {} WU",
        report.shape.name(),
        report.verifier_witness,
        report.verifier_cost,
        report.verifier_weight(),
        report.verifier_budget(),
        report.verifier_budget() as i64 - report.verifier_weight() as i64,
    );
    eprintln!("sender inputs signed: {:?} B", report.user_witnesses);
    doc.tx = hex(&signed.serialize());
    let out = serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())?;
    match args.opt("out") {
        Some(dest) => {
            std::fs::write(dest, format!("{out}\n")).map_err(|e| format!("writing {dest}: {e}"))?;
            eprintln!("wrote {dest}");
        }
        None => println!("{out}"),
    }
    Ok(())
}

fn cmd_issuer(args: &Args, halt: bool) -> Result<(), String> {
    let issuer_sk = unhex32(args.one("issuer-privkey")?)?;
    // The issuer needs nobody's word for their own key: unless another is
    // pinned, both snapshots must name the key that signs the operation, so a
    // policy update cannot hand the verifier to a covenant some other key
    // updates.
    let mut trust = SnapshotTrust::from_args(args)?;
    if trust.issuer_key.is_none() {
        trust.issuer_key = Some(public_key(&issuer_sk).map_err(|e| format!("--issuer-privkey: {e}"))?);
    }
    let (_, ctx) = load_snapshot(args.one("snapshot")?, &trust)?;
    let req_file = load_request(args.one("request")?)?;
    let fee_sk = unhex32(
        req_file
            .fee
            .privkey
            .as_deref()
            .ok_or("request.fee.privkey is required")?,
    )?;

    let next = if halt {
        None
    } else {
        let path = args.one("next-snapshot")?;
        let (next_snap, next) = load_snapshot(path, &trust)?;
        check_succession(&ctx, &next_snap, &next).map_err(|e| format!("{path}: {e}"))?;
        Some(next)
    };
    let req = IssuerReq {
        verifier_outpoint: outpoint(
            &req_file.verifier_outpoint.txid,
            req_file.verifier_outpoint.vout,
        )?,
        halt_spk: if halt {
            Some(Script::from(unhex(args.one("to-spk")?)?))
        } else {
            None
        },
        fee_utxo: (
            outpoint(&req_file.fee.txid, req_file.fee.vout)?,
            asset(&req_file.fee.asset)?,
            req_file.fee.value,
        ),
        fee_key: xonly(&req_file.fee.key)?,
        fee_amount: req_file.fee.amount,
        fee_change_spk: Script::from(unhex(&req_file.fee.change_spk)?),
    };
    match &next {
        Some(n) => eprintln!(
            "verifier moves to {}",
            n.cv_info().address(n.net.address_params)
        ),
        None => eprintln!("verifier asset leaves the covenant (halt)"),
    }
    let Some(t) = &req_file.verifier_token else {
        // A halt that does not record leaves the token covenant recording an
        // older verifier, and a resume would restore that older policy.
        if halt && args.opt("unrecorded") != Some("yes") {
            return Err("this halt does not record the verifier it burns: add verifier_token to the request, \
                        so that a resume restores this policy, or pass --unrecorded yes for an asset whose \
                        verifier-asset token is in no covenant"
                .into());
        }
        let tx = complete_issuer_op(&ctx, next.as_ref(), &req, &issuer_sk, &fee_sk)?;
        println!("{}", hex(&tx.serialize()));
        return Ok(());
    };
    let token = TokenRecord {
        outpoint: outpoint(&t.txid, t.vout)?,
        token: asset(&t.asset)?,
        value: t.value,
        script_pubkey: Script::from(unhex(&t.script_pubkey)?),
        successor_spk: Script::from(unhex(&t.successor_spk)?),
    };
    let (tx, prevouts) = complete_issuer_op_recording(&ctx, next.as_ref(), &req, &token, &issuer_sk, &fee_sk)?;
    eprintln!(
        "the token covenant at input 1 still needs the issuer key's record signature: \
         token-covenants verifier-token record --instance <the token instance> --key-file <the issuer key> < this output"
    );
    let doc = serde_json::json!({
        "tx": hex(&tx.serialize()),
        "prevouts": prevouts.iter().map(prevout_doc).collect::<Vec<_>>(),
        "verifier": t.recorded,
    });
    println!("{doc}");
    Ok(())
}

/// That the snapshot an update moves the verifier to is the next version of the
/// policy it moves it from, checked before anything is built or signed.
///
/// Both documents are authenticated by now, which shows each is the issuer's
/// and nothing about how they relate: the issuer signs a snapshot for every
/// asset they run and every version of each. Handed the wrong file, an update
/// would sign the verifier over to a covenant compiled for another asset, or
/// to a version no publisher will take.
fn check_succession(current: &Ctx, next_snap: &Snapshot, next: &Ctx) -> Result<(), String> {
    current.check_successor(next)?;
    match &next_snap.prev_pi {
        Some(prev) if !prev.trim().eq_ignore_ascii_case(&hex(&current.pi)) => Err(format!(
            "the next policy states prev_pi {prev}, and the pi of the policy it would replace is \
             {}: it follows some other version",
            hex(&current.pi)
        )),
        _ => Ok(()),
    }
}

/// Sign a snapshot as its issuer. The document comes back with `issuer_sig`
/// set, which is what makes it the published form every other command checks.
///
/// The message is computed here, from the document the issuer has in front of
/// them, so what is signed is the policy they read and not a hash somebody
/// handed them. A document that would not load is not signed: whoever receives
/// it runs the same checks, and a signature on a snapshot whose `pi` disagrees
/// with its entries would only say the issuer published something unusable.
fn cmd_snapshot_sign(args: &Args) -> Result<(), String> {
    let path = args.one("snapshot")?;
    let issuer_sk = unhex32(args.one("issuer-privkey")?)?;
    let mut doc = read_document(path)?;
    let named = snapshot::issuer_update_key(&doc).map_err(|e| format!("{path}: {e}"))?;
    let signer = public_key(&issuer_sk).map_err(|e| format!("--issuer-privkey: {e}"))?;
    if signer != named {
        return Err(format!(
            "{path}: the snapshot names {named} as its issuer_update_key; the private key given \
             controls {signer}"
        ));
    }
    interpret_snapshot(path, &doc)?;
    let (sig, _) = snapshot::sign(&doc, &issuer_sk).map_err(|e| format!("{path}: {e}"))?;
    eprintln!("snapshot hash  {}", hex(&snapshot::content_hash(&doc)?));
    eprintln!("signed message {}", hex(&snapshot::sig_message(&doc)?));
    doc[snapshot::ISSUER_SIG] = sig.into();
    let text = serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())?;
    match args.opt("out") {
        Some(dest) => {
            std::fs::write(dest, format!("{text}\n")).map_err(|e| format!("writing {dest}: {e}"))?;
            eprintln!("wrote {dest}");
        }
        None => println!("{text}"),
    }
    Ok(())
}

// ------------------------------------------------------------ contracts

/// A guarded order's own terms, as a request names them.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct TermsRef {
    /// The asset a fill pays in, display hex.
    asset_b: String,
    rate_num: u64,
    rate_den: u64,
    min_lot: u64,
    /// SHA256 of the scriptPubKey every fill pays, hex.
    maker: String,
    expiry: u32,
}

impl TermsRef {
    fn terms(&self) -> Result<OrderTerms, String> {
        Ok(OrderTerms {
            asset_b: asset(&self.asset_b)?,
            rate_num: self.rate_num,
            rate_den: self.rate_den,
            min_lot: self.min_lot,
            maker: unhex32(&self.maker)?,
            expiry: self.expiry,
        })
    }
}

/// The guarded order this policy recognises for an owner and terms: its
/// address, script, data leaf and control block.
fn cmd_order_address(args: &Args) -> Result<(), String> {
    let (_, ctx) = load_snapshot(args.one("snapshot")?, &SnapshotTrust::from_args(args)?)?;
    if !ctx.contracts.lists(&GUARDED_ORDER) {
        return Err(format!("this policy does not list {}", GUARDED_ORDER.name));
    }
    let owner = xonly(args.one("owner")?)?;
    let path = args.one("terms")?;
    let text = std::fs::read_to_string(path).map_err(|e| format!("reading {path}: {e}"))?;
    let t: TermsRef = serde_json::from_str(&text).map_err(|e| format!("{path}: {e}"))?;
    let inst = ctx.order(t.terms()?, &owner);
    let (info, cb) = inst.spend_info();
    let doc = serde_json::json!({
        "template": GUARDED_ORDER.name,
        "template_hash": hex(&GUARDED_ORDER.template_hash),
        "cmr": hex(&GUARDED_ORDER.cmr),
        "owner": owner.to_string(),
        "data": hex(&inst.data()),
        "script_pubkey": hex(info.script_pubkey.as_bytes()),
        "address": info.address(ctx.net.address_params).to_string(),
        "control_block": hex(&cb.serialize()),
    });
    println!("{}", serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())?);
    Ok(())
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RoleRef {
    index: usize,
    /// `user`, `order` (inputs); `change`, `pay`, `order` (outputs).
    role: String,
    /// The owner of a payment; an order output is always the sender's.
    #[serde(default)]
    owner: Option<String>,
    #[serde(default)]
    terms: Option<TermsRef>,
}

#[derive(serde::Deserialize, serde::Serialize)]
struct ContractTx {
    tx: String,
    prevouts: Vec<PrevoutRef>,
    sender: String,
    inputs: Vec<serde_json::Value>,
    outputs: Vec<serde_json::Value>,
}

/// Attach the verifier's witness to input 0 of a transaction somebody else
/// laid out that moves the asset into, inside or out of a listed contract. The
/// verifier signs nothing, so this needs no key; with `--sender-privkey` it
/// also signs every input whose role is `user`, the sender's own C_U.
fn cmd_contract_verifier(args: &Args) -> Result<(), String> {
    let (_, ctx) = load_snapshot(args.one("snapshot")?, &SnapshotTrust::from_args(args)?)?;
    let path = args.one("transaction")?;
    let text = std::fs::read_to_string(path).map_err(|e| format!("reading {path}: {e}"))?;
    let mut doc: ContractTx = serde_json::from_str(&text).map_err(|e| {
        format!(
            "{path}: {e}; expected {{\"tx\", \"prevouts\": [{{asset, value, script_pubkey}}...], \"sender\", \
             \"inputs\": [{{index, role, terms?}}], \"outputs\": [{{index, role, owner?, terms?}}]}}"
        )
    })?;
    let mut tx: Transaction = opendamp::elements::encode::deserialize(&unhex(&doc.tx)?)
        .map_err(|e| format!("{path}: tx is not a transaction: {e}"))?;
    let mut prevouts = Vec::with_capacity(doc.prevouts.len());
    for (i, p) in doc.prevouts.iter().enumerate() {
        prevouts.push(TxOut {
            asset: confidential::Asset::Explicit(asset(&p.asset).map_err(|e| format!("prevout {i}: {e}"))?),
            value: confidential::Value::Explicit(p.value),
            nonce: confidential::Nonce::Null,
            script_pubkey: Script::from(unhex(&p.script_pubkey)?),
            witness: Default::default(),
        });
    }
    let role = |v: &serde_json::Value| -> Result<RoleRef, String> {
        serde_json::from_value(v.clone()).map_err(|e| format!("{path}: a role: {e}"))
    };
    let mut spend = PolicySpend { sender: xonly(&doc.sender)?, inputs: Vec::new(), outputs: Vec::new() };
    for v in &doc.inputs {
        let r = role(v)?;
        let a = match (r.role.as_str(), &r.terms) {
            ("user", None) => AInput::User,
            ("order", Some(t)) => AInput::Order(t.terms()?),
            (other, _) => return Err(format!("input {}: role {other:?} (user, or order with terms)", r.index)),
        };
        spend.inputs.push((r.index, a));
    }
    for v in &doc.outputs {
        let r = role(v)?;
        let owner = r.owner.as_deref().map(xonly).transpose()?;
        let a = match (r.role.as_str(), owner, &r.terms) {
            ("change", None, None) => AOutput::Change,
            ("pay", Some(o), None) => AOutput::Pay(o),
            ("order", None, Some(t)) => AOutput::Order(t.terms()?),
            ("order", Some(_), _) => {
                return Err(format!(
                    "output {}: an order output is always the sender's; it names no owner",
                    r.index
                ))
            }
            (other, _, _) => {
                return Err(format!(
                    "output {}: role {other:?} (change; pay with owner; order with terms)",
                    r.index
                ))
            }
        };
        spend.outputs.push((r.index, a));
    }
    let (size, cost) = attach_policy_verifier(&ctx, &mut tx, &prevouts, &spend, true)?;
    if let Some(k) = args.opt("sender-privkey") {
        let sk = unhex32(k)?;
        for (i, role) in &spend.inputs {
            if *role == AInput::User {
                let n = sign_user_input(&ctx, &mut tx, &prevouts, *i, &sk)?;
                eprintln!("input {i}: C_U({}) signed, witness {n} B", spend.sender);
            }
        }
    }
    let shape = programs::shape_for(tx.input.len(), tx.output.len())?;
    eprintln!(
        "verifier input 0: leaf {}, witness {size} B, cost {cost} milli-WU, budget {} WU",
        shape.name(),
        budget_weight(size)
    );
    doc.tx = hex(&tx.serialize());
    let out = serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())?;
    match args.opt("out") {
        Some(dest) => {
            std::fs::write(dest, format!("{out}\n")).map_err(|e| format!("writing {dest}: {e}"))?;
            eprintln!("wrote {dest}");
        }
        None => println!("{out}"),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn args(list: &[&str]) -> Result<Args, String> {
        parse_args(list.iter().map(|s| s.to_string()))
    }

    #[test]
    fn a_flag_takes_a_value_and_a_switch_takes_none() {
        let a = args(&[
            "derive", "--snapshot", "s.json", "--allow-unsigned-snapshot", "--owner", "x", "--owner", "y",
        ])
        .unwrap();
        assert_eq!(a.cmd, "derive");
        assert_eq!(a.one("snapshot").unwrap(), "s.json");
        assert_eq!(a.many("owner"), ["x", "y"]);
        assert!(a.has(ALLOW_UNSIGNED_SNAPSHOT));
        assert!(args(&["derive", "--snapshot", "s.json", "--allow-unsigned-snapshot"])
            .unwrap()
            .has(ALLOW_UNSIGNED_SNAPSHOT));

        let plain = args(&["derive", "--snapshot", "s.json"]).unwrap();
        assert!(!plain.has(ALLOW_UNSIGNED_SNAPSHOT));
        assert_eq!(plain.one("owner").err().unwrap(), "missing --owner");

        // The switch does not swallow what follows it, and a flag still needs
        // its value.
        let e = args(&["derive", "--allow-unsigned-snapshot", "yes"]).err().unwrap();
        assert_eq!(e, "expected a --flag, got yes");
        let e = args(&["derive", "--snapshot"]).err().unwrap();
        assert_eq!(e, "--snapshot needs a value");
        assert!(args(&[]).err().unwrap().starts_with("usage:"));
    }

    #[test]
    fn an_option_that_names_one_thing_is_given_once() {
        for name in [
            "snapshot", "next-snapshot", "issuer-key", "issuer-privkey", "sender-privkey", "request",
            "transaction", "terms", "out", "to-spk", "unrecorded", "txid", "vout",
        ] {
            let flag = format!("--{name}");
            // The same value twice is refused like two different ones: which
            // was meant is not this parser's to decide.
            for second in ["b", "a"] {
                let e = args(&["derive", &flag, "a", &flag, second]).err().unwrap();
                assert_eq!(e, format!("--{name} is given more than once"));
            }
            // Wherever the repeat falls among the other options.
            let e = args(&["derive", &flag, "a", "--owner", "x", &flag, "b"]).err().unwrap();
            assert_eq!(e, format!("--{name} is given more than once"));
        }
        let e = args(&["derive", "--allow-unsigned-snapshot", "--allow-unsigned-snapshot"]).err().unwrap();
        assert_eq!(e, "--allow-unsigned-snapshot is given more than once");

        // The options that list still list, in the order given.
        let a = args(&[
            "transfer-cosign", "--recipient", "r1", "--owner", "o1", "--recipient", "r2", "--owner", "o2",
            "--recipient", "r1",
        ])
        .unwrap();
        assert_eq!(a.many("recipient"), ["r1", "r2", "r1"]);
        assert_eq!(a.many("owner"), ["o1", "o2"]);
    }

    #[test]
    fn the_usage_names_every_command_and_what_snapshot_sign_takes() {
        let usage = usage();
        let lines: Vec<&str> = usage.lines().map(str::trim).collect();
        assert_eq!(lines.len(), 3, "{usage}");
        for command in [
            "derive", "registry", "vectors", "transfer-build", "transfer-finalize", "transfer-cosign",
            "issuer-update", "halt", "order-address", "contract-verifier",
        ] {
            assert!(lines[0].contains(command), "{command}: {usage}");
        }
        assert!(lines[0].contains("(--issuer-key XONLY | --allow-unsigned-snapshot)"), "{usage}");
        assert!(!lines[0].contains("snapshot-sign"), "{usage}");
        assert_eq!(lines[1], "opendamp snapshot-sign --snapshot FILE --issuer-privkey HEX [--out FILE]");
        assert_eq!(lines[2], "opendamp outpoint-key --txid TXID --vout N");
    }

    fn whitelist(entries: serde_json::Value) -> Result<Whitelist, String> {
        serde_json::from_value(json!({ "entries": entries })).map_err(|e| e.to_string())
    }

    #[test]
    fn a_whitelist_entry_is_a_key_or_a_key_with_its_two_heights() {
        let key = public_key(&ISSUER_SK).unwrap();
        let k = key.to_string();
        let read = whitelist(json!([
            k,
            {"key": k, "send_after": 100, "recv_after": 200},
            {"key": k, "recv_after": 300},
            {"key": k},
        ]))
        .unwrap();
        let entries: Vec<dmt::Entry> = read.entries.iter().map(|e| e.to_entry().unwrap()).collect();
        let bounds: Vec<(u32, u32)> = entries.iter().map(|e| (e.send_after, e.recv_after)).collect();
        assert_eq!(bounds, [(0, 0), (100, 200), (0, 300), (0, 0)]);
        assert!(entries.iter().all(|e| e.key == key.serialize()));
        assert!(read.entries.iter().all(|e| e.key_str() == k));
    }

    #[test]
    fn a_whitelist_entry_with_a_member_no_program_reads_is_refused() {
        let k = public_key(&ISSUER_SK).unwrap().to_string();
        for member in ["send_until", "recv_until", "until", "class", "Key", "send_after "] {
            let mut entry = json!({"key": k, "send_after": 100, "recv_after": 200});
            entry[member] = json!(900);
            let e = whitelist(json!([k, entry])).err().unwrap();
            assert!(e.contains(&format!("a whitelist entry: unknown field `{member}`")), "{e}");
        }
        // An object is read as an entry and as nothing else, so what is wrong
        // with one is named: a bound of the wrong type or out of range, no key.
        for (entry, why) in [
            (json!({"key": k, "send_after": "100"}), "invalid type"),
            (json!({"key": k, "send_after": -1}), "invalid value"),
            (json!({"key": k, "recv_after": 4294967296u64}), "invalid value"),
            (json!({"send_after": 100, "recv_after": 200}), "missing field `key`"),
            (json!({}), "missing field `key`"),
        ] {
            let e = whitelist(json!([entry])).err().unwrap();
            assert!(e.contains("a whitelist entry: ") && e.contains(why), "{e}");
        }
        for other in [json!(7), json!(null), json!(true), json!([k])] {
            let e = whitelist(json!([other])).err().unwrap();
            assert!(e.contains("a whitelist entry is a key, or an object"), "{e}");
        }
    }

    const ISSUER_SK: [u8; 32] = [9; 32];

    /// Only what authentication reads: a document naming the issuer, signed or
    /// not. Nothing here is interpreted as a policy.
    fn document(signed: bool) -> serde_json::Value {
        let mut doc = json!({
            "v": 1, "q": 1000, "seq": 0,
            "issuer_update_key": public_key(&ISSUER_SK).unwrap().to_string(),
        });
        if signed {
            doc[snapshot::ISSUER_SIG] = snapshot::sign(&doc, &ISSUER_SK).unwrap().0.into();
        }
        doc
    }

    fn trust(pin: Option<&[u8; 32]>, allow_unsigned: bool) -> SnapshotTrust {
        SnapshotTrust {
            issuer_key: pin.map(|sk| public_key(sk).unwrap()),
            allow_unsigned,
        }
    }

    #[test]
    fn trust_is_read_from_the_command_line() {
        let key = public_key(&ISSUER_SK).unwrap();
        let both = args(&["derive", "--issuer-key", &key.to_string(), "--allow-unsigned-snapshot"]).unwrap();
        let t = SnapshotTrust::from_args(&both).unwrap();
        assert_eq!(t.issuer_key, Some(key));
        assert!(t.allow_unsigned);

        let neither = SnapshotTrust::from_args(&args(&["derive"]).unwrap()).unwrap();
        assert_eq!(neither.issuer_key, None);
        assert!(!neither.allow_unsigned);

        let bad = args(&["derive", "--issuer-key", "not-a-key"]).unwrap();
        let e = SnapshotTrust::from_args(&bad).err().unwrap();
        assert!(e.starts_with("--issuer-key: bad x-only key"), "{e}");
    }

    #[test]
    fn only_a_signature_under_the_pinned_key_is_admitted_unasked() {
        let (signed, unsigned) = (document(true), document(false));
        let pin = Some(&ISSUER_SK);

        assert!(trust(pin, false).admit("s", &signed).is_ok());

        let e = trust(None, false).admit("s", &signed).unwrap_err();
        assert!(e.contains("not authenticated") && e.contains("the document itself names"), "{e}");
        for t in [trust(pin, false), trust(None, false)] {
            let e = t.admit("s", &unsigned).unwrap_err();
            assert!(e.contains("not authenticated") && e.contains("carries no issuer_sig"), "{e}");
        }
    }

    #[test]
    fn the_opt_out_admits_what_is_unproven_and_nothing_that_is_disproven() {
        let (signed, unsigned) = (document(true), document(false));
        for pin in [Some(&ISSUER_SK), None] {
            assert!(trust(pin, true).admit("s", &unsigned).is_ok());
            assert!(trust(pin, true).admit("s", &signed).is_ok());
        }

        // Changed under its signature.
        let mut tampered = signed.clone();
        tampered["q"] = json!(1001);
        // Signed by the key it names, which is not the one pinned.
        let other = [10u8; 32];
        for allow in [true, false] {
            for pin in [Some(&ISSUER_SK), None] {
                let e = trust(pin, allow).admit("s", &tampered).unwrap_err();
                assert!(e.contains("changed after it was signed"), "{e}");
            }
            let e = trust(Some(&other), allow).admit("s", &signed).unwrap_err();
            assert!(e.contains("not the issuer key"), "{e}");
            let e = trust(Some(&other), allow).admit("s", &unsigned).unwrap_err();
            assert!(e.contains("not the issuer key"), "{e}");
        }
    }
}
