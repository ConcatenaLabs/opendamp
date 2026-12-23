//! Offline construction of OpenDAMP transactions (M3).
//!
//! Everything here works from a policy snapshot plus explicit UTXO data; a
//! node is needed only to broadcast the result.

use std::sync::Arc;

use simplicityhl::elements::confidential;
use simplicityhl::elements::hashes::Hash;
use simplicityhl::elements::secp256k1_zkp::{
    Keypair, Message, Secp256k1, SecretKey, XOnlyPublicKey,
};
use simplicityhl::elements::sighash::{Prevouts, SighashCache};
use simplicityhl::elements::taproot::TapTweakHash;
use simplicityhl::elements::{
    AssetId, LockTime, OutPoint, SchnorrSighashType, Script, Sequence, Transaction, TxIn,
    TxInWitness, TxOut,
};
use simplicityhl::simplicity::jet::elements::{ElementsEnv, ElementsUtxo};
use simplicityhl::CompiledProgram;

use crate::contracts::{Contracts, GuardedOrderInstance, OrderPath, OrderTerms, OutContract, GUARDED_ORDER};
use crate::dmt;
use crate::hexutil::hex;
use crate::net::Net;
use crate::programs::{
    self, compile_issuer, compile_user, compile_verifier_with, satisfy_program, AssetParams,
    InputSlotWitness, SenderWitness, Shape, SlotWitness,
};
use crate::tapscript::{cu_spend_info, cv_spend_info, CovenantSpendInfo, VerifierSpendInfo};

/// Everything derived from the per-asset constants and one policy version.
pub struct Ctx {
    pub net: Net,
    pub params: AssetParams,
    pub issuer_key: XOnlyPublicKey,
    pub wl_tree: dmt::Tree,
    pub bl_tree: dmt::IntervalTree,
    pub limit: u64,
    /// The policy commitment, which every verifier leaf commits to. `seq` is
    /// the only thing in it the roots do not already determine, and it is what
    /// makes two policy versions with identical rules distinguishable on chain.
    pub seq: u64,
    pub pi: [u8; 32],
    /// The contract templates this policy lists. Every verifier leaf carries a
    /// recogniser for each, and pi commits to the list.
    pub contracts: Contracts,
    pub user: CompiledProgram,
    /// One primary program per `programs::SHAPES` entry, in that order.
    pub verifiers: Vec<CompiledProgram>,
    pub issuer: CompiledProgram,
    verifier_spend: VerifierSpendInfo,
}

impl Ctx {
    /// Convenience for the common case: unrestricted whitelist entries, no
    /// blacklist, no transfer limit, policy sequence 0.
    pub fn new(
        net: Net,
        params: AssetParams,
        issuer_key: XOnlyPublicKey,
        wl_keys: &[XOnlyPublicKey],
        bl_outpoint_keys: &[[u8; 32]],
    ) -> Result<Self, String> {
        let entries = wl_keys
            .iter()
            .map(|k| dmt::Entry::unrestricted(k.serialize()))
            .collect();
        Self::with_policy(
            net,
            params,
            issuer_key,
            entries,
            bl_outpoint_keys,
            programs::NO_LIMIT,
            0,
        )
    }

    /// The full policy: whitelist entries (each with its height windows), the
    /// blacklisted outpoint policy keys, the transfer limit, and the policy
    /// sequence number.
    #[allow(clippy::too_many_arguments)]
    pub fn with_policy(
        net: Net,
        params: AssetParams,
        issuer_key: XOnlyPublicKey,
        wl_entries: Vec<dmt::Entry>,
        bl_outpoint_keys: &[[u8; 32]],
        limit: u64,
        seq: u64,
    ) -> Result<Self, String> {
        Self::with_policy_and_contracts(
            net,
            params,
            issuer_key,
            wl_entries,
            bl_outpoint_keys,
            limit,
            seq,
            Contracts::none(),
        )
    }

    /// [`Ctx::with_policy`] for a policy that also lists contract templates.
    #[allow(clippy::too_many_arguments)]
    pub fn with_policy_and_contracts(
        net: Net,
        params: AssetParams,
        issuer_key: XOnlyPublicKey,
        wl_entries: Vec<dmt::Entry>,
        bl_outpoint_keys: &[[u8; 32]],
        limit: u64,
        seq: u64,
        contracts: Contracts,
    ) -> Result<Self, String> {
        let wl_tree = dmt::Tree::new(wl_entries)?;
        let bl_tree = dmt::IntervalTree::new(bl_outpoint_keys.to_vec())?;
        let user = compile_user(&params)?;
        let u_cmr = user.commit().cmr();

        let rules_root = crate::policy::rules_root(
            Some(bl_tree.root()),
            Some(wl_tree.root()),
            (limit != programs::NO_LIMIT).then_some(limit),
            (!contracts.is_empty()).then(|| contracts.commitment()),
        );
        let pi = crate::policy::pi(
            programs::asset_internal_bytes(&params.asset_a),
            seq,
            rules_root,
        );

        let mut verifiers = Vec::with_capacity(programs::SHAPES.len());
        for shape in programs::SHAPES {
            verifiers.push(compile_verifier_with(
                &params,
                u_cmr,
                &wl_tree.root(),
                &bl_tree.root(),
                limit,
                &pi,
                shape,
                &contracts,
            )?);
        }
        let issuer = compile_issuer(&issuer_key)?;
        let shape_cmrs: Vec<_> = verifiers.iter().map(|p| p.commit().cmr()).collect();
        let verifier_spend = cv_spend_info(&shape_cmrs, issuer.commit().cmr())?;

        Ok(Ctx {
            net,
            params,
            issuer_key,
            wl_tree,
            bl_tree,
            limit,
            seq,
            pi,
            contracts,
            user,
            verifiers,
            issuer,
            verifier_spend,
        })
    }

    pub fn u_cmr(&self) -> simplicityhl::simplicity::Cmr {
        self.user.commit().cmr()
    }
    pub fn g_cmr(&self) -> simplicityhl::simplicity::Cmr {
        self.issuer.commit().cmr()
    }
    /// CMR of the primary program for `shape`.
    pub fn p_cmr(&self, shape: Shape) -> Result<simplicityhl::simplicity::Cmr, String> {
        Ok(self.verifier_for(shape)?.commit().cmr())
    }
    pub fn verifier_for(&self, shape: Shape) -> Result<&CompiledProgram, String> {
        let idx = programs::SHAPES
            .iter()
            .position(|s| *s == shape)
            .ok_or_else(|| format!("shape {shape} is not in the menu"))?;
        Ok(&self.verifiers[idx])
    }

    pub fn cu_info(&self, owner: &XOnlyPublicKey) -> CovenantSpendInfo {
        cu_spend_info(self.u_cmr(), owner).0
    }

    pub fn cv_info(&self) -> &CovenantSpendInfo {
        &self.verifier_spend.info
    }

    pub fn verifier_spend(&self) -> &VerifierSpendInfo {
        &self.verifier_spend
    }

    /// That `next` is a policy of the asset this one is a policy of, on the
    /// same chain.
    ///
    /// An update moves q of V from `C_V(pi)` to `C_V(pi')`. What may differ
    /// between the two is the policy: the lists, the limit, the contracts, the
    /// sequence number. What the asset's contract fixes may not: the asset,
    /// its verifier asset and amount, and the issuer's update key. A `next`
    /// that differs in one of those compiles to a verifier that guards another
    /// asset, expects another coin than the one it would be handed, or answers
    /// to another key, and the update would park V under it for good. Nor may
    /// the chain differ: the transaction is signed for this one.
    pub fn check_same_asset(&self, next: &Ctx) -> Result<(), String> {
        let differs = |what: &str, current: &dyn std::fmt::Display, next: &dyn std::fmt::Display| {
            Err(format!(
                "the next policy states {what} {next} and the current one {current}: an update                  moves the verifier between two versions of one asset's policy on one chain,                  and these are not that"
            ))
        };
        let (a, b) = (&self.params, &next.params);
        if a.asset_a != b.asset_a {
            return differs("asset", &a.asset_a, &b.asset_a);
        }
        if a.asset_v != b.asset_v {
            return differs("verifier_asset", &a.asset_v, &b.asset_v);
        }
        if a.q != b.q {
            return differs("q", &a.q, &b.q);
        }
        if self.issuer_key != next.issuer_key {
            return differs("issuer_update_key", &self.issuer_key, &next.issuer_key);
        }
        if self.net.address_params != next.net.address_params {
            return differs(
                "a network whose addresses read",
                &self.net.address_params.bech_hrp,
                &next.net.address_params.bech_hrp,
            );
        }
        if self.net.genesis != next.net.genesis {
            return differs("genesis", &self.net.genesis, &next.net.genesis);
        }
        Ok(())
    }

    /// That `next` is the policy version that follows this one: the same
    /// asset on the same chain ([`Ctx::check_same_asset`]), and the next
    /// sequence number.
    ///
    /// `seq` increments on every update (`DESIGN.md` section 3.1), by one: a
    /// publisher refuses a snapshot whose `seq` is not its latest plus one. An
    /// update signed to any other would put the verifier under a policy
    /// nobody can publish, and until its snapshot is published no holder can
    /// build a proof against it.
    pub fn check_successor(&self, next: &Ctx) -> Result<(), String> {
        self.check_same_asset(next)?;
        if self.seq.checked_add(1) != Some(next.seq) {
            return Err(format!(
                "the next policy is seq {} and the current one seq {}: an update publishes the                  next sequence number, the current one plus one",
                next.seq, self.seq
            ));
        }
        Ok(())
    }
}

/// A fully described explicit UTXO.
#[derive(Clone, Debug)]
pub struct Utxo {
    pub outpoint: OutPoint,
    pub asset: AssetId,
    pub value: u64,
    pub script_pubkey: Script,
}

impl Utxo {
    pub fn txout(&self) -> TxOut {
        TxOut {
            asset: confidential::Asset::Explicit(self.asset),
            value: confidential::Value::Explicit(self.value),
            nonce: confidential::Nonce::Null,
            script_pubkey: self.script_pubkey.clone(),
            witness: Default::default(),
        }
    }
}

/// Every input uses a non-final sequence. `lockHeight`, which the height-window
/// jet reads, is 0 for a transaction whose every sequence is 0xffffffff - so a
/// final transaction can satisfy no nonzero window bound. Using 0xfffffffe
/// unconditionally means a locktime always means what it says, and a transfer
/// with no windows is unaffected because bound 0 is satisfied by lockHeight 0.
const NON_FINAL: u32 = 0xffff_fffe;

fn plain_input(outpoint: OutPoint) -> TxIn {
    TxIn {
        previous_output: outpoint,
        is_pegin: false,
        script_sig: Script::new(),
        sequence: Sequence::from_consensus(NON_FINAL),
        asset_issuance: Default::default(),
        witness: TxInWitness::default(),
    }
}

fn explicit_out(asset: AssetId, value: u64, spk: Script) -> TxOut {
    TxOut {
        asset: confidential::Asset::Explicit(asset),
        value: confidential::Value::Explicit(value),
        nonce: confidential::Nonce::Null,
        script_pubkey: spk,
        witness: Default::default(),
    }
}

/// A transfer request: alice pays `amount` of A to `recipient`, change back to
/// herself, fee in an ordinary asset from a P2TR key-path UTXO.
pub struct TransferReq {
    pub sender: XOnlyPublicKey,
    pub sender_utxos: Vec<(OutPoint, u64)>,
    pub recipient: XOnlyPublicKey,
    pub amount: u64,
    pub verifier_outpoint: OutPoint,
    pub fee_utxo: (OutPoint, AssetId, u64),
    /// Internal key of the fee UTXO (P2TR key path, no script tree).
    pub fee_key: XOnlyPublicKey,
    pub fee_amount: u64,
    /// Where fee-asset change goes (a plain address's script pubkey).
    pub fee_change_spk: Script,
    /// The height the transaction commits to through nLockTime. It must be at
    /// least the sender's `send_after` and every recipient's `recv_after`; 0
    /// means no height is claimed, which only works when no window applies.
    pub locktime: u32,
    /// Test hook: send the recipient's A to this script instead of C_U
    /// (used to prove the confinement refusal). Never set in real use.
    pub recipient_spk_override: Option<Script>,
}

/// The built (unsigned) transfer plus everything needed to sign it.
pub struct BuiltTransfer {
    pub tx: Transaction,
    pub prevouts: Vec<TxOut>,
    /// (output index, owner key) for every output carrying asset A.
    pub a_outputs: Vec<(usize, XOnlyPublicKey)>,
    /// Input indexes of the sender's C_U inputs.
    pub user_inputs: Vec<usize>,
    /// (input index, owner key, outpoint) for every input carrying asset A. The
    /// verifier proves the owner once and each outpoint unlisted, so the builder
    /// has to know both.
    pub a_inputs: Vec<(usize, XOnlyPublicKey, OutPoint)>,
    /// Input index of the fee UTXO.
    pub fee_input: usize,
    /// The narrowest leaf of the verifier taptree that can spend this shape.
    pub shape: Shape,
}

/// Build a transfer, refusing one the covenant would reject.
///
/// The preflight is a courtesy, not the enforcement: it turns a policy violation
/// into a clear local error instead of an opaque node rejection. Enforcement is
/// P(pi). Use [`build_transfer_unchecked`] only to construct a deliberately
/// invalid transaction for a test that wants the NODE to be the one refusing.
pub fn build_transfer(ctx: &Ctx, req: &TransferReq) -> Result<BuiltTransfer, String> {
    let built = build_transfer_unchecked(ctx, req)?;
    preflight_policy(ctx, req, &built)?;
    Ok(built)
}

/// The policy checks P(pi) will apply, evaluated locally so the builder can
/// explain a refusal.
pub fn preflight_policy(ctx: &Ctx, req: &TransferReq, built: &BuiltTransfer) -> Result<(), String> {
    // Height windows: the covenant requires lockHeight >= each bound. The
    // sender's lockup binds because they own every regulated input; a
    // recipient's receive window binds only on a PAYMENT, never on the sender's
    // own change, which is not an acquisition.
    let mut needed = 0u32;
    let sender_entry = ctx
        .wl_tree
        .entry_of(&req.sender.serialize())
        .ok_or_else(|| {
            format!(
                "owner key {} is not in the whitelist: these coins are frozen",
                req.sender
            )
        })?;
    needed = needed.max(sender_entry.send_after);
    for (_, owner) in &built.a_outputs {
        if *owner == req.sender {
            continue; // change
        }
        if let Some(e) = ctx.wl_tree.entry_of(&owner.serialize()) {
            needed = needed.max(e.recv_after);
        }
    }
    if req.locktime < needed {
        return Err(format!(
            "this transfer needs locktime >= {needed} (a height window applies); \
             the request asks for {}",
            req.locktime
        ));
    }

    // Transfer limit: what leaves the sender's hands. Change does not count.
    let paid = payments_to_others(req.sender, built)?;
    if paid > ctx.limit {
        return Err(format!(
            "this transfer pays {paid} atoms to other owners, over the committed \
             transfer limit of {}",
            ctx.limit
        ));
    }
    Ok(())
}

/// The sum the transfer limit applies to: every A output whose owner is not the
/// sender. Identified by OWNER KEY, never by output position - a spender chooses
/// positions, so treating "the last A output" as change would be an aliasing bug
/// the covenant does not share.
///
/// A payment with a blinded value is an ERROR, not a zero. The covenant refuses
/// one outright (`explicit_value` panics), so scoring it as zero here would let
/// the preflight wave through a transfer the node then rejects for a reason the
/// error message never mentioned - and, worse, would report an under-limit total
/// for a transaction whose real total is unknown.
pub fn payments_to_others(
    sender: XOnlyPublicKey,
    built: &BuiltTransfer,
) -> Result<u64, String> {
    let mut total: u64 = 0;
    for (i, owner) in &built.a_outputs {
        if *owner == sender {
            continue; // change may stay blinded
        }
        let value = built.tx.output[*i].value.explicit().ok_or_else(|| {
            format!(
                "output {i} pays {owner} in the regulated asset with a blinded value; \
                 a payment to another owner must expose its value or the transfer \
                 limit could be evaded behind a commitment"
            )
        })?;
        total = total
            .checked_add(value)
            .ok_or("payments to other owners overflow a u64")?;
    }
    Ok(total)
}

/// The total of a list of coin values, or an error if it does not fit a `u64`.
///
/// The values come from a request, a file or another party's transaction, and
/// no real coins sum past `u64::MAX`. A plain sum would wrap in a release
/// build: a total that came out small would refuse a transfer that is funded,
/// and one that came out large enough would pass the funding check and commit
/// to change that is not there.
pub fn checked_total(
    values: impl IntoIterator<Item = u64>,
    what: &str,
) -> Result<u64, String> {
    values
        .into_iter()
        .try_fold(0u64, u64::checked_add)
        .ok_or_else(|| format!("{what} overflow a u64: no real coins sum to that"))
}

/// What is left of a fee coin once the fee is paid.
fn change_after_fee(fee_value: u64, fee_amount: u64) -> Result<u64, String> {
    fee_value.checked_sub(fee_amount).ok_or_else(|| {
        format!("the fee coin holds {fee_value} atoms, less than the fee of {fee_amount}")
    })
}

pub fn build_transfer_unchecked(ctx: &Ctx, req: &TransferReq) -> Result<BuiltTransfer, String> {
    let cv = ctx.cv_info();
    let cu_sender = ctx.cu_info(&req.sender);
    let cu_recipient = ctx.cu_info(&req.recipient);

    let total_in = checked_total(
        req.sender_utxos.iter().map(|(_, v)| *v),
        "the sender's UTXO values",
    )?;
    let change = total_in.checked_sub(req.amount).ok_or_else(|| {
        format!(
            "sender UTXOs hold {total_in} atoms of A, need {}",
            req.amount
        )
    })?;
    let (fee_op, fee_asset, fee_value) = req.fee_utxo.clone();
    if fee_asset == ctx.params.asset_a {
        return Err("fee must not be paid in the regulated asset".into());
    }
    let fee_change = change_after_fee(fee_value, req.fee_amount)?;

    // Inputs: [0] verifier, [1..] sender C_U inputs, [last] fee.
    let mut inputs = vec![plain_input(req.verifier_outpoint)];
    let mut prevouts = vec![explicit_out(
        ctx.params.asset_v,
        ctx.params.q,
        cv.script_pubkey.clone(),
    )];
    let mut user_inputs = Vec::new();
    let mut a_inputs = Vec::new();
    for (op, v) in &req.sender_utxos {
        a_inputs.push((inputs.len(), req.sender, *op));
        user_inputs.push(inputs.len());
        inputs.push(plain_input(*op));
        prevouts.push(explicit_out(
            ctx.params.asset_a,
            *v,
            cu_sender.script_pubkey.clone(),
        ));
    }
    let fee_input = inputs.len();
    inputs.push(plain_input(fee_op));
    let fee_spk = p2tr_keypath_spk(&req.fee_key);
    prevouts.push(explicit_out(fee_asset, fee_value, fee_spk));

    // Outputs: [0] verifier recreation, [1] payment, [2] A change (if any),
    // [.] fee change (if any), [last] fee.
    let mut outputs = vec![explicit_out(
        ctx.params.asset_v,
        ctx.params.q,
        cv.script_pubkey.clone(),
    )];
    let mut a_outputs = Vec::new();
    let recipient_spk = req
        .recipient_spk_override
        .clone()
        .unwrap_or_else(|| cu_recipient.script_pubkey.clone());
    a_outputs.push((outputs.len(), req.recipient));
    outputs.push(explicit_out(ctx.params.asset_a, req.amount, recipient_spk));
    if change > 0 {
        a_outputs.push((outputs.len(), req.sender));
        outputs.push(explicit_out(
            ctx.params.asset_a,
            change,
            cu_sender.script_pubkey.clone(),
        ));
    }
    if fee_change > 0 {
        outputs.push(explicit_out(fee_asset, fee_change, req.fee_change_spk.clone()));
    }
    outputs.push(TxOut::new_fee(req.fee_amount, fee_asset));

    // The leaf that will spend this. `shape_for` refuses a transaction wider
    // than every leaf in the menu, which is the check the builder used to make
    // for outputs only: N_MAX_INPUTS existed as a constant and was never
    // enforced, so three regulated inputs built cleanly and then died in the
    // BitMachine with an opaque jet failure.
    let shape = programs::shape_for(inputs.len(), outputs.len())?;

    if req.locktime >= 500_000_000 {
        return Err(format!(
            "locktime {} is a timestamp, not a height; the covenant's window \
             check reads heights only",
            req.locktime
        ));
    }

    let tx = Transaction {
        version: 2,
        lock_time: LockTime::from_consensus(req.locktime),
        input: inputs,
        output: outputs,
    };
    Ok(BuiltTransfer {
        tx,
        prevouts,
        a_outputs,
        a_inputs,
        user_inputs,
        fee_input,
        shape,
    })
}

/// The blacklist policy key of an outpoint. `OutPoint`'s txid is stored in
/// internal byte order, which is exactly what the covenant hashes.
pub fn outpoint_policy_key(outpoint: &OutPoint) -> [u8; 32] {
    dmt::outpoint_key(&outpoint.txid.to_byte_array(), outpoint.vout)
}

/// Script pubkey of a P2TR key-path output for `internal_key` (no tree).
pub fn p2tr_keypath_spk(internal_key: &XOnlyPublicKey) -> Script {
    let secp = Secp256k1::verification_only();
    let tweak = TapTweakHash::from_key_and_tweak(*internal_key, None).to_scalar();
    let (out_key, _) = internal_key
        .add_tweak(&secp, &tweak)
        .expect("tweak is valid");
    crate::tapscript::p2tr_spk(&out_key)
}

fn elements_utxos(prevouts: &[TxOut]) -> Vec<ElementsUtxo> {
    prevouts
        .iter()
        .map(|u| ElementsUtxo {
            script_pubkey: u.script_pubkey.clone(),
            asset: u.asset,
            value: u.value,
        })
        .collect()
}

/// Environment for executing/signing a covenant input.
pub fn covenant_env(
    net: &Net,
    tx: &Transaction,
    prevouts: &[TxOut],
    index: usize,
    cmr: simplicityhl::simplicity::Cmr,
    control_block: simplicityhl::elements::taproot::ControlBlock,
) -> ElementsEnv<Arc<Transaction>> {
    ElementsEnv::new(
        Arc::new(tx.clone()),
        elements_utxos(prevouts),
        index as u32,
        cmr,
        control_block,
        None,
        net.genesis.into(),
    )
}

/// The message a covenant input's BIP340 signature commits to (sig_all_hash).
pub fn sig_all_digest(env: &ElementsEnv<Arc<Transaction>>) -> [u8; 32] {
    env.c_tx_env().sighash_all().to_byte_array()
}

pub fn sign_bip340(
    privkey: &[u8; 32],
    digest: &[u8; 32],
) -> Result<([u8; 64], XOnlyPublicKey), String> {
    let secp = Secp256k1::new();
    let sk = SecretKey::from_slice(privkey).map_err(|e| format!("bad private key: {e}"))?;
    let kp = Keypair::from_secret_key(&secp, &sk);
    let msg = Message::from_digest(*digest);
    let sig = secp.sign_schnorr_no_aux_rand(&msg, &kp);
    let (xonly, _) = kp.x_only_public_key();
    Ok((*sig.as_ref(), xonly))
}

/// Sequentia grants a Simplicity spend four weight units of execution budget per
/// witness byte (`SIMPLICITY_BUDGET_PER_WITNESS_BYTE`, src/script/script.h in
/// the node), plus a flat 50. Mirrored here so the builder refuses locally
/// rather than emitting a transaction the node will reject.
pub const BUDGET_PER_WITNESS_BYTE: u64 = 4;
const BUDGET_OFFSET: u64 = 50;
const BUDGET_MAX: u64 = 4_000_050;

/// The budget a witness stack of `stack_bytes` buys, in weight units. The cap
/// is reached long before the arithmetic could overflow, and saturating keeps
/// that true for any size.
pub fn budget_weight(stack_bytes: usize) -> u64 {
    u64::try_from(stack_bytes)
        .unwrap_or(u64::MAX)
        .saturating_mul(BUDGET_PER_WITNESS_BYTE)
        .saturating_add(BUDGET_OFFSET)
        .min(BUDGET_MAX)
}

fn budget_milliweight(stack_bytes: usize) -> u64 {
    budget_weight(stack_bytes) * 1000
}

fn cost_milliweight(cost: simplicityhl::simplicity::Cost) -> u32 {
    // Cost's inner value is private; its Debug form is `Cost(<milliweight>)`.
    format!("{cost:?}")
        .trim_start_matches("Cost(")
        .trim_end_matches(')')
        .parse()
        .expect("Cost debug format is Cost(<n>)")
}

/// Attach the four-element Simplicity witness stack to input `index`.
/// `env = Some(..)` prunes and locally executes (the honest path); `None`
/// attaches without validation for building deliberately invalid txs.
///
/// Returns the witness stack size in bytes.
pub fn attach_simplicity(
    tx: &mut Transaction,
    index: usize,
    program: &CompiledProgram,
    witness: simplicityhl::WitnessValues,
    env: Option<&ElementsEnv<Arc<Transaction>>>,
    control_block: &simplicityhl::elements::taproot::ControlBlock,
) -> Result<usize, String> {
    let (stack, size, cost) = simplicity_stack(program, witness, env, control_block)?;
    if cost as u64 > budget_milliweight(size) {
        return Err(format!(
            "input {index}: program cost {cost} milli-WU exceeds the {} milli-WU a \
             {size} B witness stack buys",
            budget_milliweight(size)
        ));
    }
    tx.input[index].witness = TxInWitness {
        amount_rangeproof: None,
        inflation_keys_rangeproof: None,
        script_witness: stack,
        pegin_witness: vec![],
    };
    Ok(size)
}

fn simplicity_stack(
    program: &CompiledProgram,
    witness: simplicityhl::WitnessValues,
    env: Option<&ElementsEnv<Arc<Transaction>>>,
    control_block: &simplicityhl::elements::taproot::ControlBlock,
) -> Result<(Vec<Vec<u8>>, usize, u32), String> {
    let node = satisfy_program(program, witness, env)?;
    let (program_bytes, witness_bytes) = node.to_vec_with_witness();
    let cmr = node.cmr();
    let stack = vec![
        witness_bytes,
        program_bytes,
        cmr.as_ref().to_vec(),
        control_block.serialize(),
    ];
    let size: usize = stack.iter().map(Vec::len).sum();
    let cost = cost_milliweight(node.bounds().cost);
    Ok((stack, size, cost))
}

/// Attach the verifier program's witness to input 0 and verify that the
/// resulting stack buys enough Simplicity execution budget.
///
/// There is no padding to size. Under the chain's budget rule every shape's
/// functional witness already covers its own static cost; this check exists so
/// that a change to the program which broke that fails here, loudly, rather
/// than at a node.
///
/// Returns (witness stack size in bytes, cost in milli-WU).
pub fn attach_verifier(
    tx: &mut Transaction,
    program: &CompiledProgram,
    shape: Shape,
    sender: &SenderWitness,
    slots: &VerifierSlots,
    env: Option<&ElementsEnv<Arc<Transaction>>>,
    control_block: &simplicityhl::elements::taproot::ControlBlock,
) -> Result<(usize, u32), String> {
    let witness = if slots.contracts {
        programs::verifier_witness_with_contracts(
            shape,
            sender,
            &slots.outputs,
            &slots.inputs,
            &slots.out_contracts,
            &slots.in_terms,
        )?
    } else {
        if slots.out_contracts.iter().any(Option::is_some) || slots.in_terms.iter().any(Option::is_some) {
            return Err("a contract slot in a verifier whose policy lists no contract template".into());
        }
        programs::verifier_witness(shape, sender, &slots.outputs, &slots.inputs)?
    };
    let (stack, size, cost) = simplicity_stack(program, witness, env, control_block)?;
    if cost as u64 > budget_milliweight(size) {
        return Err(format!(
            "verifier shape {shape}: cost {cost} milli-WU exceeds the {} milli-WU a \
             {size} B witness stack buys. Either the program grew or this chain is \
             still granting one weight unit per witness byte, under which these \
             covenants are unspendable by design",
            budget_milliweight(size)
        ));
    }
    tx.input[0].witness = TxInWitness {
        amount_rangeproof: None,
        inflation_keys_rangeproof: None,
        script_witness: stack,
        pegin_witness: vec![],
    };
    Ok((size, cost))
}

/// The verifier's per-slot witness, sized for one shape.
pub struct VerifierSlots {
    pub outputs: Vec<SlotWitness>,
    pub inputs: Vec<InputSlotWitness>,
    /// Whether the policy lists contract templates, which gives every slot the
    /// wider witness type below.
    pub contracts: bool,
    /// With contracts listed: how each output slot that pays an order of the
    /// sender's is admitted (that slot's entry in `outputs` is then `None`).
    pub out_contracts: Vec<Option<OutContract>>,
    /// With contracts listed: the terms of each input slot that spends a
    /// recognised contract owned by the sender.
    pub in_terms: Vec<Option<OrderTerms>>,
}

impl VerifierSlots {
    /// Slots for a policy that lists no contract template.
    pub fn empty(shape: Shape) -> Self {
        VerifierSlots {
            outputs: vec![None; shape.n_out],
            inputs: vec![None; shape.n_in],
            contracts: false,
            out_contracts: vec![None; shape.n_out],
            in_terms: vec![None; shape.n_in],
        }
    }

    /// Slots for `ctx`'s policy, contract templates or not.
    pub fn empty_for(ctx: &Ctx, shape: Shape) -> Self {
        let mut s = Self::empty(shape);
        s.contracts = !ctx.contracts.is_empty();
        s
    }
}

/// The sender proof the verifier needs: one membership proof for the whole
/// transfer, carrying the committed height windows.
pub fn sender_witness(ctx: &Ctx, sender: &XOnlyPublicKey) -> Result<SenderWitness, String> {
    let proof = ctx.wl_tree.prove(&sender.serialize()).ok_or_else(|| {
        format!("owner key {sender} is not in the whitelist: these coins are frozen")
    })?;
    Ok(SenderWitness {
        key: *sender,
        proof,
    })
}

/// Build the verifier witness slots for a transfer.
///
/// An A output paying the sender's own C_U is CHANGE and needs no slot witness
/// at all: the covenant recognises it by script equality against the sender it
/// already proved, and exempts it from the membership fold, the receive window
/// and the explicit-value requirement.
pub fn verifier_slots(ctx: &Ctx, built: &BuiltTransfer) -> Result<VerifierSlots, String> {
    let mut slots = VerifierSlots::empty_for(ctx, built.shape);
    let sender = built
        .a_inputs
        .first()
        .map(|(_, owner, _)| *owner)
        .ok_or("a transfer must spend at least one regulated input")?;
    let cu_sender_spk = ctx.cu_info(&sender).script_pubkey;

    for (out_idx, owner) in &built.a_outputs {
        if *out_idx == 0 || *out_idx > built.shape.n_out {
            return Err(format!(
                "A output at index {out_idx}; shape {} scans 1..={}",
                built.shape, built.shape.n_out
            ));
        }
        if built.tx.output[*out_idx].script_pubkey == cu_sender_spk {
            continue; // change: proved by the sender proof, no slot witness
        }
        let proof = ctx
            .wl_tree
            .prove(&owner.serialize())
            .ok_or_else(|| format!("recipient key {owner} is not in the whitelist"))?;
        slots.outputs[*out_idx - 1] = Some((*owner, proof));
    }
    for (in_idx, owner, outpoint) in &built.a_inputs {
        if *in_idx == 0 || *in_idx > built.shape.n_in {
            return Err(format!(
                "A input at index {in_idx}; shape {} scans 1..={} (at most {} \
                 regulated inputs per transfer)",
                built.shape,
                built.shape.n_in,
                built.shape.max_regulated_inputs()
            ));
        }
        if *owner != sender {
            return Err(format!(
                "input {in_idx} belongs to {owner}, not to {sender}: every regulated \
                 input of a transfer must have one owner"
            ));
        }
        let k = outpoint_policy_key(outpoint);
        let interval = ctx.bl_tree.prove_absent(&k).ok_or_else(|| {
            format!("outpoint {outpoint} is blacklisted: these coins are frozen")
        })?;
        slots.inputs[*in_idx - 1] = Some(interval);
    }
    Ok(slots)
}

/// Sign the fee input (P2TR key path, SIGHASH_DEFAULT).
pub fn sign_fee_input(
    net: &Net,
    tx: &mut Transaction,
    prevouts: &[TxOut],
    index: usize,
    fee_privkey: &[u8; 32],
) -> Result<(), String> {
    let secp = Secp256k1::new();
    let sk = SecretKey::from_slice(fee_privkey).map_err(|e| format!("bad fee key: {e}"))?;
    let kp = Keypair::from_secret_key(&secp, &sk);
    let (internal, _) = kp.x_only_public_key();
    let tweak = TapTweakHash::from_key_and_tweak(internal, None).to_scalar();
    let tweaked = kp
        .add_xonly_tweak(&secp, &tweak)
        .map_err(|e| format!("tweak: {e}"))?;

    let sighash = SighashCache::new(&mut *tx)
        .taproot_key_spend_signature_hash(
            index,
            &Prevouts::All(prevouts),
            SchnorrSighashType::Default,
            net.genesis,
        )
        .map_err(|e| format!("fee sighash: {e}"))?;
    let msg = Message::from_digest(sighash.to_byte_array());
    let sig = secp.sign_schnorr_no_aux_rand(&msg, &tweaked);
    tx.input[index].witness = TxInWitness {
        amount_rangeproof: None,
        inflation_keys_rangeproof: None,
        script_witness: vec![sig.as_ref().to_vec()],
        pegin_witness: vec![],
    };
    Ok(())
}

/// Per-input witness sizes of a finalized transfer, for budget reporting.
#[derive(Debug)]
pub struct WitnessReport {
    /// Which leaf of the verifier taptree spent it.
    pub shape: Shape,
    /// Verifier input's witness stack size in bytes.
    pub verifier_witness: usize,
    /// Verifier program's static cost in milli-weight-units.
    pub verifier_cost: u32,
    pub user_witnesses: Vec<usize>,
}

impl WitnessReport {
    /// Budget the verifier input buys, in weight units.
    pub fn verifier_budget(&self) -> usize {
        (budget_milliweight(self.verifier_witness) / 1000) as usize
    }

    /// Weight units the verifier program consumes (cost rounded up).
    pub fn verifier_weight(&self) -> usize {
        self.verifier_cost.div_ceil(1000) as usize
    }
}

/// One-call path: build, sign and finalize a transfer with supplied keys.
/// `validate` runs every covenant on the BitMachine before returning; pass
/// false only when constructing deliberately invalid transactions.
pub fn complete_transfer(
    ctx: &Ctx,
    req: &TransferReq,
    sender_privkey: &[u8; 32],
    fee_privkey: &[u8; 32],
    validate: bool,
) -> Result<(Transaction, WitnessReport), String> {
    // `validate == false` means "assemble what was asked for and let the node
    // judge it", so the local policy preflight is skipped along with the
    // BitMachine run. Every honest path takes the checked builder.
    let built = if validate {
        build_transfer(ctx, req)?
    } else {
        build_transfer_unchecked(ctx, req)?
    };
    let mut tx = built.tx.clone();
    let shape = built.shape;

    // User inputs: sign and attach.
    let (_, u_cb) = cu_spend_info(ctx.u_cmr(), &req.sender);
    let mut user_witnesses = Vec::new();
    for idx in &built.user_inputs {
        let env = covenant_env(
            &ctx.net,
            &built.tx,
            &built.prevouts,
            *idx,
            ctx.u_cmr(),
            u_cb.clone(),
        );
        let digest = sig_all_digest(&env);
        let (sig, signer) = sign_bip340(sender_privkey, &digest)?;
        if signer != req.sender {
            return Err(format!(
                "sender private key controls {signer}, not {}",
                req.sender
            ));
        }
        let witness = programs::user_witness(&req.sender, &sig)?;
        let size = attach_simplicity(
            &mut tx,
            *idx,
            &ctx.user,
            witness,
            validate.then_some(&env),
            &u_cb,
        )?;
        user_witnesses.push(size);
    }

    // Verifier input 0.
    let p_cmr = ctx.p_cmr(shape)?;
    let p_cb = ctx.verifier_spend().control_for(shape)?.clone();
    let sender_w = sender_witness(ctx, &req.sender)?;
    let slots = if validate {
        verifier_slots(ctx, &built)?
    } else {
        // Invalid-tx path: fill what we can, leave the rest None.
        let mut slots = VerifierSlots::empty_for(ctx, shape);
        let cu_sender_spk = ctx.cu_info(&req.sender).script_pubkey;
        for (out_idx, owner) in &built.a_outputs {
            if (1..=shape.n_out).contains(out_idx)
                && built.tx.output[*out_idx].script_pubkey != cu_sender_spk
            {
                if let Some(proof) = ctx.wl_tree.prove(&owner.serialize()) {
                    slots.outputs[*out_idx - 1] = Some((*owner, proof));
                }
            }
        }
        for (in_idx, _owner, outpoint) in &built.a_inputs {
            if (1..=shape.n_in).contains(in_idx) {
                let k = outpoint_policy_key(outpoint);
                if let Some(interval) = ctx.bl_tree.prove_absent(&k) {
                    slots.inputs[*in_idx - 1] = Some(interval);
                }
            }
        }
        slots
    };
    let p_env = covenant_env(&ctx.net, &built.tx, &built.prevouts, 0, p_cmr, p_cb.clone());
    let (verifier_witness, verifier_cost) = attach_verifier(
        &mut tx,
        ctx.verifier_for(shape)?,
        shape,
        &sender_w,
        &slots,
        validate.then_some(&p_env),
        &p_cb,
    )?;

    // Fee input.
    sign_fee_input(&ctx.net, &mut tx, &built.prevouts, built.fee_input, fee_privkey)?;

    Ok((
        tx,
        WitnessReport {
            shape,
            verifier_witness,
            verifier_cost,
            user_witnesses,
        },
    ))
}

/// One movement of the regulated asset in a transaction somebody else laid
/// out, as a signer should read it before signing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Flow {
    /// The sender's own coin, spent.
    Input { index: usize, value: u64 },
    /// Back to the sender's own C_U.
    Change { index: usize, value: u64 },
    /// To a recipient's C_U.
    Payment { index: usize, to: XOnlyPublicKey, value: u64 },
}

/// Every input and output of the regulated asset in `tx`, from the sender's
/// point of view, for a signer to read before `cosign_transfer` signs. Owners
/// of outputs are resolved against `candidates` exactly as the cosigner does.
/// What the cosigner refuses about the asset's coins is an error here too (an
/// input of it that is not the sender's, an output of it that resolves to
/// nobody, a value behind a commitment), so what is printed is what will be
/// signed, and [`reconcile_flows`] can hold the figures to each other.
pub fn regulated_flows(
    ctx: &Ctx,
    tx: &Transaction,
    prevouts: &[TxOut],
    sender: &XOnlyPublicKey,
    candidates: &[XOnlyPublicKey],
) -> Result<Vec<Flow>, String> {
    let a = ctx.params.asset_a;
    let cu_sender_spk = ctx.cu_info(sender).script_pubkey;
    let by_spk: Vec<(Script, XOnlyPublicKey)> = candidates
        .iter()
        .map(|k| (ctx.cu_info(k).script_pubkey, *k))
        .collect();
    // A value behind a commitment is not zero, and scoring it as zero would
    // print totals for a transaction whose totals are unknown. The cosigner
    // refuses one; so does the summary.
    let explicit_value = |o: &TxOut, what: &str| {
        o.value.explicit().ok_or_else(|| {
            format!(
                "{what} carries the regulated asset with a confidential value; the verifier \
                 reads explicit assets and values only"
            )
        })
    };
    let mut flows = Vec::new();
    for (index, prev) in prevouts.iter().enumerate().skip(1) {
        if prev.asset.explicit() != Some(a) {
            continue;
        }
        if prev.script_pubkey != cu_sender_spk {
            return Err(format!(
                "input {index} carries the regulated asset but is not C_U of the key given \
                 ({sender}); every regulated input of one transfer has one owner, and \
                 that owner signs"
            ));
        }
        flows.push(Flow::Input {
            index,
            value: explicit_value(prev, &format!("input {index}"))?,
        });
    }
    for (index, out) in tx.output.iter().enumerate().skip(1) {
        if out.asset.explicit() != Some(a) {
            continue;
        }
        if out.script_pubkey.is_empty() {
            return Err(format!(
                "fee output {index} carries the regulated asset; the covenant refuses to burn it"
            ));
        }
        let value = explicit_value(out, &format!("output {index}"))?;
        if out.script_pubkey == cu_sender_spk {
            flows.push(Flow::Change { index, value });
            continue;
        }
        let to = by_spk
            .iter()
            .find(|(spk, _)| *spk == out.script_pubkey)
            .map(|(_, k)| *k)
            .ok_or_else(|| {
                format!("output {index} pays the regulated asset to no candidate's C_U")
            })?;
        flows.push(Flow::Payment { index, to, value });
    }
    Ok(flows)
}

/// What a transaction moves of the regulated asset, from the sender's point of
/// view: the three figures a signer is shown.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FlowTotals {
    /// The sender's inputs.
    pub spent: u64,
    /// The payments to other owners.
    pub paid: u64,
    /// The change, back to the sender's own C_U: `spent - paid`, exactly.
    pub kept: u64,
}

/// The totals of `flows`, or an error if they do not balance.
///
/// Every input of the asset is the sender's and every output of it is change
/// or a payment, so the inputs equal the payments plus the change, to the
/// atom. A transaction where they do not is one no node accepts, and a
/// summary of it would be a guess: "kept" would be a difference the outputs do
/// not carry. The values are another party's, read from a file, so each total
/// is summed with the overflow checked and nothing is subtracted on trust.
pub fn reconcile_flows(flows: &[Flow]) -> Result<FlowTotals, String> {
    let (mut spent, mut paid, mut change) = (Vec::new(), Vec::new(), Vec::new());
    for flow in flows {
        match flow {
            Flow::Input { value, .. } => spent.push(*value),
            Flow::Payment { value, .. } => paid.push(*value),
            Flow::Change { value, .. } => change.push(*value),
        }
    }
    let spent = checked_total(spent, "the values of the sender's inputs")?;
    let paid = checked_total(paid, "the payments to other owners")?;
    let change = checked_total(change, "the outputs back to the sender")?;
    let kept = spent.checked_sub(paid).ok_or_else(|| {
        format!(
            "the transaction pays {paid} atoms of the asset to other owners and spends only \
             {spent} of the sender's: it pays out more than it takes in"
        )
    })?;
    if change != kept {
        return Err(format!(
            "the sender's inputs hold {spent} atoms of the asset and {paid} are paid to other \
             owners, which leaves {kept}, but the outputs back to the sender carry {change}: \
             the asset does not balance"
        ));
    }
    Ok(FlowTotals { spent, paid, kept })
}

/// Sign the OpenDAMP inputs of a transaction somebody else composed.
///
/// A transfer is not always this builder's to lay out. A settlement of a
/// Pignus repurchase, for one, spends the verifier at input 0 and the lender's
/// C_U at input 2 alongside two coins that are not OpenDAMP's at all -- a
/// covenant vault and the borrower's payment -- in an order the other
/// covenant dictates. What the sender of the regulated asset owes such a
/// transaction is exactly what they owe their own: a signature over each of
/// their C_U inputs, and the verifier witness that proves them and every
/// recipient. This produces both, and touches nothing else: every other
/// input's witness comes back as it went in, so a party who signed before the
/// sender loses nothing and one who signs after finds the transaction intact.
///
/// `candidates` are the keys an output of A might be paying: every key whose
/// C_U script matches an A output is the owner that output's proof names.
/// Pass the whitelist, or the recipients you know of; a key that is not
/// whitelisted cannot be proven and is reported as such.
///
/// What is checked before anything is signed, so the reason is named here
/// rather than by a node:
///   * input 0 spends the verifier of THIS policy (asset V, amount q, the
///     C_V(pi) script) and output 0 recreates it;
///   * every input carrying A is C_U(sender), and there is at least one;
///   * every output carries an explicit asset, and every output carrying A
///     pays C_U(sender) (change) or a candidate's C_U (a payment);
///   * the payments to others fit the transfer limit;
///   * `nLockTime` satisfies the sender's lockup and each recipient's receive
///     window, which the covenant checks against the height the transaction
///     claims and nothing else.
///
/// `validate` runs every covenant on the BitMachine before returning.
pub fn cosign_transfer(
    ctx: &Ctx,
    tx: &Transaction,
    prevouts: &[TxOut],
    sender_privkey: &[u8; 32],
    candidates: &[XOnlyPublicKey],
    validate: bool,
) -> Result<(Transaction, WitnessReport), String> {
    if tx.input.len() != prevouts.len() {
        return Err(format!(
            "{} inputs but {} prevouts: every input's spent output is needed to sign",
            tx.input.len(),
            prevouts.len()
        ));
    }
    if tx.input.is_empty() || tx.output.is_empty() {
        return Err("a transfer has at least one input and one output".into());
    }
    let secp = Secp256k1::new();
    let sk = SecretKey::from_slice(sender_privkey).map_err(|e| format!("bad sender key: {e}"))?;
    let sender = Keypair::from_secret_key(&secp, &sk).x_only_public_key().0;
    let shape = programs::shape_for(tx.input.len(), tx.output.len())?;
    let a = ctx.params.asset_a;
    let v = ctx.params.asset_v;
    let explicit = |o: &TxOut, what: &str| -> Result<(AssetId, u64), String> {
        match (o.asset, o.value) {
            (confidential::Asset::Explicit(asset), confidential::Value::Explicit(value)) => {
                Ok((asset, value))
            }
            _ => Err(format!(
                "{what} is confidential; the verifier reads explicit assets and values only"
            )),
        }
    };

    // Input 0 and output 0: the verifier, spent and recreated.
    let cv_spk = &ctx.cv_info().script_pubkey;
    let (in0_asset, in0_value) = explicit(&prevouts[0], "input 0")?;
    if in0_asset != v || in0_value != ctx.params.q || prevouts[0].script_pubkey != *cv_spk {
        return Err(format!(
            "input 0 is not this policy's verifier: it must spend {} atoms of the \
             verifier asset from C_V(pi) {}",
            ctx.params.q,
            hex(cv_spk.as_bytes())
        ));
    }
    let (out0_asset, out0_value) = explicit(&tx.output[0], "output 0")?;
    if out0_asset != v || out0_value != ctx.params.q || tx.output[0].script_pubkey != *cv_spk {
        return Err(
            "output 0 does not recreate the verifier: the same asset, amount and script as \
             input 0 spends"
                .into(),
        );
    }

    // The sender's inputs: every input carrying A, and they must all be theirs.
    let cu_sender_spk = ctx.cu_info(&sender).script_pubkey;
    let mut a_inputs = Vec::new();
    for (idx, prev) in prevouts.iter().enumerate().skip(1) {
        let (asset, _) = explicit(prev, &format!("input {idx}"))?;
        if asset != a {
            continue;
        }
        if prev.script_pubkey != cu_sender_spk {
            return Err(format!(
                "input {idx} carries the regulated asset but is not C_U of the key given \
                 ({sender}); every regulated input of one transfer has one owner, and \
                 that owner signs"
            ));
        }
        a_inputs.push((idx, sender, tx.input[idx].previous_output));
    }
    if a_inputs.is_empty() {
        return Err(format!(
            "no input carries the regulated asset from C_U({sender}): nothing here is \
             this key's to sign"
        ));
    }
    if a_inputs.len() > shape.max_regulated_inputs() {
        return Err(format!(
            "{} regulated inputs; shape {} takes at most {}",
            a_inputs.len(),
            shape,
            shape.max_regulated_inputs()
        ));
    }

    // The outputs of A: change to the sender, or a payment to a candidate.
    let mut by_spk: Vec<(Script, XOnlyPublicKey)> = Vec::with_capacity(candidates.len());
    for k in candidates {
        by_spk.push((ctx.cu_info(k).script_pubkey, *k));
    }
    let mut a_outputs = Vec::new();
    let mut paid_to_others: u64 = 0;
    for (idx, out) in tx.output.iter().enumerate().skip(1) {
        if out.script_pubkey.is_empty() {
            // A fee output carrying the regulated asset burns it, which the
            // covenant refuses; named here rather than by the BitMachine.
            let (asset, _) = explicit(out, &format!("fee output {idx}"))?;
            if asset == a {
                return Err(format!(
                    "fee output {idx} carries the regulated asset: a fee is paid in another \
                     asset, and the covenant refuses to burn this one"
                ));
            }
            continue;
        }
        let (asset, value) = explicit(out, &format!("output {idx}"))?;
        if asset != a {
            continue;
        }
        if out.script_pubkey == cu_sender_spk {
            a_outputs.push((idx, sender));
            continue;
        }
        let owner = by_spk
            .iter()
            .find(|(spk, _)| *spk == out.script_pubkey)
            .map(|(_, k)| *k)
            .ok_or_else(|| {
                format!(
                    "output {idx} pays the regulated asset to {}, which is no candidate's \
                     C_U: name the recipient's key, and it must be whitelisted",
                    hex(out.script_pubkey.as_bytes())
                )
            })?;
        paid_to_others = paid_to_others
            .checked_add(value)
            .ok_or("payments overflow")?;
        a_outputs.push((idx, owner));
    }
    if ctx.limit != programs::NO_LIMIT && paid_to_others > ctx.limit {
        return Err(format!(
            "this transaction pays {paid_to_others} atoms of the regulated asset to others; \
             the policy's transfer limit is {}",
            ctx.limit
        ));
    }

    // Witnesses are laid over a copy that has none: the sighash covers no
    // witness, so any party's signature already on the transaction is neither
    // consumed nor disturbed by what is added here.
    let mut bare = tx.clone();
    for input in &mut bare.input {
        input.witness = TxInWitness::default();
    }
    let built = BuiltTransfer {
        tx: bare.clone(),
        prevouts: prevouts.to_vec(),
        a_outputs,
        user_inputs: a_inputs.iter().map(|(i, _, _)| *i).collect(),
        a_inputs,
        fee_input: usize::MAX,
        shape,
    };
    let sender_w = sender_witness(ctx, &sender)?;
    let slots = verifier_slots(ctx, &built)?;
    // The windows the covenant will hold this transaction to, named here.
    let claimed = tx.lock_time.to_consensus_u32();
    if sender_w.proof.entry.send_after > claimed {
        return Err(format!(
            "the sender's lockup runs until height {}; this transaction claims {claimed} \
             through nLockTime",
            sender_w.proof.entry.send_after
        ));
    }
    for slot in slots.outputs.iter().flatten() {
        if slot.1.entry.recv_after > claimed {
            return Err(format!(
                "recipient {} cannot receive before height {}; this transaction claims \
                 {claimed} through nLockTime",
                slot.0, slot.1.entry.recv_after
            ));
        }
    }

    let mut signed = tx.clone();
    let (_, u_cb) = cu_spend_info(ctx.u_cmr(), &sender);
    let mut user_witnesses = Vec::new();
    for idx in &built.user_inputs {
        let env = covenant_env(&ctx.net, &bare, prevouts, *idx, ctx.u_cmr(), u_cb.clone());
        let digest = sig_all_digest(&env);
        let (sig, _) = sign_bip340(sender_privkey, &digest)?;
        let witness = programs::user_witness(&sender, &sig)?;
        let size = attach_simplicity(
            &mut signed,
            *idx,
            &ctx.user,
            witness,
            validate.then_some(&env),
            &u_cb,
        )?;
        user_witnesses.push(size);
    }
    let p_cmr = ctx.p_cmr(shape)?;
    let p_cb = ctx.verifier_spend().control_for(shape)?.clone();
    let p_env = covenant_env(&ctx.net, &bare, prevouts, 0, p_cmr, p_cb.clone());
    let (verifier_witness, verifier_cost) = attach_verifier(
        &mut signed,
        ctx.verifier_for(shape)?,
        shape,
        &sender_w,
        &slots,
        validate.then_some(&p_env),
        &p_cb,
    )?;
    Ok((
        signed,
        WitnessReport {
            shape,
            verifier_witness,
            verifier_cost,
            user_witnesses,
        },
    ))
}

/// Issuer operation: policy update (recreate C_V under `new_ctx`) or halt
/// (send the verifier output to `halt_spk`).
///
/// A HALT MUST BURN V. Confinement rests on an invariant no covenant can check:
/// q units of V never exist outside a verifier covenant (see the header of
/// `programs/user.simf`). Parking V at an ordinary address breaks it, and from
/// that moment whoever holds the key can place it at input zero and let any
/// holder spend their C_U with no policy applied at all. An OP_RETURN output can
/// never be an input, so a burn leaves no such output in existence and A is
/// frozen, which is what a halt is supposed to mean. `halt_to_burn` is the
/// supported path; resuming means reissuing V. V's reissuance token lives in
/// its own covenant (`sequentia/verifier-token`), which mints V only in the
/// amount q and only into the verifier covenant it last recorded, so a halt
/// records the verifier it burns ([`complete_issuer_op_recording`]) and the
/// resume restores it.
pub struct IssuerReq {
    pub verifier_outpoint: OutPoint,
    /// The context whose C_V(pi') receives V; None = halt.
    pub halt_spk: Option<Script>,
    pub fee_utxo: (OutPoint, AssetId, u64),
    pub fee_key: XOnlyPublicKey,
    pub fee_amount: u64,
    pub fee_change_spk: Script,
}

/// A provably unspendable script: a bare `OP_RETURN`. The halt target.
pub fn burn_spk() -> Script {
    Script::from(vec![0x6a])
}

impl IssuerReq {
    /// A halt that burns the verifier asset, which is the only halt that
    /// actually halts. See the note on [`complete_issuer_op`].
    pub fn halt_to_burn(
        verifier_outpoint: OutPoint,
        fee_utxo: (OutPoint, AssetId, u64),
        fee_key: XOnlyPublicKey,
        fee_amount: u64,
        fee_change_spk: Script,
    ) -> Self {
        IssuerReq {
            verifier_outpoint,
            halt_spk: Some(burn_spk()),
            fee_utxo,
            fee_key,
            fee_amount,
            fee_change_spk,
        }
    }

    /// True when this halt leaves a spendable q of V in existence, which is the
    /// one thing confinement cannot survive.
    pub fn halt_leaves_live_verifier_asset(&self) -> bool {
        match &self.halt_spk {
            None => false, // a policy update, not a halt
            Some(spk) => !spk.is_op_return(),
        }
    }
}

pub fn complete_issuer_op(
    old_ctx: &Ctx,
    new_ctx: Option<&Ctx>,
    req: &IssuerReq,
    issuer_privkey: &[u8; 32],
    fee_privkey: &[u8; 32],
) -> Result<Transaction, String> {
    issuer_op(old_ctx, new_ctx, req, None, issuer_privkey, fee_privkey).map(|(tx, _)| tx)
}

/// The coin of the verifier asset's token covenant (`sequentia/verifier-token`
/// in the `sequentia-contracts` repository), spent beside an issuer operation
/// so that it records the verifier at input 0. The covenant's own signature is
/// added afterwards by `token-covenants verifier-token record`, which checks
/// what this side cannot: that `successor_spk` is the covenant recording input
/// 0's script.
pub struct TokenRecord {
    pub outpoint: OutPoint,
    /// V's reissuance token, which the coin holds explicitly.
    pub token: AssetId,
    pub value: u64,
    /// The coin's script: the covenant recording the verifier it records now.
    pub script_pubkey: Script,
    /// The covenant recording this operation's input 0, from
    /// `token-covenants verifier-token address --verifier <C_V(pi) scriptPubKey>`.
    pub successor_spk: Script,
}

/// An issuer operation that also records the verifier it spends: the halt
/// that burns V records the verifier a resume will restore. Input 0 is the
/// verifier, signed here through G(I); input 1 is the token covenant, left
/// unsigned for `token-covenants verifier-token record`; input 2 the fee coin,
/// signed here. Output 1 is the token covenant's successor. Returns the
/// transaction and the outputs its inputs spend, in input order.
pub fn complete_issuer_op_recording(
    old_ctx: &Ctx,
    new_ctx: Option<&Ctx>,
    req: &IssuerReq,
    token: &TokenRecord,
    issuer_privkey: &[u8; 32],
    fee_privkey: &[u8; 32],
) -> Result<(Transaction, Vec<TxOut>), String> {
    issuer_op(old_ctx, new_ctx, req, Some(token), issuer_privkey, fee_privkey)
}

fn issuer_op(
    old_ctx: &Ctx,
    new_ctx: Option<&Ctx>,
    req: &IssuerReq,
    token: Option<&TokenRecord>,
    issuer_privkey: &[u8; 32],
    fee_privkey: &[u8; 32],
) -> Result<(Transaction, Vec<TxOut>), String> {
    let old_cv = old_ctx.cv_info();
    let dest_spk = match (&req.halt_spk, new_ctx) {
        (Some(spk), _) => spk.clone(),
        (None, Some(ctx)) => {
            // Checked before anything is built or signed. The sequence number
            // is the caller's to hold a published snapshot to
            // (`Ctx::check_successor`): G(I) does not read it.
            old_ctx.check_same_asset(ctx)?;
            ctx.cv_info().script_pubkey.clone()
        }
        (None, None) => return Err("issuer op needs a new policy context or a halt script".into()),
    };
    let (fee_op, fee_asset, fee_value) = req.fee_utxo.clone();
    let fee_change = change_after_fee(fee_value, req.fee_amount)?;

    let mut inputs = vec![plain_input(req.verifier_outpoint)];
    let mut prevouts = vec![explicit_out(
        old_ctx.params.asset_v,
        old_ctx.params.q,
        old_cv.script_pubkey.clone(),
    )];
    let mut outputs = vec![explicit_out(
        old_ctx.params.asset_v,
        old_ctx.params.q,
        dest_spk,
    )];
    if let Some(t) = token {
        if t.token == old_ctx.params.asset_v || t.token == fee_asset {
            return Err("the token coin must hold V's reissuance token, not V or the fee asset".into());
        }
        inputs.push(plain_input(t.outpoint));
        prevouts.push(explicit_out(t.token, t.value, t.script_pubkey.clone()));
        outputs.push(explicit_out(t.token, t.value, t.successor_spk.clone()));
    }
    let fee_index = inputs.len();
    inputs.push(plain_input(fee_op));
    prevouts.push(explicit_out(fee_asset, fee_value, p2tr_keypath_spk(&req.fee_key)));
    if fee_change > 0 {
        outputs.push(explicit_out(fee_asset, fee_change, req.fee_change_spk.clone()));
    }
    outputs.push(TxOut::new_fee(req.fee_amount, fee_asset));

    let mut tx = Transaction {
        version: 2,
        lock_time: LockTime::ZERO,
        input: inputs,
        output: outputs,
    };
    // G(I) reads no windows, so the issuer path needs no locktime.

    // Issuer leaf spend at input 0.
    let g_cb = old_ctx.verifier_spend().issuer_control.clone();
    let env = covenant_env(&old_ctx.net, &tx, &prevouts, 0, old_ctx.g_cmr(), g_cb.clone());
    let digest = sig_all_digest(&env);
    let (sig, signer) = sign_bip340(issuer_privkey, &digest)?;
    if signer != old_ctx.issuer_key {
        return Err(format!(
            "issuer private key controls {signer}, not {}",
            old_ctx.issuer_key
        ));
    }
    let witness = programs::issuer_witness(&sig)?;
    attach_simplicity(&mut tx, 0, &old_ctx.issuer, witness, Some(&env), &g_cb)?;

    // Fee input.
    let prevouts_clone = prevouts.clone();
    sign_fee_input(&old_ctx.net, &mut tx, &prevouts_clone, fee_index, fee_privkey)?;

    Ok((tx, prevouts))
}

// ------------------------------------------------------- contract spends

/// What one input carrying A is, in a transaction that lists every role. Every
/// such input belongs to the sender: their user covenant, or a recognised
/// contract they own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AInput {
    /// C_U(sender). U requires the sender's signature on it.
    User,
    /// The sender's guarded order with these terms.
    Order(OrderTerms),
}

/// What one output carrying A is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AOutput {
    /// C_U(sender): change, proven by the sender proof alone.
    Change,
    /// C_U(owner) for another whitelisted owner: a payment.
    Pay(XOnlyPublicKey),
    /// A guarded order of the sender's with these terms. It is admitted as the
    /// remainder of an order input of the transaction at the same script, or
    /// as a new order when one of the inputs is the sender's user covenant,
    /// whose program requires the sender's signature over the transaction. An
    /// order in anyone else's name is never admitted: it would let a party put
    /// the asset under a holder's name while keeping the order's proceeds.
    Order(OrderTerms),
}

/// The regulated side of a transaction somebody else laid out: the sender,
/// and the role of every input and output that carries A.
#[derive(Clone, Debug)]
pub struct PolicySpend {
    pub sender: XOnlyPublicKey,
    pub inputs: Vec<(usize, AInput)>,
    pub outputs: Vec<(usize, AOutput)>,
}

impl Ctx {
    /// The guarded order the policy recognises: A sold, guarded by q of V,
    /// owned by `owner`.
    pub fn order(&self, terms: OrderTerms, owner: &XOnlyPublicKey) -> GuardedOrderInstance {
        GuardedOrderInstance::for_policy(&self.params, terms, owner)
    }
}

/// The script the role says the coin sits at, refusing a contract this
/// policy does not list.
fn role_spk(ctx: &Ctx, owner: &XOnlyPublicKey, terms: Option<&OrderTerms>) -> Result<Script, String> {
    match terms {
        None => Ok(ctx.cu_info(owner).script_pubkey),
        Some(t) => {
            if !ctx.contracts.lists(&GUARDED_ORDER) {
                return Err(format!(
                    "this policy (seq {}) does not list {}: the asset cannot enter or leave one",
                    ctx.seq, GUARDED_ORDER.name
                ));
            }
            Ok(ctx.order(*t, owner).script_pubkey())
        }
    }
}

/// The verifier witness for `spend` in `tx`, after checking every role against
/// the transaction, so that a mistake is named here rather than by a node:
/// input 0 is this policy's verifier and output 0 recreates it; every input and
/// output carrying A has exactly one role and sits at the script that role
/// names; every owner other than the sender is whitelisted; every regulated
/// outpoint is unlisted; a fee output carries no A.
pub fn policy_slots(
    ctx: &Ctx,
    tx: &Transaction,
    prevouts: &[TxOut],
    spend: &PolicySpend,
) -> Result<(Shape, SenderWitness, VerifierSlots), String> {
    if tx.input.len() != prevouts.len() {
        return Err(format!("{} inputs but {} prevouts", tx.input.len(), prevouts.len()));
    }
    let shape = programs::shape_for(tx.input.len(), tx.output.len())?;
    let a = ctx.params.asset_a;
    let cv = ctx.cv_info();
    let v0 = &prevouts[0];
    if v0.asset.explicit() != Some(ctx.params.asset_v)
        || v0.value.explicit() != Some(ctx.params.q)
        || v0.script_pubkey != cv.script_pubkey
    {
        return Err("input 0 is not this policy's verifier".into());
    }
    let o0 = tx.output.first().ok_or("no outputs")?;
    if o0.asset.explicit() != Some(ctx.params.asset_v)
        || o0.value.explicit() != Some(ctx.params.q)
        || o0.script_pubkey != cv.script_pubkey
    {
        return Err("output 0 does not recreate the verifier".into());
    }
    let sender = spend.sender;
    let sender_w = sender_witness(ctx, &sender)?;
    let mut slots = VerifierSlots::empty_for(ctx, shape);

    let mut a_inputs = 0;
    for (i, prev) in prevouts.iter().enumerate().skip(1) {
        let role = spend.inputs.iter().find(|(j, _)| *j == i).map(|(_, r)| *r);
        let is_a = prev.asset.explicit() == Some(a);
        match (is_a, role) {
            (false, None) => continue,
            (false, Some(_)) => return Err(format!("input {i} is given a role but does not carry the regulated asset")),
            (true, None) => return Err(format!("input {i} carries the regulated asset and has no role")),
            (true, Some(role)) => {
                if i > shape.n_in {
                    return Err(format!("input {i} is past the {} slots of shape {shape}", shape.n_in));
                }
                let terms = match role {
                    AInput::User => None,
                    AInput::Order(t) => Some(t),
                };
                let want = role_spk(ctx, &sender, terms.as_ref())?;
                if prev.script_pubkey != want {
                    return Err(format!("input {i} is not at the script its role names, owned by the sender {sender}"));
                }
                let k = outpoint_policy_key(&tx.input[i].previous_output);
                let interval = ctx.bl_tree.prove_absent(&k).ok_or_else(|| {
                    format!("input {i}'s outpoint {} is blacklisted", tx.input[i].previous_output)
                })?;
                slots.inputs[i - 1] = Some(interval);
                slots.in_terms[i - 1] = terms;
                a_inputs += 1;
            }
        }
    }
    if a_inputs == 0 {
        return Err("no input carries the regulated asset; only a holder's coin advances the verifier".into());
    }

    let cu_sender = ctx.cu_info(&sender).script_pubkey;
    let signed_at = spend
        .inputs
        .iter()
        .find(|(_, r)| *r == AInput::User)
        .map(|(i, _)| *i as u32);
    for (i, out) in tx.output.iter().enumerate().skip(1) {
        let role = spend.outputs.iter().find(|(j, _)| *j == i).map(|(_, r)| *r);
        let is_a = out.asset.explicit() == Some(a);
        if out.asset.explicit().is_none() {
            return Err(format!("output {i} has a confidential asset id, which the verifier refuses"));
        }
        match (is_a, role) {
            (false, None) => continue,
            (false, Some(_)) => return Err(format!("output {i} is given a role but does not carry the regulated asset")),
            (true, None) => return Err(format!("output {i} carries the regulated asset and has no role")),
            (true, Some(role)) => {
                if out.script_pubkey.is_empty() {
                    return Err(format!("fee output {i} carries the regulated asset"));
                }
                if i > shape.n_out {
                    return Err(format!("output {i} is past the {} slots of shape {shape}", shape.n_out));
                }
                let (owner, terms) = match role {
                    AOutput::Change => (sender, None),
                    AOutput::Pay(y) => (y, None),
                    AOutput::Order(terms) => (sender, Some(terms)),
                };
                let want = role_spk(ctx, &owner, terms.as_ref())?;
                if out.script_pubkey != want {
                    return Err(format!("output {i} is not at the script its role names"));
                }
                if out.script_pubkey == cu_sender {
                    continue; // change: no slot witness
                }
                match terms {
                    None => {
                        if out.value.explicit().is_none() {
                            return Err(format!("output {i} pays another owner with a hidden value"));
                        }
                        let proof = ctx
                            .wl_tree
                            .prove(&owner.serialize())
                            .ok_or_else(|| format!("output {i}'s owner {owner} is not in the whitelist"))?;
                        slots.outputs[i - 1] = Some((owner, proof));
                    }
                    Some(t) => {
                        // The remainder of an order input at the same script, or
                        // a new order the sender signs for.
                        let continues = prevouts
                            .iter()
                            .enumerate()
                            .skip(1)
                            .find(|(_, p)| p.asset.explicit() == Some(a) && p.script_pubkey == out.script_pubkey)
                            .map(|(j, _)| j as u32);
                        slots.out_contracts[i - 1] = Some(match (continues, signed_at) {
                            (Some(j), _) => OutContract::Continues(j),
                            (None, Some(s)) => OutContract::New { signed_at: s, terms: t },
                            (None, None) => {
                                return Err(format!(
                                    "output {i} opens a new order in {sender}'s name, and nothing in this \
                                     transaction is signed by {sender}: a new order needs one of the \
                                     sender's own user-covenant coins as an input"
                                ))
                            }
                        });
                    }
                }
            }
        }
    }
    Ok((shape, sender_w, slots))
}

/// Attach the verifier's witness for `spend` to input 0 of `tx`. The verifier
/// signs nothing, so this needs no key: anyone holding the snapshot can build
/// it, a taker filling an order included. With `validate` the program is
/// pruned against `tx` and run; without it the witness is attached unpruned,
/// for a test that wants the node to do the refusing.
///
/// Returns (witness stack size in bytes, cost in milli-WU).
pub fn attach_policy_verifier(
    ctx: &Ctx,
    tx: &mut Transaction,
    prevouts: &[TxOut],
    spend: &PolicySpend,
    validate: bool,
) -> Result<(usize, u32), String> {
    let (shape, sender_w, slots) = policy_slots(ctx, tx, prevouts, spend)?;
    let p_cmr = ctx.p_cmr(shape)?;
    let p_cb = ctx.verifier_spend().control_for(shape)?.clone();
    let env = covenant_env(&ctx.net, tx, prevouts, 0, p_cmr, p_cb.clone());
    attach_verifier(
        tx,
        ctx.verifier_for(shape)?,
        shape,
        &sender_w,
        &slots,
        validate.then_some(&env),
        &p_cb,
    )
}

/// Sign the sender's C_U input `index` of `tx` and attach U's witness.
pub fn sign_user_input(
    ctx: &Ctx,
    tx: &mut Transaction,
    prevouts: &[TxOut],
    index: usize,
    sender_privkey: &[u8; 32],
) -> Result<usize, String> {
    let secp = Secp256k1::new();
    let sk = SecretKey::from_slice(sender_privkey).map_err(|e| format!("bad sender key: {e}"))?;
    let sender = Keypair::from_secret_key(&secp, &sk).x_only_public_key().0;
    let (info, u_cb) = cu_spend_info(ctx.u_cmr(), &sender);
    if prevouts[index].script_pubkey != info.script_pubkey {
        return Err(format!("input {index} is not C_U({sender})"));
    }
    let env = covenant_env(&ctx.net, tx, prevouts, index, ctx.u_cmr(), u_cb.clone());
    let (sig, _) = sign_bip340(sender_privkey, &sig_all_digest(&env))?;
    let witness = programs::user_witness(&sender, &sig)?;
    attach_simplicity(tx, index, &ctx.user, witness, Some(&env), &u_cb)
}

/// Attach a guarded order's spend to input `index` of `tx`, with no compiler:
/// the pruned program of `path` from the pinned `fills.json`, and the witness
/// the template specifies. A refund is signed by `refund_privkey`, the order's
/// owner, over the transaction's `sig_all_hash` for this input.
pub fn attach_order_spend(
    net: &Net,
    tx: &mut Transaction,
    prevouts: &[TxOut],
    index: usize,
    inst: &GuardedOrderInstance,
    path: OrderPath,
    refund_privkey: Option<&[u8; 32]>,
) -> Result<usize, String> {
    let (info, cb) = inst.spend_info();
    if prevouts[index].script_pubkey != info.script_pubkey {
        return Err(format!("input {index} is not this guarded order"));
    }
    let sig = match (path, refund_privkey) {
        (OrderPath::Refund, Some(k)) => {
            let env = covenant_env(net, tx, prevouts, index, GuardedOrderInstance::cmr(), cb.clone());
            let (sig, signer) = sign_bip340(k, &sig_all_digest(&env))?;
            if signer.serialize() != inst.refund_key {
                return Err("the refund key is not the order's owner".into());
            }
            Some(sig)
        }
        (OrderPath::Refund, None) => return Err("a refund needs the owner's key".into()),
        (_, Some(_)) => return Err("a fill signs nothing".into()),
        (_, None) => None,
    };
    let stack = crate::contracts::guarded_order_stack(inst, path, sig.as_ref())?;
    let size = stack.iter().map(Vec::len).sum();
    tx.input[index].witness = TxInWitness {
        amount_rangeproof: None,
        inflation_keys_rangeproof: None,
        script_witness: stack,
        pegin_witness: vec![],
    };
    Ok(size)
}
