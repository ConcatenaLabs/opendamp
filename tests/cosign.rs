//! Signing a transfer somebody else laid out.
//!
//! A settlement of a Pignus repurchase spends the OpenDAMP verifier and the
//! lender's C_U in a transaction the other covenant dictates the shape of.
//! `cosign_transfer` owes that transaction the same two witnesses the sender
//! owes their own transfer, and nothing else. These run every covenant on the
//! BitMachine, so a witness that passes here is one a node accepts.

use std::str::FromStr;

use opendamp::elements::secp256k1_zkp::{Keypair, Secp256k1, XOnlyPublicKey};
use opendamp::elements::{
    confidential, AssetId, BlockHash, LockTime, OutPoint, Script, Sequence, Transaction, TxIn,
    TxInWitness, TxOut, Txid,
};
use opendamp::net::Net;
use opendamp::programs::{AssetParams, Shape};
use opendamp::txbuild::{
    build_transfer, complete_transfer, cosign_transfer, reconcile_flows, regulated_flows, Ctx, Flow,
    FlowTotals, TransferReq,
};

fn key(byte: u8) -> ([u8; 32], XOnlyPublicKey) {
    let mut sk = [byte; 32];
    sk[31] = byte.wrapping_add(1);
    let secp = Secp256k1::new();
    let kp = Keypair::from_seckey_slice(&secp, &sk).expect("valid key");
    (sk, kp.x_only_public_key().0)
}

fn asset(byte: u8) -> AssetId {
    AssetId::from_slice(&[byte; 32]).unwrap()
}

fn outpoint(byte: u8, vout: u32) -> OutPoint {
    OutPoint::new(Txid::from_str(&format!("{:064x}", byte as u128)).unwrap(), vout)
}

const A: u8 = 0xaa;
const V: u8 = 0xbb;
const Q: u64 = 1000;

fn test_ctx(wl: &[XOnlyPublicKey]) -> Ctx {
    let (_, issuer) = key(9);
    let params = AssetParams { asset_a: asset(A), asset_v: asset(V), q: Q };
    let net = Net::regtest(BlockHash::from_str(&format!("{:064x}", 7u8)).unwrap());
    Ctx::new(net, params, issuer, wl, &[]).expect("programs compile")
}

fn transfer_req(sender: XOnlyPublicKey, recipient: XOnlyPublicKey) -> TransferReq {
    let (_, fee_key) = key(3);
    TransferReq {
        sender,
        sender_utxos: vec![(outpoint(0x11, 1), 50_000)],
        recipient,
        amount: 20_000,
        verifier_outpoint: outpoint(0x22, 0),
        fee_utxo: (outpoint(0x33, 0), asset(0xcc), 10_000),
        fee_key,
        fee_amount: 400,
        fee_change_spk: Script::from(vec![0x51]),
        locktime: 0,
        recipient_spk_override: None,
    }
}

fn txin(op: OutPoint) -> TxIn {
    TxIn {
        previous_output: op,
        is_pegin: false,
        script_sig: Script::new(),
        sequence: Sequence::from_consensus(0xffff_ffff),
        asset_issuance: Default::default(),
        witness: TxInWitness::default(),
    }
}

fn out(asset_byte: u8, value: u64, spk: Script) -> TxOut {
    TxOut {
        asset: confidential::Asset::Explicit(asset(asset_byte)),
        value: confidential::Value::Explicit(value),
        nonce: confidential::Nonce::Null,
        script_pubkey: spk,
        witness: Default::default(),
    }
}

fn stack_len(tx: &Transaction, idx: usize) -> usize {
    tx.input[idx].witness.script_witness.len()
}

/// Given the builder's own transfer as a foreign transaction, the cosigner
/// produces witnesses the covenants accept, and the same ones the one-call
/// path does.
#[test]
fn cosigns_the_builders_own_transfer() {
    let (alice_sk, alice) = key(1);
    let (_, bob) = key(2);
    let (fee_sk, _) = key(3);
    let ctx = test_ctx(&[alice, bob]);
    let req = transfer_req(alice, bob);
    let built = build_transfer(&ctx, &req).expect("builds");

    let (tx, report) = cosign_transfer(&ctx, &built.tx, &built.prevouts, &alice_sk, &[bob], true)
        .expect("cosigns and validates");
    assert_eq!(report.shape, built.shape);
    assert_eq!(stack_len(&tx, 0), 4, "the verifier witness is on input 0");
    for idx in &built.user_inputs {
        assert_eq!(stack_len(&tx, *idx), 4, "the user witness is on input {idx}");
    }
    assert_eq!(stack_len(&tx, built.fee_input), 0, "the fee input is not this key's to sign");

    let (full, full_report) =
        complete_transfer(&ctx, &req, &alice_sk, &fee_sk, true).expect("one-call path");
    assert_eq!(report.verifier_witness, full_report.verifier_witness);
    assert_eq!(report.verifier_cost, full_report.verifier_cost);
    assert_eq!(report.user_witnesses, full_report.user_witnesses);
    // The verifier witness carries no signature, so it is byte-for-byte the same.
    assert_eq!(
        tx.input[0].witness.script_witness, full.input[0].witness.script_witness,
        "the verifier witness does not depend on who assembled the transaction"
    );
}

/// The settlement shape: four inputs the other covenant orders, six outputs,
/// the regulated asset moving from C_U(alice) at input 2 to C_U(bob) at output
/// 2, everything else in other assets. Every witness already on the
/// transaction survives.
#[test]
fn cosigns_a_settlement_shaped_transaction() {
    let (alice_sk, alice) = key(1);
    let (_, bob) = key(2);
    let ctx = test_ctx(&[alice, bob]);
    let cv = ctx.cv_info().script_pubkey.clone();
    let cu_alice = ctx.cu_info(&alice).script_pubkey.clone();
    let cu_bob = ctx.cu_info(&bob).script_pubkey.clone();
    let vault = Script::from(vec![0x51, 0x20, 0x77]);
    let lender = Script::from(vec![0x00, 0x14, 0x11]);
    let borrower = Script::from(vec![0x00, 0x14, 0x22]);
    const D: u8 = 0xdd;
    let prevouts = vec![
        out(V, Q, cv.clone()),            // 0 the verifier
        out(D, 5_000, vault),             // 1 the bond vault, another covenant's
        out(A, 20_000, cu_alice.clone()), // 2 C_U(lender)
        out(D, 30_000, borrower.clone()), // 3 the borrower's payment
    ];
    let mut tx = Transaction {
        version: 2,
        lock_time: LockTime::ZERO,
        input: (0..4).map(|i| txin(outpoint(0x40 + i as u8, i as u32))).collect(),
        output: vec![
            out(V, Q, cv),                    // 0 the verifier, recreated
            out(D, 25_000, lender.clone()),   // 1 the debt
            out(A, 20_000, cu_bob),           // 2 the asset home
            out(D, 5_000, lender),            // 3 the bond released
            out(D, 4_500, borrower),          // 4 the borrower's change
            out(D, 500, Script::new()),       // 5 the fee
        ],
    };
    // The borrower signed first; their witness must come back untouched.
    tx.input[3].witness.script_witness = vec![vec![0xab; 64]];

    let (signed, report) = cosign_transfer(&ctx, &tx, &prevouts, &alice_sk, &[bob], true)
        .expect("a settlement is a transfer the covenants accept");
    assert_eq!(report.shape, Shape::new(3, 5), "four by six is the p4x6 leaf");
    assert_eq!(stack_len(&signed, 0), 4);
    assert_eq!(stack_len(&signed, 2), 4);
    assert_eq!(stack_len(&signed, 1), 0, "the vault is the other covenant's to witness");
    assert_eq!(
        signed.input[3].witness.script_witness,
        vec![vec![0xab; 64]],
        "a witness already on the transaction survives"
    );
    assert_eq!(report.user_witnesses.len(), 1);

    // What the signer is told they are signing is exactly what moves.
    let flows = regulated_flows(&ctx, &tx, &prevouts, &alice, &[bob]).expect("resolves");
    assert_eq!(
        flows,
        vec![
            Flow::Input { index: 2, value: 20_000 },
            Flow::Payment { index: 2, to: bob, value: 20_000 },
        ]
    );
}

/// Every refusal names what is wrong, before anything is signed.
#[test]
fn refuses_what_it_cannot_prove() {
    let (alice_sk, alice) = key(1);
    let (_, bob) = key(2);
    let (carol_sk, _carol) = key(4);
    let ctx = test_ctx(&[alice, bob]);
    let req = transfer_req(alice, bob);
    let built = build_transfer(&ctx, &req).expect("builds");

    let err = cosign_transfer(&ctx, &built.tx, &built.prevouts, &carol_sk, &[bob], true)
        .expect_err("a key that owns no input has nothing to sign");
    assert!(err.contains("not C_U of the key given"), "{err}");

    let err = cosign_transfer(&ctx, &built.tx, &built.prevouts, &alice_sk, &[], true)
        .expect_err("a recipient nobody named cannot be proven");
    assert!(err.contains("no candidate's C_U"), "{err}");

    let err = cosign_transfer(&ctx, &built.tx, &built.prevouts[1..], &alice_sk, &[bob], true)
        .expect_err("prevouts must match the inputs");
    assert!(err.contains("prevouts"), "{err}");

    // A fee output that would burn the regulated asset is named, not left to
    // the BitMachine.
    let mut burn = built.tx.clone();
    let last = burn.output.len() - 1;
    assert!(burn.output[last].script_pubkey.is_empty(), "the builder's last output is the fee");
    burn.output[last].asset = confidential::Asset::Explicit(asset(A));
    let err = cosign_transfer(&ctx, &burn, &built.prevouts, &alice_sk, &[bob], true)
        .expect_err("a fee in the regulated asset burns it");
    assert!(err.contains("fee output") && err.contains("regulated asset"), "{err}");
    let err = regulated_flows(&ctx, &burn, &built.prevouts, &alice, &[bob])
        .expect_err("the summary refuses it the same way");
    assert!(err.contains("fee output"), "{err}");

    // A verifier of some other policy: same asset, different whitelist.
    let other = test_ctx(&[alice]);
    let err = cosign_transfer(&other, &built.tx, &built.prevouts, &alice_sk, &[bob], true)
        .expect_err("input 0 is another policy's verifier");
    assert!(err.contains("not this policy's verifier"), "{err}");
}

/// A lockup or a receive window the transaction does not claim through
/// nLockTime is refused by name rather than by the BitMachine.
#[test]
fn names_the_window_a_locktime_misses() {
    use opendamp::dmt::Entry;
    let (alice_sk, alice) = key(1);
    let (_, bob) = key(2);
    let (_, issuer) = key(9);
    let params = AssetParams { asset_a: asset(A), asset_v: asset(V), q: Q };
    let net = Net::regtest(BlockHash::from_str(&format!("{:064x}", 7u8)).unwrap());
    let entries = vec![
        Entry::unrestricted(alice.serialize()),
        Entry { key: bob.serialize(), send_after: 0, recv_after: 500 },
    ];
    let ctx = Ctx::with_policy(net, params, issuer, entries, &[], opendamp::programs::NO_LIMIT, 0)
        .expect("compiles");
    let mut req = transfer_req(alice, bob);
    req.locktime = 500;
    let built = build_transfer(&ctx, &req).expect("builds");
    cosign_transfer(&ctx, &built.tx, &built.prevouts, &alice_sk, &[bob], true)
        .expect("claiming the height satisfies the window");

    // The same transaction, composed by somebody who claimed no height.
    let mut early = built.tx.clone();
    early.lock_time = LockTime::ZERO;
    let err = cosign_transfer(&ctx, &early, &built.prevouts, &alice_sk, &[bob], true)
        .expect_err("bob cannot receive yet");
    assert!(err.contains("cannot receive before height 500"), "{err}");
}

/// The three figures a signer is shown are held to each other before any of
/// them is shown: the sender's inputs equal the payments plus the change, to
/// the atom. "Kept" is never a difference the outputs do not carry, and never
/// a negative one rounded to zero.
#[test]
fn the_figures_a_signer_is_shown_must_balance() {
    let (_, bob) = key(2);
    let (_, carol) = key(4);
    let input = |value| Flow::Input { index: 1, value };
    let change = |value| Flow::Change { index: 2, value };
    let pay = |value| Flow::Payment { index: 1, to: bob, value };
    let totals = |spent, paid, kept| FlowTotals { spent, paid, kept };

    assert_eq!(
        reconcile_flows(&[input(50_000), pay(20_000), change(30_000)]).unwrap(),
        totals(50_000, 20_000, 30_000)
    );
    // Several of each, a spend with no change, a consolidation that pays nobody.
    let several = [
        input(30_000),
        input(20_000),
        pay(15_000),
        Flow::Payment { index: 3, to: carol, value: 5_000 },
        change(10_000),
        change(20_000),
    ];
    assert_eq!(reconcile_flows(&several).unwrap(), totals(50_000, 20_000, 30_000));
    assert_eq!(reconcile_flows(&[input(7), pay(7)]).unwrap(), totals(7, 7, 0));
    assert_eq!(reconcile_flows(&[input(7), change(7)]).unwrap(), totals(7, 0, 7));
    assert_eq!(reconcile_flows(&[]).unwrap(), totals(0, 0, 0));
    assert_eq!(
        reconcile_flows(&[input(u64::MAX), pay(u64::MAX - 1), change(1)]).unwrap(),
        totals(u64::MAX, u64::MAX - 1, 1)
    );

    // More paid out than spent. A saturating difference would call this
    // "0 kept" and go on to sign.
    for flows in [
        vec![input(50_000), pay(50_001)],
        vec![input(50_000), pay(60_000), change(0)],
        vec![input(50_000), pay(30_000), Flow::Payment { index: 3, to: carol, value: 30_000 }],
        vec![pay(1)],
    ] {
        let e = reconcile_flows(&flows).unwrap_err();
        assert!(e.contains("pays out more than it takes in"), "{e}");
    }

    // Change that is not what is left, in either direction, or that is there
    // when nothing is left, or missing when something is.
    for (flows, left, carried) in [
        (vec![input(50_000), pay(20_000), change(30_001)], 30_000u64, 30_001u64),
        (vec![input(50_000), pay(20_000), change(29_999)], 30_000, 29_999),
        (vec![input(50_000), pay(50_000), change(1)], 0, 1),
        (vec![input(50_000), pay(20_000)], 30_000, 0),
        (vec![change(5)], 0, 5),
    ] {
        let e = reconcile_flows(&flows).unwrap_err();
        assert!(e.contains("the asset does not balance"), "{e}");
        assert!(
            e.contains(&format!("leaves {left}, but the outputs back to the sender carry {carried}")),
            "{e}"
        );
    }

    // No total wraps into one that balances.
    let half = 1u64 << 63;
    for (flows, what) in [
        (vec![input(half), input(half), pay(0)], "the values of the sender's inputs"),
        (vec![input(5), pay(half), pay(half + 5)], "the payments to other owners"),
        (vec![input(5), change(half), change(half + 5)], "the outputs back to the sender"),
    ] {
        let e = reconcile_flows(&flows).unwrap_err();
        assert!(e.contains(what) && e.contains("overflow a u64"), "{e}");
    }
}

/// A transaction another party laid out, and the values beside it in the file,
/// are read as they stand: one edited so that it no longer balances is caught
/// from the flows, and what the cosigner would refuse about the asset's coins
/// is refused by the summary too, never scored as zero or left out.
#[test]
fn a_transaction_that_does_not_balance_is_caught_from_its_flows() {
    let (_, alice) = key(1);
    let (_, bob) = key(2);
    let ctx = test_ctx(&[alice, bob]);
    let built = build_transfer(&ctx, &transfer_req(alice, bob)).expect("builds");
    let output_of = |owner: XOnlyPublicKey| {
        built.a_outputs.iter().find(|(_, k)| *k == owner).map(|(i, _)| *i).expect("an output of A")
    };
    let (payment, change) = (output_of(bob), output_of(alice));
    let spent_input = built.user_inputs[0];
    let reconciled = |tx: &Transaction, prevouts: &[TxOut]| {
        reconcile_flows(&regulated_flows(&ctx, tx, prevouts, &alice, &[bob]).expect("resolves"))
    };

    assert_eq!(
        reconciled(&built.tx, &built.prevouts).unwrap(),
        FlowTotals { spent: 50_000, paid: 20_000, kept: 30_000 }
    );

    let mut overpaid = built.tx.clone();
    overpaid.output[payment].value = confidential::Value::Explicit(50_001);
    let e = reconciled(&overpaid, &built.prevouts).unwrap_err();
    assert!(e.contains("pays 50001 atoms") && e.contains("spends only 50000"), "{e}");

    let mut padded = built.tx.clone();
    padded.output[change].value = confidential::Value::Explicit(30_001);
    let e = reconciled(&padded, &built.prevouts).unwrap_err();
    assert!(e.contains("the asset does not balance"), "{e}");

    // The file understates the coin being spent.
    let mut understated = built.prevouts.clone();
    understated[spent_input].value = confidential::Value::Explicit(40_000);
    let e = reconciled(&built.tx, &understated).unwrap_err();
    assert!(e.contains("the asset does not balance"), "{e}");

    // A value behind a commitment is unknown, not zero.
    let commitment = confidential::Value::new_confidential_from_assetid(
        &Secp256k1::new(),
        30_000,
        asset(A),
        confidential::ValueBlindingFactor::from_slice(&[0x11; 32]).unwrap(),
        confidential::AssetBlindingFactor::from_slice(&[0xee; 32]).unwrap(),
    );
    let mut blinded = built.tx.clone();
    blinded.output[change].value = commitment;
    let e = regulated_flows(&ctx, &blinded, &built.prevouts, &alice, &[bob]).unwrap_err();
    assert!(e.contains(&format!("output {change}")) && e.contains("confidential value"), "{e}");
    let mut blinded_coin = built.prevouts.clone();
    blinded_coin[spent_input].value = commitment;
    let e = regulated_flows(&ctx, &built.tx, &blinded_coin, &alice, &[bob]).unwrap_err();
    assert!(e.contains(&format!("input {spent_input}")) && e.contains("confidential value"), "{e}");

    // A coin of the asset that is not the signer's is not left out of the sum.
    let e = regulated_flows(&ctx, &built.tx, &built.prevouts, &bob, &[alice, bob]).unwrap_err();
    assert!(e.contains("not C_U of the key given"), "{e}");
}

/// `opendamp transfer-cosign`, the built binary: a transaction whose figures do
/// not balance is refused before the signer is told what they are signing, and
/// before anything is signed.
#[test]
fn the_tool_refuses_to_summarise_or_sign_a_transaction_that_does_not_balance() {
    use std::path::PathBuf;
    use std::process::Command;

    /// The issuer of the example snapshots, and the sender of the example request.
    const ISSUER: &str = "56b328b30c8bf5839e24058747879408bdb36241dc9c2e7c619faa12b2920967";
    const SENDER_SK: &str = "0101010101010101010101010101010101010101010101010101010101010101";
    const RECIPIENT: &str = "4d4b6cd1361032ca9bd2aeb9d900aa4d45d9ead80ac9423374c451a7254d0766";
    let example = |name: &str| {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("examples").join(name).to_str().unwrap().to_string()
    };
    let snapshot = example("snapshot-seq0.json");
    let run = |args: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_opendamp"))
            .args(args)
            .args(["--snapshot", &snapshot, "--issuer-key", ISSUER])
            .output()
            .unwrap();
        (
            out.status.success(),
            String::from_utf8(out.stdout).unwrap(),
            String::from_utf8(out.stderr).unwrap(),
        )
    };

    // The example transfer, laid out by the tool: 500,000,000 atoms spent,
    // 200,000,000 paid, 300,000,000 back.
    let (ok, stdout, stderr) = run(&["transfer-build", "--request", &example("transfer-request.json")]);
    assert!(ok, "{stderr}");
    let built: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    let tx: Transaction = opendamp::elements::encode::deserialize(
        &opendamp::hexutil::unhex(built["unsigned_tx"].as_str().unwrap()).unwrap(),
    )
    .unwrap();
    let a_output = |owner: &str| {
        built["a_outputs"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["owner"] == owner)
            .map(|o| o["output"].as_u64().unwrap() as usize)
            .expect("an output of the asset")
    };
    let sender = built["whitelist_proofs"]["sender"]["key"].as_str().unwrap().to_string();
    let (payment, change) = (a_output(RECIPIENT), a_output(&sender));
    let spent_input = built["user_inputs"][0]["input"].as_u64().unwrap() as usize;

    let dir = std::env::temp_dir().join(format!("opendamp-cosign-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let cosign = |name: &str, tx: &Transaction, prevouts: &serde_json::Value| {
        let file = dir.join(format!("{name}.json"));
        let doc = serde_json::json!({
            "tx": opendamp::hexutil::hex(&opendamp::elements::encode::serialize(tx)),
            "prevouts": prevouts,
        });
        std::fs::write(&file, doc.to_string()).unwrap();
        let result = run(&[
            "transfer-cosign",
            "--transaction",
            file.to_str().unwrap(),
            "--sender-privkey",
            SENDER_SK,
        ]);
        let _ = std::fs::remove_file(&file);
        result
    };

    let (ok, stdout, stderr) = cosign("as-built", &tx, &built["prevouts"]);
    assert!(ok, "{stderr}");
    assert!(
        stderr.contains("500000000 atoms spent, 200000000 paid to others, 300000000 kept"),
        "{stderr}"
    );
    let signed: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_ne!(signed["tx"], built["unsigned_tx"], "the sender's witnesses are attached");

    let with_value = |output: usize, value: u64| {
        let mut tx = tx.clone();
        tx.output[output].value = confidential::Value::Explicit(value);
        tx
    };
    let mut understated = built["prevouts"].clone();
    understated[spent_input]["value"] = serde_json::json!(400_000_000u64);
    let cases = [
        (
            "overpaid",
            cosign("overpaid", &with_value(payment, 500_000_001), &built["prevouts"]),
            "pays out more than it takes in",
        ),
        (
            "padded-change",
            cosign("padded-change", &with_value(change, 300_000_001), &built["prevouts"]),
            "the asset does not balance",
        ),
        (
            "short-change",
            cosign("short-change", &with_value(change, 299_999_999), &built["prevouts"]),
            "the asset does not balance",
        ),
        (
            "understated-coin",
            cosign("understated-coin", &tx, &understated),
            "the asset does not balance",
        ),
    ];
    for (what, (ok, stdout, stderr), why) in cases {
        assert!(!ok, "{what}: signed a transaction that does not balance:\n{stdout}");
        assert!(stderr.contains(why), "{what}: {stderr}");
        assert!(stdout.is_empty(), "{what}: {stdout}");
        // Refused before the signer is told anything about it.
        assert!(!stderr.contains("signing as"), "{what}: {stderr}");
        assert!(!stderr.contains("atoms of the asset from"), "{what}: {stderr}");
    }
    let _ = std::fs::remove_dir(&dir);
}
