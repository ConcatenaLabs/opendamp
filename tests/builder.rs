//! Builder-side refusals: the two places the transfer builder used to wave
//! through a transaction the covenant would then reject for reasons its error
//! message never mentioned.

use std::str::FromStr;

use opendamp::elements::secp256k1_zkp::{Keypair, Secp256k1, XOnlyPublicKey};
use opendamp::elements::{confidential, AssetId, BlockHash, OutPoint, Script, Txid};
use opendamp::net::Net;
use opendamp::programs::{AssetParams, Shape, CANONICAL};
use opendamp::txbuild::{
    build_transfer, build_transfer_unchecked, checked_total, complete_issuer_op, payments_to_others, Ctx,
    IssuerReq, TransferReq,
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
    OutPoint::new(
        Txid::from_str(&format!("{:064x}", byte as u128)).unwrap(),
        vout,
    )
}

fn test_ctx(wl: &[XOnlyPublicKey]) -> Ctx {
    let (_, issuer) = key(9);
    let params = AssetParams {
        asset_a: asset(0xaa),
        asset_v: asset(0xbb),
        q: 1000,
    };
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

/// The builder must refuse a transaction wider than every leaf in the menu,
/// naming the reason.
///
/// It used to define `N_MAX_INPUTS` and never check it, unlike `N_MAX_OUTPUTS`
/// which was checked. The result was that a transfer spending too many
/// regulated inputs built cleanly, passed slot assembly, and then died in the
/// BitMachine with `covenant execution failed` -- a message that says nothing
/// about the bound it broke.
#[test]
fn build_refuses_a_transaction_no_leaf_can_spend() {
    let (_, alice) = key(1);
    let (_, bob) = key(2);
    let ctx = test_ctx(&[alice, bob]);
    let mut req = transfer_req(alice, bob);

    // The widest leaf takes five inputs: the verifier, three regulated and a
    // fee. Four regulated inputs is one too many.
    req.sender_utxos = (1..=4).map(|i| (outpoint(0x11, i), 50_000)).collect();
    req.amount = 10_000;
    let err = build_transfer(&ctx, &req)
        .err()
        .map(|e| e.to_string())
        .unwrap_or_default();
    assert!(
        err.contains("exceeds every verifier shape"),
        "the builder must name the bound rather than failing in the BitMachine: {err}"
    );

    // Three regulated inputs still fits, on the widest leaf.
    req.sender_utxos = (1..=3).map(|i| (outpoint(0x11, i), 50_000)).collect();
    let built = build_transfer(&ctx, &req).expect("three regulated inputs fit");
    assert_eq!(built.shape, Shape::new(4, 6));

    // And one fits on the canonical leaf, which is the point of the menu.
    req.sender_utxos = vec![(outpoint(0x11, 1), 50_000)];
    let built = build_transfer(&ctx, &req).expect("the ordinary case");
    assert_eq!(built.shape, CANONICAL);
}

/// A payment to another owner with a blinded value must be refused by name.
///
/// `payments_to_others` used to read it as `.explicit().unwrap_or(0)`, so a
/// blinded payment scored zero: the limit preflight passed a transfer the
/// covenant refuses outright, and reported an under-limit total for a
/// transaction whose real total it could not see.
#[test]
fn a_blinded_payment_is_refused_rather_than_counted_as_zero() {
    let (_, alice) = key(1);
    let (_, bob) = key(2);
    let ctx = test_ctx(&[alice, bob]);
    let req = transfer_req(alice, bob);
    let mut built = build_transfer(&ctx, &req).expect("builds");

    // A real Pedersen commitment, so the test exercises the same shape a blinded
    // transaction actually carries rather than an arbitrary 33 bytes.
    let commitment = |v: u64, tag: u8| {
        let secp = Secp256k1::new();
        confidential::Value::new_confidential_from_assetid(
            &secp,
            v,
            asset(0xaa),
            opendamp::elements::confidential::ValueBlindingFactor::from_slice(&[tag; 32]).unwrap(),
            opendamp::elements::confidential::AssetBlindingFactor::from_slice(&[tag ^ 0xff; 32])
                .unwrap(),
        )
    };

    // Blind the payment's value, leaving its asset id explicit.
    let paid_idx = built
        .a_outputs
        .iter()
        .find(|(_, owner)| *owner == bob)
        .map(|(i, _)| *i)
        .expect("the payment output");
    built.tx.output[paid_idx].value = commitment(20_000, 0x11);

    let err = payments_to_others(alice, &built).err().unwrap_or_default();
    assert!(
        err.contains("blinded value"),
        "a blinded payment must be named, not scored as zero: {err}"
    );

    // Change, by contrast, may stay blinded: it is not a payment to anyone else
    // and the covenant never reads its value.
    let change_idx = built
        .a_outputs
        .iter()
        .find(|(_, owner)| *owner == alice)
        .map(|(i, _)| *i)
        .expect("the change output");
    built.tx.output[paid_idx].value = confidential::Value::Explicit(20_000);
    built.tx.output[change_idx].value = commitment(30_000, 0x22);
    assert_eq!(
        payments_to_others(alice, &built).unwrap(),
        20_000,
        "blinded change must be permitted and must not count"
    );
}

/// A halt that parks the verifier asset at a spendable address is the one way
/// to break the invariant confinement rests on, so the request type names it.
#[test]
fn a_halt_that_parks_the_verifier_asset_is_flagged() {
    use opendamp::txbuild::burn_spk;
    let (_, fee_key) = key(3);
    let burn = IssuerReq::halt_to_burn(
        outpoint(0x22, 0),
        (outpoint(0x33, 0), asset(0xcc), 10_000),
        fee_key,
        400,
        Script::from(vec![0x51]),
    );
    assert!(!burn.halt_leaves_live_verifier_asset());
    assert_eq!(burn.halt_spk.as_ref().unwrap(), &burn_spk());

    let parked = IssuerReq {
        halt_spk: Some(Script::from(vec![0x51, 0x20].into_iter().chain([0u8; 32]).collect::<Vec<u8>>())),
        ..burn
    };
    assert!(
        parked.halt_leaves_live_verifier_asset(),
        "parking q of V at a spendable address leaves a standing bypass of the \
         whole policy, and the caller has to be able to see that"
    );

    // A policy update is not a halt and leaves the verifier where it belongs.
    let update = IssuerReq {
        halt_spk: None,
        ..parked
    };
    assert!(!update.halt_leaves_live_verifier_asset());
}

/// Input values come from a request, and their total must not wrap.
///
/// Summed without a check, two coins of `2^63` total zero in a release build
/// and `2^63 + 2^63 + 50_000` totals 50,000: the first refuses a funded
/// transfer for the wrong reason, and the second passes the funding check and
/// lays out a transaction whose change is whatever the wrapped total leaves.
/// Neither is a transaction a node would accept, and neither should be built.
#[test]
fn build_refuses_input_values_whose_total_overflows() {
    let (_, alice) = key(1);
    let (_, bob) = key(2);
    let ctx = test_ctx(&[alice, bob]);
    let half = 1u64 << 63;

    let wraps_to = |values: &[u64]| values.iter().fold(0u64, |acc, v| acc.wrapping_add(*v));
    for values in [
        vec![half, half],                 // wraps to 0: under the amount
        vec![half, half, 50_000],         // wraps to 50,000: over the amount
        vec![u64::MAX, 20_001],           // wraps to exactly the amount
        vec![u64::MAX, 1],                // the smallest overflow there is
    ] {
        let mut req = transfer_req(alice, bob);
        req.sender_utxos = values
            .iter()
            .enumerate()
            .map(|(i, v)| (outpoint(0x11, i as u32), *v))
            .collect();
        for build in [build_transfer, build_transfer_unchecked] {
            let err = build(&ctx, &req).err().unwrap_or_else(|| {
                panic!("values {values:?} wrap to {} and were built", wraps_to(&values))
            });
            assert!(err.contains("overflow a u64"), "{values:?}: {err}");
        }
    }

    // The largest total that does fit is still a transfer, change and all.
    let mut req = transfer_req(alice, bob);
    req.sender_utxos = vec![(outpoint(0x11, 0), u64::MAX - 1), (outpoint(0x11, 1), 1)];
    let built = build_transfer(&ctx, &req).expect("a total of u64::MAX fits");
    let change = built
        .a_outputs
        .iter()
        .find(|(_, owner)| *owner == alice)
        .map(|(i, _)| built.tx.output[*i].value.explicit().unwrap())
        .expect("change");
    assert_eq!(change, u64::MAX - req.amount);
}

#[test]
fn build_refuses_to_spend_more_than_the_inputs_hold() {
    let (_, alice) = key(1);
    let (_, bob) = key(2);
    let ctx = test_ctx(&[alice, bob]);

    let mut req = transfer_req(alice, bob);
    req.amount = 50_001;
    let err = build_transfer(&ctx, &req).err().unwrap();
    assert!(err.contains("hold 50000 atoms of A, need 50001"), "{err}");

    // No coins at all is a total of zero, not an error of its own.
    req.sender_utxos.clear();
    let err = build_transfer(&ctx, &req).err().unwrap();
    assert!(err.contains("hold 0 atoms of A"), "{err}");

    // Spending exactly what is there leaves no change output.
    let mut req = transfer_req(alice, bob);
    req.amount = 50_000;
    let built = build_transfer(&ctx, &req).expect("an exact spend");
    assert_eq!(built.a_outputs.len(), 1);
}

/// A fee larger than the coin that pays it is refused by the transfer builder
/// and by the issuer's, never subtracted.
#[test]
fn a_fee_larger_than_its_coin_is_refused() {
    let (_, alice) = key(1);
    let (_, bob) = key(2);
    let ctx = test_ctx(&[alice, bob]);

    let mut req = transfer_req(alice, bob);
    req.fee_amount = 10_001;
    let err = build_transfer(&ctx, &req).err().unwrap();
    assert!(err.contains("holds 10000 atoms, less than the fee of 10001"), "{err}");
    req.fee_amount = u64::MAX;
    assert!(build_transfer(&ctx, &req).is_err());

    // The whole coin as the fee is allowed, and leaves no fee change.
    req.fee_amount = 10_000;
    let built = build_transfer(&ctx, &req).expect("the whole coin as fee");
    assert_eq!(built.tx.output.len(), 4, "verifier, payment, change, fee");

    let (issuer_sk, _) = key(9);
    let (fee_sk, fee_key) = key(3);
    let halt = IssuerReq::halt_to_burn(
        outpoint(0x22, 0),
        (outpoint(0x33, 0), asset(0xcc), 10_000),
        fee_key,
        10_001,
        Script::from(vec![0x51]),
    );
    let err = complete_issuer_op(&ctx, None, &halt, &issuer_sk, &fee_sk).err().unwrap();
    assert!(err.contains("holds 10000 atoms, less than the fee of 10001"), "{err}");
}

/// An update moves the verifier between two versions of one asset's policy on
/// one chain. A next policy that differs in what the asset's contract fixes, or
/// in the chain, compiles to a verifier the coin it is handed does not answer
/// to; the builder refuses it before it builds or signs, and names the member.
#[test]
fn an_update_to_another_assets_policy_is_refused_before_anything_is_signed() {
    use opendamp::dmt::Entry;
    use opendamp::programs::NO_LIMIT;
    let (issuer_sk, issuer) = key(9);
    let (_, other_issuer) = key(8);
    let (fee_sk, fee_key) = key(3);
    let (_, alice) = key(1);
    let params = AssetParams { asset_a: asset(0xaa), asset_v: asset(0xbb), q: 1000 };
    let genesis = |b: u8| BlockHash::from_str(&format!("{:064x}", b)).unwrap();
    let net = Net::regtest(genesis(7));
    let policy = |net: Net, params: AssetParams, issuer: XOnlyPublicKey, seq: u64| {
        Ctx::with_policy(net, params, issuer, vec![Entry::unrestricted(alice.serialize())], &[], NO_LIMIT, seq)
            .expect("programs compile")
    };
    let current = policy(net, params, issuer, 4);
    let req = IssuerReq {
        verifier_outpoint: outpoint(0x22, 0),
        halt_spk: None,
        fee_utxo: (outpoint(0x33, 0), asset(0xcc), 10_000),
        fee_key,
        fee_amount: 400,
        fee_change_spk: Script::from(vec![0x51]),
    };

    let strangers = [
        ("asset", policy(net, AssetParams { asset_a: asset(0xab), ..params }, issuer, 5)),
        ("verifier_asset", policy(net, AssetParams { asset_v: asset(0xbc), ..params }, issuer, 5)),
        ("q", policy(net, AssetParams { q: 1001, ..params }, issuer, 5)),
        ("issuer_update_key", policy(net, params, other_issuer, 5)),
        ("a network whose addresses read", policy(Net::mainnet(genesis(7)), params, issuer, 5)),
        ("genesis", policy(Net::regtest(genesis(8)), params, issuer, 5)),
    ];
    for (what, next) in &strangers {
        let refusals = [
            current.check_same_asset(next),
            current.check_successor(next),
            complete_issuer_op(&current, Some(next), &req, &issuer_sk, &fee_sk).map(drop),
        ];
        for refusal in refusals {
            let e = refusal.expect_err(what);
            assert!(e.contains(&format!("the next policy states {what} ")), "{what}: {e}");
        }
    }

    // The next version of the same policy is what an update is for.
    let next = policy(net, params, issuer, 5);
    current.check_successor(&next).expect("seq 5 follows seq 4");
    let tx = complete_issuer_op(&current, Some(&next), &req, &issuer_sk, &fee_sk).expect("the update");
    assert_eq!(tx.output[0].script_pubkey, next.cv_info().script_pubkey);

    // A halt names no next policy, and is held to none.
    let halt = IssuerReq { halt_spk: Some(opendamp::txbuild::burn_spk()), ..req };
    complete_issuer_op(&current, None, &halt, &issuer_sk, &fee_sk).expect("the halt");
}

/// `seq` increments by one on every update: the version a publisher will take
/// next, and no other, follows the current one.
#[test]
fn only_the_next_sequence_number_succeeds_a_policy() {
    let (_, issuer) = key(9);
    let (_, alice) = key(1);
    let params = AssetParams { asset_a: asset(0xaa), asset_v: asset(0xbb), q: 1000 };
    let net = Net::regtest(BlockHash::from_str(&format!("{:064x}", 7u8)).unwrap());
    let at = |seq: u64| {
        let entries = vec![opendamp::dmt::Entry::unrestricted(alice.serialize())];
        Ctx::with_policy(net, params, issuer, entries, &[], opendamp::programs::NO_LIMIT, seq)
            .expect("programs compile")
    };
    let current = at(4);
    current.check_successor(&at(5)).expect("seq 5 follows seq 4");
    // The same version again, a rollback, a skipped version.
    for seq in [4, 3, 0, 6] {
        let next = at(seq);
        current.check_same_asset(&next).expect("the same asset, whatever its seq");
        let e = current.check_successor(&next).expect_err("not the next version");
        assert!(
            e.contains(&format!("the next policy is seq {seq} and the current one seq 4")),
            "{e}"
        );
    }
    // The last sequence number has no successor, and does not wrap to one.
    let last = at(u64::MAX);
    assert!(last.check_successor(&at(0)).is_err());
    assert!(last.check_successor(&current).is_err());
}

#[test]
fn checked_total_sums_or_names_what_overflowed() {
    assert_eq!(checked_total([], "values").unwrap(), 0);
    assert_eq!(checked_total([1, 2, 3], "values").unwrap(), 6);
    assert_eq!(checked_total([u64::MAX - 1, 1], "values").unwrap(), u64::MAX);
    let err = checked_total([u64::MAX, 1], "the coin values").unwrap_err();
    assert!(err.starts_with("the coin values overflow a u64"), "{err}");
    // Overflow anywhere in the list, whatever follows it.
    assert!(checked_total([u64::MAX, 1, 0, 0], "values").is_err());
    assert!(checked_total([1, u64::MAX, u64::MAX, 2], "values").is_err());
}
