//! The transaction encoding is Sequentia's: an asset issuance carries one
//! extra byte, the asset's denomination (decimal places), after the inflation
//! keys. Stock rust-elements has no such byte, so a Sequentia issuance would not
//! parse with it. These tests fail unless the crate is built against the
//! Sequentia build of `elements` (the `[patch.crates-io]` in Cargo.toml).
//!
//! The regtest suite (`tests/regtest.rs`, proof 0) parses an issuance the node
//! itself made; this test needs no node.
//!
//! The block header is Sequentia's too: it carries the Bitcoin anchor and, from
//! the proof-of-stake finality height on, a round witness after its proof.

use opendamp::elements::confidential;
use opendamp::elements::hashes::Hash as _;
use opendamp::elements::encode::{deserialize, serialize};
use opendamp::elements::{
    AssetIssuance, BlockHeader, OutPoint, Script, Sequence, Transaction, TxIn, TxInWitness,
};
use opendamp::hexutil::unhex;

fn issuance_tx(denomination: u8) -> Transaction {
    let issuance = AssetIssuance {
        asset_blinding_nonce: opendamp::elements::secp256k1_zkp::ZERO_TWEAK,
        asset_entropy: [7; 32],
        amount: confidential::Value::Explicit(123_456),
        inflation_keys: confidential::Value::Explicit(1),
        denomination,
    };
    Transaction {
        version: 2,
        lock_time: opendamp::elements::LockTime::ZERO,
        input: vec![TxIn {
            // Not the null (coinbase) outpoint, whose index carries no issuance flag.
            previous_output: OutPoint::new(opendamp::elements::Txid::all_zeros(), 1),
            is_pegin: false,
            script_sig: Script::new(),
            sequence: Sequence::MAX,
            asset_issuance: issuance,
            witness: TxInWitness::default(),
        }],
        output: vec![],
    }
}

#[test]
fn issuance_denomination_round_trips() {
    for d in [0u8, 2, 8] {
        let tx = issuance_tx(d);
        let bytes = serialize(&tx);
        let back: Transaction = deserialize(&bytes).expect("a Sequentia issuance parses");
        assert_eq!(back.input[0].asset_issuance.denomination, d);
        assert_eq!(serialize(&back), bytes, "re-serialises byte for byte");
    }
}

#[test]
fn issuance_carries_the_denomination_byte() {
    // Two issuances differing only in denomination differ in exactly one byte,
    // the one after the inflation keys; the null default is 8.
    let a = serialize(&issuance_tx(2));
    let b = serialize(&issuance_tx(8));
    assert_eq!(a.len(), b.len());
    let diffs: Vec<usize> = (0..a.len()).filter(|&i| a[i] != b[i]).collect();
    assert_eq!(diffs.len(), 1, "only the denomination byte differs");
    assert_eq!((a[diffs[0]], b[diffs[0]]), (2, 8));
    assert_eq!(AssetIssuance::null().denomination, 8);
}

#[test]
fn stock_layout_does_not_parse_as_sequentia() {
    // The same issuance with the denomination byte removed, as stock Elements
    // would write it, is not a Sequentia transaction.
    let mut bytes = serialize(&issuance_tx(2));
    let at = (0..bytes.len())
        .find(|&i| bytes[i] == 2 && serialize(&issuance_tx(3))[i] == 3)
        .expect("denomination byte");
    bytes.remove(at);
    assert!(deserialize::<Transaction>(&bytes).is_err());
}

/// Block 265,500 of the Sequentia testnet, the first whose header carries a
/// finality round witness: 114 bytes after the proof, outside the block hash.
/// A build of `elements` that stops reading at the proof takes the witness for
/// the start of the block's transactions and fails on every block from there.
#[test]
fn a_header_past_the_finality_height_parses_with_its_round_witness() {
    const HEADER_265500: &str = "\
         0000002093f42d8a90b187469e2f1bba3aeec26744181d87b191ae5a9f103ef2\
         562a0da0afee7b81f1753f211232162d9af4883f0ca3afd17196b4ac70737b5b\
         cd2cc1d039122b6b1c0d0400818f0200015832d5d8f12d16b1789fcbb50f4123\
         7c5b2939a85056aeffaeda0e00000000235221026ae9311ddfc97c4b3de9e93b\
         290957b24aa955e20a7e77e4da40d8a04e2d2da2b24630440220775fa7577a1f\
         7390c40a710293783ab508611dbd96f3053e9029392ffc87eb6a0220710bd559\
         8dd544edfb745e37c9186f0504c5fb92a6bf5dee833521119acb538804010000\
         004c608620b2176043f5e04080406b61dc2161305450c7452c23b4c31a9ba265\
         8fe3e089f3d002361a393641d471cad8e201110ebe4e9e4ca307372e77eb8deb\
         aa682f9b18068da85b1bda2807c4cad41147ad10336645438034392088bd36f7\
         ecd6a4021d0f6072030161c55b3c97ba1375497be5d91c2716f409efdf45c735\
         8a2b2cb75f554df6c603ecdeacb9531954280f61ca54609310430a2539ac6811\
         2768bb1a85f0328c011bda68c9c4e6aff55da2a1b4f87b111f9b123ae553b3e1\
         6c9e8c6087048c1ff37f4b1f37b751b5eb0cf69eeb158caf9fd3";
    let bytes = unhex(HEADER_265500).unwrap();
    let header: BlockHeader = deserialize(&bytes).expect("a header with a round witness parses");
    assert_eq!(header.height, 265_500);
    assert_eq!(
        header.block_hash().to_string(),
        "52bb8db79ccd8407aa72f5d1d14a02da7b4ed31d8bdfa79528331103e4adafae"
    );
    assert_eq!(header.pos_witness.as_ref().map(Vec::len), Some(114));
    assert_eq!(serialize(&header), bytes, "re-serialises byte for byte");

    // The witness is not part of what the block hash commits to.
    let mut stripped = header.clone();
    stripped.pos_witness = Some(Vec::new());
    assert_eq!(stripped.block_hash(), header.block_hash());
    assert_eq!(serialize(&stripped).len(), bytes.len() - 114);
}
