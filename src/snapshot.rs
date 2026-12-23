//! Authenticating a published policy snapshot (`SPEC-dmt-v1.md` section 10).
//!
//! A snapshot decides which covenant every address derives from: change its
//! `verifier_asset`, its `q` or one whitelist entry and `C_U(owner)` is a
//! different script, one whose coins answer to a policy the issuer never
//! published. The recomputed roots and `pi` show a document is internally
//! consistent; only the issuer's signature shows it is the issuer's.
//!
//! The issuer signs, with the update key and under BIP340,
//!
//! ```text
//! msg = H_"OpenDAMP/snapshot/v1"( SHA256(canonical bytes) )
//! ```
//!
//! where `H_tag(m) = SHA256(SHA256(tag) || SHA256(tag) || m)` and the canonical
//! bytes are the document as published: no `issuer_sig`, none of the members a
//! derivation carries beside the snapshot ([`UNSIGNED_MEMBERS`]), every
//! object's keys in ascending bytewise order, no whitespace. This is the
//! serialization `openampd` content-addresses a snapshot by, so a document it
//! published verifies here byte for byte.
//!
//! Everything works on the parsed document rather than on a typed view of it,
//! so the bytes that are verified are the bytes that are interpreted: a caller
//! parses the text once, authenticates that value, and reads its fields from
//! the same value.

use std::str::FromStr;

use serde_json::Value;
use simplicityhl::elements::hashes::{sha256, Hash, HashEngine};
use simplicityhl::elements::secp256k1_zkp::schnorr::Signature;
use simplicityhl::elements::secp256k1_zkp::{Message, Secp256k1, XOnlyPublicKey};

use crate::hexutil::{hex, unhex};
use crate::txbuild::sign_bip340;

/// The tagged-hash domain of the message an issuer signs.
pub const SIG_TAG: &str = "OpenDAMP/snapshot/v1";

/// The member holding the issuer's signature, as 64-byte hex.
pub const ISSUER_SIG: &str = "issuer_sig";

/// The member naming the issuer's update key, as x-only hex.
pub const ISSUER_UPDATE_KEY: &str = "issuer_update_key";

/// Top-level members that are not part of what the issuer signs: the signature
/// itself, and the three things a derivation needs that the published snapshot
/// does not carry. The signature therefore says nothing about them. The key is
/// checked by what it verifies, and a wrong network or genesis yields
/// signatures no node on the right chain accepts.
pub const UNSIGNED_MEMBERS: [&str; 4] = [ISSUER_SIG, ISSUER_UPDATE_KEY, "network", "genesis"];

/// What a document's signature establishes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Authenticity {
    /// `issuer_sig` verifies under the key the caller pinned, which the
    /// document names as its issuer: the issuer published this policy.
    Pinned,
    /// `issuer_sig` verifies, but only under the key the document itself
    /// names. Whoever wrote the document chose both, so this shows the
    /// document is intact and nothing about who wrote it.
    SelfSigned(XOnlyPublicKey),
    /// The document carries no signature.
    Unsigned,
}

/// The canonical bytes of a snapshot document: what the issuer's signature
/// covers and what the snapshot is content-addressed by.
///
/// A snapshot states hex strings, identifiers and whole numbers. A document
/// holding anything else (a fraction, or a string a JSON writer would have to
/// escape) has no canonical form and is refused, so two implementations can
/// never disagree about the bytes a signature covers.
pub fn canonical_bytes(doc: &Value) -> Result<Vec<u8>, String> {
    let members = doc.as_object().ok_or("a snapshot is a JSON object")?;
    let mut out = Vec::new();
    write_object(
        members.iter().filter(|(k, _)| !UNSIGNED_MEMBERS.contains(&k.as_str())),
        &mut out,
    )?;
    Ok(out)
}

/// `SHA256(canonical bytes)`: the hash a snapshot is published under.
pub fn content_hash(doc: &Value) -> Result<[u8; 32], String> {
    Ok(sha256::Hash::hash(&canonical_bytes(doc)?).to_byte_array())
}

/// The 32-byte message the issuer signs.
pub fn sig_message(doc: &Value) -> Result<[u8; 32], String> {
    let tag = sha256::Hash::hash(SIG_TAG.as_bytes());
    let mut eng = sha256::Hash::engine();
    eng.input(tag.as_ref());
    eng.input(tag.as_ref());
    eng.input(&content_hash(doc)?);
    Ok(sha256::Hash::from_engine(eng).to_byte_array())
}

/// The issuer's signature over `doc`, as the hex `issuer_sig` holds, and the
/// key that made it. Any signature already in the document is not covered and
/// plays no part.
pub fn sign(doc: &Value, issuer_privkey: &[u8; 32]) -> Result<(String, XOnlyPublicKey), String> {
    let (sig, key) = sign_bip340(issuer_privkey, &sig_message(doc)?)?;
    Ok((hex(&sig), key))
}

/// The key a document names as its issuer.
pub fn issuer_update_key(doc: &Value) -> Result<XOnlyPublicKey, String> {
    let named = doc
        .get(ISSUER_UPDATE_KEY)
        .and_then(Value::as_str)
        .ok_or("the snapshot names no issuer_update_key")?;
    XOnlyPublicKey::from_str(named.trim()).map_err(|e| format!("bad issuer_update_key {named}: {e}"))
}

/// The signature a document carries, if it carries one. An unsigned genesis
/// snapshot is published with an empty `issuer_sig`, which reads as none.
///
/// A signature is exactly 128 hexadecimal digits and nothing else: no `0x`
/// before them and no whitespace around them. That is what the publishing
/// server's decoder takes, so a document one implementation reads as signed
/// is never one the other refuses as malformed.
fn issuer_sig(doc: &Value) -> Result<Option<Signature>, String> {
    let text = match doc.get(ISSUER_SIG) {
        None | Some(Value::Null) => return Ok(None),
        Some(Value::String(s)) if s.is_empty() => return Ok(None),
        Some(Value::String(s)) => s,
        Some(other) => return Err(format!("issuer_sig is 64-byte hex, got {other}")),
    };
    if text.len() != 128 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!(
            "issuer_sig is 64-byte hex, 128 hexadecimal digits and nothing else, got {text:?}"
        ));
    }
    let bytes = unhex(text).map_err(|e| format!("issuer_sig is 64-byte hex: {e}"))?;
    Signature::from_slice(&bytes)
        .map(Some)
        .map_err(|_| format!("issuer_sig is 64-byte hex, got {} bytes", bytes.len()))
}

/// Check a document's signature, and say what it establishes.
///
/// `pinned` is the issuer update key as the caller knows it from somewhere
/// other than the document (the asset's registry contract commits to it). With
/// one, the document must name that key. A signature that is present must
/// verify under the key the document names, pinned or not: a document whose
/// signature does not cover it is refused whatever the caller is willing to
/// accept, because it is not the document anybody signed.
///
/// A missing signature and a self-signed document are reported, not refused:
/// whether either is acceptable is the caller's decision.
pub fn authenticate(doc: &Value, pinned: Option<&XOnlyPublicKey>) -> Result<Authenticity, String> {
    let named = issuer_update_key(doc)?;
    if let Some(pinned) = pinned {
        if named != *pinned {
            return Err(format!(
                "the snapshot names {named} as its issuer_update_key, not the issuer key {pinned} \
                 it is checked against: it is another issuer's policy, or not the issuer's at all"
            ));
        }
    }
    let Some(sig) = issuer_sig(doc)? else {
        return Ok(Authenticity::Unsigned);
    };
    let msg = Message::from_digest(sig_message(doc)?);
    Secp256k1::verification_only()
        .verify_schnorr(&sig, &msg, &named)
        .map_err(|_| {
            format!(
                "issuer_sig is not {named}'s signature over this snapshot: the document was \
                 changed after it was signed, or was never signed by that key"
            )
        })?;
    Ok(match pinned {
        Some(_) => Authenticity::Pinned,
        None => Authenticity::SelfSigned(named),
    })
}

fn write_object<'a>(
    members: impl Iterator<Item = (&'a String, &'a Value)>,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    let mut members: Vec<_> = members.collect();
    members.sort_unstable_by(|a, b| a.0.cmp(b.0));
    out.push(b'{');
    for (i, (key, value)) in members.into_iter().enumerate() {
        if i > 0 {
            out.push(b',');
        }
        write_string(key, out)?;
        out.push(b':');
        write_value(value, out)?;
    }
    out.push(b'}');
    Ok(())
}

fn write_value(value: &Value, out: &mut Vec<u8>) -> Result<(), String> {
    match value {
        Value::Null => out.extend_from_slice(b"null"),
        Value::Bool(b) => out.extend_from_slice(if *b { b"true" } else { b"false" }),
        Value::Number(n) => match (n.as_u64(), n.as_i64()) {
            (Some(u), _) => out.extend_from_slice(u.to_string().as_bytes()),
            (None, Some(i)) => out.extend_from_slice(i.to_string().as_bytes()),
            (None, None) => {
                return Err(format!(
                    "a snapshot states whole numbers only; {n} has no canonical form"
                ))
            }
        },
        Value::String(s) => write_string(s, out)?,
        Value::Array(items) => {
            out.push(b'[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                write_value(item, out)?;
            }
            out.push(b']');
        }
        Value::Object(members) => write_object(members.iter(), out)?,
    }
    Ok(())
}

/// A string is written as it stands between quotes, which is only one
/// encoding when nothing in it needs an escape. JSON writers disagree about
/// the rest (which characters to escape, and how), so the rest is refused.
fn write_string(s: &str, out: &mut Vec<u8>) -> Result<(), String> {
    let plain = |b: u8| matches!(b, 0x20..=0x7e) && !matches!(b, b'"' | b'\\' | b'<' | b'>' | b'&');
    if !s.bytes().all(plain) {
        return Err(format!(
            "a snapshot states hex strings and plain identifiers; {s:?} has no canonical form"
        ));
    }
    out.push(b'"');
    out.extend_from_slice(s.as_bytes());
    out.push(b'"');
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use simplicityhl::elements::secp256k1_zkp::Keypair;

    /// The fixed snapshot `openampd` pins its serialization with, in the bytes
    /// and under the hash its own test suite asserts
    /// (`openampd/internal/damp/snapshot_test.go`).
    const GOLDEN_CANONICAL: &str = r#"{"asset":"1111111111111111111111111111111111111111111111111111111111111111","pi":"7bdf6d16e0972d0d5324cdc78c3dd4b6553e5c3c50fb17d33e67ecc1917863e5","predicates":{"blacklist":{"entries":["dead7603eb8f756e0eb3afc21be8c6595b9be48c0f362de122dbb649f2005aad"],"root":"499599756f50dd571eafdf0eba9cf6cd40a549934f23c98721c6b03e7e02657e"},"limit":500000,"whitelist":{"entries":["5555555555555555555555555555555555555555555555555555555555555555"],"root":"fb2b848c2ac275155613e3c9f01a2dac9d04e52ad0882fd40bc5e93c1f44fe2d"},"windows":null},"prev_pi":null,"q":1000,"seq":0,"tree":"dmt-v1","v":1,"verifier_asset":"9999999999999999999999999999999999999999999999999999999999999999"}"#;
    const GOLDEN_HASH: &str = "165420c88662e76ab319d09b88b02f38290efc27f5bd50cf08a3e61d3777c998";

    const ISSUER_SK: [u8; 32] = [9; 32];

    fn public_key(sk: &[u8; 32]) -> XOnlyPublicKey {
        Keypair::from_seckey_slice(&Secp256k1::new(), sk)
            .unwrap()
            .x_only_public_key()
            .0
    }

    fn issuer() -> XOnlyPublicKey {
        public_key(&ISSUER_SK)
    }

    fn other_issuer() -> ([u8; 32], XOnlyPublicKey) {
        let sk = [10; 32];
        (sk, public_key(&sk))
    }

    /// The golden snapshot as a derivation reads it: the issuer's key and the
    /// network beside it, unsigned.
    fn derive_doc() -> Value {
        let mut doc: Value = serde_json::from_str(GOLDEN_CANONICAL).unwrap();
        doc[ISSUER_UPDATE_KEY] = json!(issuer().to_string());
        doc["network"] = json!("testnet");
        doc
    }

    fn signed_doc() -> Value {
        let mut doc = derive_doc();
        let (sig, key) = sign(&doc, &ISSUER_SK).unwrap();
        assert_eq!(key, issuer());
        doc[ISSUER_SIG] = json!(sig);
        doc
    }

    #[test]
    fn canonical_bytes_and_hash_match_the_publishing_server() {
        let doc: Value = serde_json::from_str(GOLDEN_CANONICAL).unwrap();
        assert_eq!(String::from_utf8(canonical_bytes(&doc).unwrap()).unwrap(), GOLDEN_CANONICAL);
        assert_eq!(hex(&content_hash(&doc).unwrap()), GOLDEN_HASH);
    }

    #[test]
    fn member_order_whitespace_and_unsigned_members_do_not_move_the_bytes() {
        // The same document pretty-printed with its members reversed at every
        // level, carrying a signature and everything a derivation adds.
        let reordered = r#"{
            "verifier_asset": "9999999999999999999999999999999999999999999999999999999999999999",
            "v": 1, "tree": "dmt-v1", "seq": 0, "q": 1000, "prev_pi": null,
            "predicates": {
                "windows": null,
                "whitelist": {
                    "root": "fb2b848c2ac275155613e3c9f01a2dac9d04e52ad0882fd40bc5e93c1f44fe2d",
                    "entries": ["5555555555555555555555555555555555555555555555555555555555555555"]
                },
                "limit": 500000,
                "blacklist": {
                    "root": "499599756f50dd571eafdf0eba9cf6cd40a549934f23c98721c6b03e7e02657e",
                    "entries": ["dead7603eb8f756e0eb3afc21be8c6595b9be48c0f362de122dbb649f2005aad"]
                }
            },
            "pi": "7bdf6d16e0972d0d5324cdc78c3dd4b6553e5c3c50fb17d33e67ecc1917863e5",
            "network": "regtest", "genesis": "00", "issuer_update_key": "ab", "issuer_sig": "cd",
            "asset": "1111111111111111111111111111111111111111111111111111111111111111"
        }"#;
        let doc: Value = serde_json::from_str(reordered).unwrap();
        assert_eq!(String::from_utf8(canonical_bytes(&doc).unwrap()).unwrap(), GOLDEN_CANONICAL);
        assert_eq!(hex(&content_hash(&doc).unwrap()), GOLDEN_HASH);
    }

    #[test]
    fn only_top_level_members_are_left_unsigned() {
        // A member named like an unsigned one, but nested, is signed content.
        let mut doc = derive_doc();
        let before = content_hash(&doc).unwrap();
        doc["predicates"]["network"] = json!("regtest");
        assert_ne!(content_hash(&doc).unwrap(), before);
    }

    #[test]
    fn the_message_is_the_tagged_hash_of_the_content_hash() {
        let doc = derive_doc();
        let tag = sha256::Hash::hash(b"OpenDAMP/snapshot/v1").to_byte_array();
        let mut preimage = Vec::new();
        preimage.extend_from_slice(&tag);
        preimage.extend_from_slice(&tag);
        preimage.extend_from_slice(&unhex(GOLDEN_HASH).unwrap());
        assert_eq!(
            sig_message(&doc).unwrap(),
            sha256::Hash::hash(&preimage).to_byte_array()
        );
        // Pinned, so a change to the tag or the construction is a visible break.
        assert_eq!(
            hex(&sig_message(&doc).unwrap()),
            "bff956ac8cddaa6a272e6232b7bc881092a689acf2a2826f1635f320da5704fa"
        );
    }

    #[test]
    fn a_valid_signature_authenticates_under_the_pinned_key() {
        let doc = signed_doc();
        assert_eq!(authenticate(&doc, Some(&issuer())).unwrap(), Authenticity::Pinned);
    }

    #[test]
    fn without_a_pinned_key_a_valid_signature_is_only_self_signed() {
        let doc = signed_doc();
        assert_eq!(authenticate(&doc, None).unwrap(), Authenticity::SelfSigned(issuer()));
    }

    #[test]
    fn a_missing_signature_is_reported_as_unsigned() {
        let doc = derive_doc();
        assert_eq!(authenticate(&doc, None).unwrap(), Authenticity::Unsigned);
        assert_eq!(authenticate(&doc, Some(&issuer())).unwrap(), Authenticity::Unsigned);
        // The two ways a document says it has none.
        for none in [json!(null), json!("")] {
            let mut doc = derive_doc();
            doc[ISSUER_SIG] = none;
            assert_eq!(authenticate(&doc, Some(&issuer())).unwrap(), Authenticity::Unsigned);
        }
    }

    #[test]
    fn a_tampered_verifier_asset_or_q_is_refused() {
        let pinned = issuer();
        let mut swapped_verifier = signed_doc();
        swapped_verifier["verifier_asset"] = json!("77".repeat(32));
        let mut swapped_q = signed_doc();
        swapped_q["q"] = json!(1001);
        for doc in [swapped_verifier, swapped_q] {
            // Refused with the key pinned, and refused without it: a signature
            // that does not cover the document is never merely "unverified".
            for pin in [Some(&pinned), None] {
                let e = authenticate(&doc, pin).unwrap_err();
                assert!(e.contains("changed after it was signed"), "{e}");
            }
        }
    }

    #[test]
    fn every_signed_member_is_covered() {
        let pinned = issuer();
        let edits: [(&str, fn(&mut Value)); 9] = [
            ("asset", |d| d["asset"] = json!("22".repeat(32))),
            ("pi", |d| d["pi"] = json!("33".repeat(32))),
            ("seq", |d| d["seq"] = json!(1)),
            ("prev_pi", |d| d["prev_pi"] = json!("44".repeat(32))),
            ("limit", |d| d["predicates"]["limit"] = json!(null)),
            ("a whitelist entry", |d| {
                d["predicates"]["whitelist"]["entries"][0] = json!("66".repeat(32))
            }),
            ("an added whitelist entry", |d| {
                d["predicates"]["whitelist"]["entries"]
                    .as_array_mut()
                    .unwrap()
                    .push(json!("66".repeat(32)))
            }),
            ("a blacklist entry removed", |d| {
                d["predicates"]["blacklist"]["entries"] = json!([])
            }),
            ("a contract list added", |d| {
                d["predicates"]["contracts"] = json!(["88".repeat(32)])
            }),
        ];
        for (what, edit) in edits {
            let mut doc = signed_doc();
            edit(&mut doc);
            assert!(authenticate(&doc, Some(&pinned)).is_err(), "{what} is not covered");
        }
    }

    #[test]
    fn a_damaged_or_malformed_signature_is_refused() {
        let pinned = issuer();
        let good = signed_doc();
        let sig = good[ISSUER_SIG].as_str().unwrap().to_string();

        let mut flipped = good.clone();
        let mut bytes = unhex(&sig).unwrap();
        bytes[10] ^= 1;
        flipped[ISSUER_SIG] = json!(hex(&bytes));
        assert!(authenticate(&flipped, Some(&pinned)).is_err());

        for bad in [json!(&sig[..126]), json!("zz"), json!(7), json!([sig])] {
            let mut doc = good.clone();
            doc[ISSUER_SIG] = bad;
            for pin in [Some(&pinned), None] {
                let e = authenticate(&doc, pin).unwrap_err();
                assert!(e.contains("issuer_sig is 64-byte hex"), "{e}");
            }
        }
    }

    /// The signature is read as the publishing server reads it: 128 hex digits
    /// and nothing else. A valid signature dressed in anything a lenient
    /// decoder would strip is a malformed one, not a signed document.
    #[test]
    fn a_signature_is_128_hex_digits_and_nothing_else() {
        let pinned = issuer();
        let good = signed_doc();
        let sig = good[ISSUER_SIG].as_str().unwrap().to_string();
        assert_eq!(sig.len(), 128);

        let dressed = [
            ("a 0x prefix", format!("0x{sig}")),
            ("a 0X prefix", format!("0X{sig}")),
            ("a 0x prefix in place of a byte", format!("0x{}", &sig[2..])),
            ("a leading space", format!(" {sig}")),
            ("a trailing space", format!("{sig} ")),
            ("a trailing newline", format!("{sig}\n")),
            ("a leading tab", format!("\t{sig}")),
            ("whitespace in place of a byte", format!(" {} ", &sig[2..])),
            ("a space inside", format!("{} {}", &sig[..64], &sig[64..])),
            ("a sign", format!("+{}", &sig[1..])),
            ("one digit too many", format!("{sig}0")),
            ("one byte too many", format!("{sig}00")),
            ("one digit too few", sig[..127].to_string()),
            ("a digit outside ASCII", format!("{}\u{ff11}", &sig[..125])),
        ];
        for (what, bad) in dressed {
            let mut doc = good.clone();
            doc[ISSUER_SIG] = json!(bad);
            for pin in [Some(&pinned), None] {
                let e = authenticate(&doc, pin).expect_err(what);
                assert!(e.contains("issuer_sig is 64-byte hex"), "{what}: {e}");
            }
        }

        // Either case of a digit is the same digit, as it is to the server.
        let mut upper = good.clone();
        upper[ISSUER_SIG] = json!(sig.to_ascii_uppercase());
        assert_eq!(authenticate(&upper, Some(&pinned)).unwrap(), Authenticity::Pinned);
    }

    #[test]
    fn swapping_the_key_and_the_signature_together_needs_no_pin_to_pass_and_a_pin_to_catch() {
        // What an attacker who can rewrite the file does: a policy of their
        // own, their own key named as the issuer, signed with it.
        let (their_sk, their_key) = other_issuer();
        let mut doc = derive_doc();
        doc["verifier_asset"] = json!("77".repeat(32));
        doc[ISSUER_UPDATE_KEY] = json!(their_key.to_string());
        doc[ISSUER_SIG] = json!(sign(&doc, &their_sk).unwrap().0);

        // Intact, and that is all the signature can say on its own.
        assert_eq!(authenticate(&doc, None).unwrap(), Authenticity::SelfSigned(their_key));
        let e = authenticate(&doc, Some(&issuer())).unwrap_err();
        assert!(e.contains("not the issuer key"), "{e}");
    }

    #[test]
    fn a_signature_by_another_key_is_refused() {
        // The issuer's key is named, but somebody else signed.
        let (their_sk, _) = other_issuer();
        let mut doc = derive_doc();
        doc[ISSUER_SIG] = json!(sign(&doc, &their_sk).unwrap().0);
        for pin in [Some(&issuer()), None] {
            assert!(authenticate(&doc, pin).is_err());
        }
    }

    #[test]
    fn a_document_naming_no_usable_issuer_key_is_refused() {
        let mut missing = signed_doc();
        missing.as_object_mut().unwrap().remove(ISSUER_UPDATE_KEY);
        assert!(authenticate(&missing, None).unwrap_err().contains("names no issuer_update_key"));
        let mut bad = signed_doc();
        bad[ISSUER_UPDATE_KEY] = json!("00".repeat(32));
        assert!(authenticate(&bad, None).unwrap_err().contains("bad issuer_update_key"));
    }

    #[test]
    fn what_has_no_single_encoding_has_no_canonical_form() {
        for (what, value) in [
            ("a fraction", json!(1.5)),
            ("an escape", json!("line\nbreak")),
            ("a quote", json!("a\"b")),
            ("a character writers escape differently", json!("a<b")),
            ("a character outside ASCII", json!("caf\u{e9}")),
        ] {
            let mut doc = derive_doc();
            doc["prev_pi"] = value;
            let e = canonical_bytes(&doc).unwrap_err();
            assert!(e.contains("no canonical form"), "{what}: {e}");
            // And so nothing signed can be claimed for it.
            doc[ISSUER_SIG] = json!("ab".repeat(64));
            assert!(authenticate(&doc, None).is_err(), "{what}");
        }
        assert!(canonical_bytes(&json!([1, 2])).is_err());
    }

    #[test]
    fn whole_numbers_are_written_in_plain_decimal() {
        let doc = json!({"a": u64::MAX, "b": -3, "c": 0});
        assert_eq!(
            String::from_utf8(canonical_bytes(&doc).unwrap()).unwrap(),
            r#"{"a":18446744073709551615,"b":-3,"c":0}"#
        );
    }
}
