//! Every command that reads a snapshot authenticates it first: the issuer's
//! signature (`SPEC-dmt-v1.md` section 10) against a key pinned on the command
//! line, or an explicit `--allow-unsigned-snapshot`. A signature that is
//! present and does not cover the document is refused whatever is allowed.
//! These run the built binary; `src/snapshot.rs` tests the signature itself.

use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

use opendamp::elements::secp256k1_zkp::{Keypair, Secp256k1, XOnlyPublicKey};
use opendamp::snapshot::{self, Authenticity};
use serde_json::{json, Value};

/// The issuer of the example snapshots: a published test key.
const ISSUER_SK: [u8; 32] = [9; 32];
/// Somebody who is not the issuer.
const OTHER_SK: [u8; 32] = [10; 32];

const ALLOW: &str = "--allow-unsigned-snapshot";

fn hex(bytes: &[u8]) -> String {
    opendamp::hexutil::hex(bytes)
}

fn public_key(sk: &[u8; 32]) -> XOnlyPublicKey {
    Keypair::from_seckey_slice(&Secp256k1::new(), sk)
        .unwrap()
        .x_only_public_key()
        .0
}

fn issuer() -> String {
    public_key(&ISSUER_SK).to_string()
}

fn example_path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("examples").join(name)
}

fn example(name: &str) -> Value {
    serde_json::from_str(&std::fs::read_to_string(example_path(name)).unwrap()).unwrap()
}

/// The seq 0 example as published: signed by the issuer.
fn signed() -> Value {
    example("snapshot-seq0.json")
}

fn without_sig(mut doc: Value) -> Value {
    doc.as_object_mut().unwrap().remove("issuer_sig");
    doc
}

/// A document on disk for the length of a test.
struct TempFile(PathBuf);

impl TempFile {
    fn new(contents: &Value) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!("opendamp-snapauth-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(format!("{}.json", NEXT.fetch_add(1, Ordering::Relaxed)));
        std::fs::write(&path, serde_json::to_vec(contents).unwrap()).unwrap();
        TempFile(path)
    }

    fn path(&self) -> &str {
        self.0.to_str().unwrap()
    }
}

impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

struct Run {
    ok: bool,
    stdout: String,
    stderr: String,
}

fn run(args: &[&str]) -> Run {
    let out = Command::new(env!("CARGO_BIN_EXE_opendamp")).args(args).output().unwrap();
    Run {
        ok: out.status.success(),
        stdout: String::from_utf8(out.stdout).unwrap(),
        stderr: String::from_utf8(out.stderr).unwrap(),
    }
}

/// `opendamp <command> --snapshot <doc> <args>`.
fn with_snapshot(command: &str, doc: &Value, args: &[&str]) -> Run {
    let file = TempFile::new(doc);
    let mut all = vec![command, "--snapshot", file.path()];
    all.extend_from_slice(args);
    run(&all)
}

fn derive(doc: &Value, args: &[&str]) -> Run {
    with_snapshot("derive", doc, args)
}

#[track_caller]
fn refused(run: &Run, why: &str) {
    assert!(!run.ok, "expected a refusal ({why}), got:\n{}", run.stdout);
    assert!(run.stderr.contains(why), "expected {why:?} in:\n{}", run.stderr);
    assert!(run.stdout.is_empty(), "a refused command printed:\n{}", run.stdout);
}

#[track_caller]
fn accepted(run: &Run) {
    assert!(run.ok, "{}", run.stderr);
}

/// The address `derive` prints for the verifier covenant.
fn verifier_address(derived: &str) -> &str {
    derived
        .lines()
        .find_map(|l| l.strip_prefix("C_V(pi)   "))
        .map(str::trim)
        .unwrap_or_else(|| panic!("no C_V(pi) address in {derived}"))
}

/// The examples are what the README runs commands against, so they are in the
/// published form, signature and all, and stay that way when they are edited.
#[test]
fn the_examples_carry_their_issuers_signature() {
    for name in ["snapshot-seq0.json", "snapshot-seq1.json", "snapshot-contracts.json"] {
        let doc = example(name);
        let (sig, key) = snapshot::sign(&doc, &ISSUER_SK).unwrap();
        assert_eq!(doc["issuer_update_key"], json!(key.to_string()), "{name}");
        assert_eq!(doc["issuer_sig"], json!(sig), "{name}: re-sign it (opendamp snapshot-sign)");
        assert_eq!(snapshot::authenticate(&doc, Some(&key)).unwrap(), Authenticity::Pinned);
    }
}

#[test]
fn a_signed_snapshot_reads_against_its_pinned_issuer_key() {
    let run = derive(&signed(), &["--issuer-key", &issuer()]);
    accepted(&run);
    assert!(run.stderr.is_empty(), "an authenticated snapshot needs no remark: {}", run.stderr);
    assert!(verifier_address(&run.stdout).starts_with("tb1p"), "{}", run.stdout);
}

#[test]
fn without_a_pinned_key_nothing_is_authenticated_and_the_command_stops() {
    // Signed, but only the document says by whom.
    let run = derive(&signed(), &[]);
    refused(&run, "the snapshot is not authenticated");
    assert!(run.stderr.contains("the issuer_update_key the document itself names"), "{}", run.stderr);

    // Unsigned, with nothing said about it.
    let unsigned = without_sig(signed());
    refused(&derive(&unsigned, &[]), "it carries no issuer_sig");

    // Pinning a key does not conjure a signature.
    refused(&derive(&unsigned, &["--issuer-key", &issuer()]), "it carries no issuer_sig");
    for none in [json!(null), json!("")] {
        let mut doc = signed();
        doc["issuer_sig"] = none;
        refused(&derive(&doc, &["--issuer-key", &issuer()]), "it carries no issuer_sig");
    }
}

#[test]
fn the_opt_out_is_explicit_and_says_what_it_waives() {
    let unsigned = without_sig(signed());
    let pinned = derive(&signed(), &["--issuer-key", &issuer()]);
    accepted(&pinned);

    let run = derive(&unsigned, &[ALLOW]);
    accepted(&run);
    assert!(run.stderr.contains("is used unauthenticated"), "{}", run.stderr);
    assert!(run.stderr.contains("carries no issuer_sig"), "{}", run.stderr);
    assert_eq!(run.stdout, pinned.stdout, "the same policy derives the same addresses");

    // The key can still be pinned for a draft that is not signed yet.
    let run = derive(&unsigned, &[ALLOW, "--issuer-key", &issuer()]);
    accepted(&run);
    assert!(run.stderr.contains("is used unauthenticated"), "{}", run.stderr);

    // Signed, no key pinned, allowed: the signature is still checked, and the
    // remark says how little that shows.
    let run = derive(&signed(), &[ALLOW]);
    accepted(&run);
    assert!(run.stderr.contains("the document itself names"), "{}", run.stderr);

    // A switch takes no value.
    let file = TempFile::new(&unsigned);
    refused(&run_derive_raw(&[file.path(), ALLOW, "yes"]), "expected a --flag, got yes");
}

fn run_derive_raw(args: &[&str]) -> Run {
    let mut all = vec!["derive", "--snapshot"];
    all.extend_from_slice(args);
    run(&all)
}

/// The two members that decide which verifier guards an owner's coins, and a
/// whitelist entry: changed under a signature that no longer covers them, the
/// document is refused with the key pinned, without it, and with the opt-out.
#[test]
fn a_tampered_snapshot_is_refused_whatever_is_allowed() {
    let issuer = issuer();
    let edits: [(&str, fn(&mut Value)); 4] = [
        ("verifier_asset", |d| d["verifier_asset"] = json!("77".repeat(32))),
        ("q", |d| d["q"] = json!(100_001)),
        ("limit", |d| d["predicates"]["limit"] = json!(null)),
        ("a whitelist window", |d| d["predicates"]["whitelist"]["entries"][2]["recv_after"] = json!(0)),
    ];
    for (what, edit) in edits {
        let mut doc = signed();
        edit(&mut doc);
        let flag_sets: [&[&str]; 4] = [
            &["--issuer-key", &issuer],
            &[ALLOW],
            &[ALLOW, "--issuer-key", &issuer],
            &[],
        ];
        for flags in flag_sets {
            let run = derive(&doc, flags);
            assert!(!run.ok, "{what} tampered, accepted with {flags:?}");
            assert!(
                run.stderr.contains("changed after it was signed"),
                "{what} with {flags:?}: {}",
                run.stderr
            );
        }
    }
}

/// What somebody who can rewrite the file does: their own verifier asset, their
/// own key named as the issuer, and their own signature over the result. The
/// document is intact and consistent; only a key from outside it tells it from
/// the issuer's.
#[test]
fn rewriting_the_key_and_the_signature_together_does_not_pass_a_pinned_key() {
    let mut forged = without_sig(signed());
    forged["verifier_asset"] = json!("77".repeat(32));
    forged["issuer_update_key"] = json!(public_key(&OTHER_SK).to_string());
    forged["issuer_sig"] = json!(snapshot::sign(&forged, &OTHER_SK).unwrap().0);

    refused(&derive(&forged, &["--issuer-key", &issuer()]), "not the issuer key");
    refused(&derive(&forged, &[]), "the snapshot is not authenticated");

    // This is what the opt-out gives up: the forgery derives, and to another
    // covenant than the issuer's policy does.
    let honest = derive(&signed(), &["--issuer-key", &issuer()]);
    let fooled = derive(&forged, &[ALLOW]);
    accepted(&honest);
    accepted(&fooled);
    assert_ne!(verifier_address(&fooled.stdout), verifier_address(&honest.stdout));
}

#[test]
fn a_wrong_or_malformed_issuer_key_is_refused() {
    let other = public_key(&OTHER_SK).to_string();
    refused(&derive(&signed(), &["--issuer-key", &other]), "not the issuer key");
    // Not waived by the opt-out either: a pinned key is a claim, and it is false.
    refused(&derive(&signed(), &[ALLOW, "--issuer-key", &other]), "not the issuer key");
    refused(&derive(&signed(), &["--issuer-key", "zz"]), "--issuer-key: bad x-only key");
    refused(&derive(&signed(), &["--issuer-key", &"00".repeat(32)]), "--issuer-key: bad x-only key");
}

#[test]
fn every_command_that_reads_a_snapshot_authenticates_it() {
    let unsigned = without_sig(signed());
    let mut tampered = signed();
    tampered["q"] = json!(100_001);

    for command in [
        "derive",
        "registry",
        "vectors",
        "transfer-build",
        "transfer-finalize",
        "transfer-cosign",
        "order-address",
        "contract-verifier",
    ] {
        refused(&with_snapshot(command, &unsigned, &[]), "the snapshot is not authenticated");
        refused(&with_snapshot(command, &signed(), &[]), "the snapshot is not authenticated");
        refused(&with_snapshot(command, &tampered, &[ALLOW]), "changed after it was signed");
    }
}

/// The issuer's own commands pin the key that signs the operation, so a
/// snapshot naming any other is refused without `--issuer-key` being given.
#[test]
fn the_issuer_commands_hold_both_snapshots_to_the_issuers_own_key() {
    let issuer_sk = hex(&ISSUER_SK);
    let other_sk = hex(&OTHER_SK);
    let unsigned = without_sig(signed());
    let mut tampered = signed();
    tampered["q"] = json!(100_001);

    for command in ["issuer-update", "halt"] {
        let key = ["--issuer-privkey", issuer_sk.as_str()];
        refused(&with_snapshot(command, &unsigned, &key), "the snapshot is not authenticated");
        refused(&with_snapshot(command, &tampered, &key), "changed after it was signed");
        refused(
            &with_snapshot(command, &signed(), &["--issuer-privkey", &other_sk]),
            "not the issuer key",
        );
        // Authenticated, so the next thing missing is the request.
        refused(&with_snapshot(command, &signed(), &key), "missing --request");
    }

    // The next policy is held to the same rule as the current one.
    let request = example_path("issuer-request.json");
    let update = |next: &Value, extra: &[&str]| {
        let next = TempFile::new(next);
        let mut args = vec![
            "--issuer-privkey",
            issuer_sk.as_str(),
            "--request",
            request.to_str().unwrap(),
            "--next-snapshot",
            next.path(),
        ];
        args.extend_from_slice(extra);
        with_snapshot("issuer-update", &signed(), &args)
    };
    let next = example("snapshot-seq1.json");
    let draft = without_sig(next.clone());
    let run = update(&draft, &[]);
    refused(&run, "the snapshot is not authenticated");
    // A draft that hands the verifier to a covenant another key updates.
    let mut handed_over = draft.clone();
    handed_over["issuer_update_key"] = json!(public_key(&OTHER_SK).to_string());
    refused(&update(&handed_over, &[ALLOW]), "not the issuer key");
    // The issuer's own draft, allowed as one, and the published next policy.
    for (next, extra) in [(&draft, &[ALLOW][..]), (&next, &[][..])] {
        let run = update(next, extra);
        accepted(&run);
        assert!(run.stderr.contains("verifier moves to tb1p"), "{}", run.stderr);
    }
}

/// Authentication shows each snapshot is the issuer's, and nothing about how
/// two of them relate: an issuer signs one for every asset they run and every
/// version of each. An update is held to moving the verifier from a policy to
/// the next version of the same policy on the same chain, and is refused,
/// before a transaction is built or signed, when the next snapshot is not that.
#[test]
fn an_update_is_refused_unless_the_next_snapshot_follows_the_current_one() {
    let issuer_sk = hex(&ISSUER_SK);
    let request = example_path("issuer-request.json");
    let update = |current: &Value, next: &Value, extra: &[&str]| {
        let next = TempFile::new(next);
        let mut args = vec![
            "--issuer-privkey",
            issuer_sk.as_str(),
            "--request",
            request.to_str().unwrap(),
            "--next-snapshot",
            next.path(),
        ];
        args.extend_from_slice(extra);
        with_snapshot("issuer-update", current, &args)
    };
    #[track_caller]
    fn refused_unsigned(run: &Run, why: &str) {
        refused(run, why);
        assert!(!run.stderr.contains("verifier moves to"), "{}", run.stderr);
    }
    // The next policy as the issuer drafts it, and the same draft signed. A
    // draft that states another asset or seq is another policy, with another
    // pi, so each edit drops the declared one: what is under test is how the
    // two documents relate, not whether one is consistent with itself.
    let draft = |edit: &dyn Fn(&mut Value)| {
        let mut doc = without_sig(example("snapshot-seq1.json"));
        doc.as_object_mut().unwrap().remove("pi");
        edit(&mut doc);
        doc
    };
    let sign = |mut doc: Value| {
        doc["issuer_sig"] = json!(snapshot::sign(&doc, &ISSUER_SK).unwrap().0);
        doc
    };
    let genesis = |n: u8| format!("{:064x}", n);

    let edits: [(&str, &dyn Fn(&mut Value), &str); 9] = [
        ("another asset", &|d: &mut Value| d["asset"] = json!("ab".repeat(32)), "the next policy states asset "),
        (
            "another verifier asset",
            &|d: &mut Value| d["verifier_asset"] = json!("77".repeat(32)),
            "the next policy states verifier_asset ",
        ),
        ("another q", &|d: &mut Value| d["q"] = json!(100_001), "the next policy states q 100001 and the current one 100000"),
        (
            "another network",
            &|d: &mut Value| {
                d["network"] = json!("regtest");
                d["genesis"] = json!(format!("{:064x}", 7u8));
            },
            "the next policy states a network whose addresses read ert and the current one tb",
        ),
        ("the same seq", &|d: &mut Value| d["seq"] = json!(0), "the next policy is seq 0 and the current one seq 0"),
        ("a skipped seq", &|d: &mut Value| d["seq"] = json!(2), "the next policy is seq 2 and the current one seq 0"),
        (
            "the last seq",
            &|d: &mut Value| d["seq"] = json!(u64::MAX),
            "the next policy is seq 18446744073709551615 and the current one seq 0",
        ),
        (
            "another version's prev_pi",
            &|d: &mut Value| d["prev_pi"] = json!("44".repeat(32)),
            "the next policy states prev_pi 4444",
        ),
        (
            "its own pi as prev_pi",
            &|d: &mut Value| d["prev_pi"] = json!(example("snapshot-seq1.json")["pi"]),
            "it follows some other version",
        ),
    ];
    for (what, edit, why) in edits {
        let next = draft(edit);
        // As a draft, and as a snapshot the issuer really signed: a valid
        // signature on the wrong document does not make it the right one.
        let run = update(&signed(), &next, &[ALLOW]);
        refused_unsigned(&run, why);
        assert!(run.stderr.contains("is used unauthenticated"), "{what}: {}", run.stderr);
        refused_unsigned(&update(&signed(), &sign(next), &[]), why);
    }

    // The same chain under another genesis is another chain.
    let on_mainnet = |mut doc: Value, n: u8| {
        doc["network"] = json!("mainnet");
        doc["genesis"] = json!(genesis(n));
        doc
    };
    let next = example("snapshot-seq1.json");
    refused_unsigned(
        &update(&on_mainnet(signed(), 7), &on_mainnet(next.clone(), 8), &[]),
        "the next policy states genesis ",
    );
    // The network and its genesis are beside what the issuer signs, so a
    // document moved to another chain still authenticates. This is the check
    // that catches it.
    refused_unsigned(
        &update(&signed(), &on_mainnet(next.clone(), 7), &[]),
        "the next policy states a network whose addresses read bc and the current one tb",
    );

    // An issuer's other policy of the same asset, signed and at the wrong seq.
    refused_unsigned(
        &update(&signed(), &example("snapshot-contracts.json"), &[]),
        "the next policy is seq 0 and the current one seq 0",
    );
    // The update run backwards.
    refused_unsigned(&update(&next, &signed(), &[]), "the next policy is seq 0 and the current one seq 1");

    // What follows: the published next version, on the testnet and on a
    // mainnet both documents name alike, whichever of its names each uses.
    let run = update(&signed(), &next, &[]);
    accepted(&run);
    assert!(run.stderr.contains("verifier moves to tb1p"), "{}", run.stderr);
    let mut as_sequentia = on_mainnet(next.clone(), 7);
    as_sequentia["network"] = json!("sequentia");
    let run = update(&on_mainnet(signed(), 7), &as_sequentia, &[]);
    accepted(&run);
    assert!(run.stderr.contains("verifier moves to bc1p"), "{}", run.stderr);
    // A hand-written next policy may leave prev_pi out; one that states it is
    // held to it, in either case of its digits.
    let run = update(&signed(), &draft(&|d: &mut Value| d["prev_pi"] = json!(null)), &[ALLOW]);
    accepted(&run);
    let upper = signed()["pi"].as_str().unwrap().to_ascii_uppercase();
    accepted(&update(&signed(), &draft(&|d: &mut Value| d["prev_pi"] = json!(upper)), &[ALLOW]));
}

/// A whitelist entry states a key and two heights. Anything else in it is a
/// rule the covenant would not enforce, and the document is refused: when it is
/// signed, and when it is read, however well it authenticates.
#[test]
fn a_whitelist_entry_stating_a_bound_this_build_does_not_enforce_is_refused() {
    let issuer = issuer();
    let issuer_sk = hex(&ISSUER_SK);
    let key = signed()["predicates"]["whitelist"]["entries"][0].as_str().unwrap().to_string();
    let windowed = signed()["predicates"]["whitelist"]["entries"][2].clone();
    assert!(windowed.is_object(), "the example's third entry carries a window: {windowed}");

    // The first entry, written as an object with no bound, is the same leaf as
    // the bare key, so the roots and pi the document declares still hold: all
    // that is wrong with each of these is the member no program reads.
    let with_entry = |index: usize, entry: Value| {
        let mut doc = without_sig(signed());
        doc["predicates"]["whitelist"]["entries"][index] = entry;
        doc
    };
    let unbounded = json!({"key": key, "send_after": 0, "recv_after": 0});
    let extra = |mut entry: Value, member: &str, value: Value| {
        entry[member] = value;
        entry
    };
    let cases = [
        ("send_until", with_entry(0, extra(unbounded.clone(), "send_until", json!(900)))),
        ("recv_until", with_entry(0, extra(unbounded.clone(), "recv_until", json!(900)))),
        ("class", with_entry(0, extra(unbounded.clone(), "class", json!("regs")))),
        ("send_until", with_entry(2, extra(windowed.clone(), "send_until", json!(900)))),
        ("Send_After", with_entry(0, extra(unbounded.clone(), "Send_After", json!(0)))),
    ];
    for (member, draft) in &cases {
        let why = format!("a whitelist entry: unknown field `{member}`");

        // The issuer is not handed a signature on it.
        refused(&with_snapshot("snapshot-sign", draft, &["--issuer-privkey", &issuer_sk]), &why);

        // Signed all the same, it authenticates, and is refused for what it states.
        let mut published = draft.clone();
        published["issuer_sig"] = json!(snapshot::sign(&published, &ISSUER_SK).unwrap().0);
        assert_eq!(
            snapshot::authenticate(&published, Some(&public_key(&ISSUER_SK))).unwrap(),
            Authenticity::Pinned
        );
        for command in ["derive", "registry", "vectors", "transfer-cosign"] {
            refused(&with_snapshot(command, &published, &["--issuer-key", &issuer]), &why);
        }
        refused(&derive(draft, &[ALLOW]), &why);
    }

    // The entry itself is fine: without the extra member it reads, and derives
    // what the published document does.
    let plain = derive(&with_entry(0, unbounded), &[ALLOW]);
    accepted(&plain);
    let published = derive(&signed(), &["--issuer-key", &issuer]);
    accepted(&published);
    assert_eq!(plain.stdout, published.stdout);

    // And what is neither a key nor an entry is said to be neither.
    for entry in [json!(7), json!(null), json!([key]), json!({"send_after": 5})] {
        let run = derive(&with_entry(0, entry), &[ALLOW]);
        assert!(!run.ok, "{}", run.stdout);
        assert!(run.stderr.contains("a whitelist entry"), "{}", run.stderr);
    }
}

/// An option that names one thing is given once. Taking the first of two would
/// act on a key or a file the caller may not have meant, and say nothing.
#[test]
fn an_option_given_twice_is_refused_and_a_list_is_not() {
    let issuer = issuer();
    let other = public_key(&OTHER_SK).to_string();
    let issuer_sk = hex(&ISSUER_SK);
    let other_sk = hex(&OTHER_SK);
    let unsigned = without_sig(signed());

    // Whichever of the two is the right one.
    for keys in [[&issuer, &other], [&other, &issuer], [&issuer, &issuer]] {
        let run = derive(&signed(), &["--issuer-key", keys[0], "--issuer-key", keys[1]]);
        refused(&run, "--issuer-key is given more than once");
    }
    let run = derive(&signed(), &["--issuer-key", &issuer, "--snapshot", "/nonexistent/other.json"]);
    refused(&run, "--snapshot is given more than once");
    refused(&derive(&unsigned, &[ALLOW, ALLOW]), "--allow-unsigned-snapshot is given more than once");
    for keys in [[&issuer_sk, &other_sk], [&other_sk, &issuer_sk]] {
        let run = with_snapshot(
            "snapshot-sign",
            &unsigned,
            &["--issuer-privkey", keys[0], "--issuer-privkey", keys[1]],
        );
        refused(&run, "--issuer-privkey is given more than once");
    }
    let next = TempFile::new(&example("snapshot-seq1.json"));
    let request = example_path("issuer-request.json");
    let run = with_snapshot(
        "issuer-update",
        &signed(),
        &[
            "--issuer-privkey",
            &issuer_sk,
            "--request",
            request.to_str().unwrap(),
            "--next-snapshot",
            next.path(),
            "--next-snapshot",
            next.path(),
        ],
    );
    refused(&run, "--next-snapshot is given more than once");

    // --owner lists, and each use adds one.
    let owners = signed()["predicates"]["whitelist"]["entries"].clone();
    let (first, second) = (owners[0].as_str().unwrap(), owners[1].as_str().unwrap());
    let run = derive(&signed(), &["--issuer-key", &issuer, "--owner", first, "--owner", second]);
    accepted(&run);
    for owner in [first, second] {
        assert!(run.stdout.contains(&format!("C_U({owner})")), "{}", run.stdout);
    }
}

/// `snapshot-sign` is the one command that reads a snapshot and takes neither
/// `--issuer-key` nor the opt-out, and the usage says so on a line of its own.
#[test]
fn the_usage_gives_snapshot_sign_its_own_line() {
    let run = run(&[]);
    assert!(!run.ok);
    let usage: Vec<&str> = run.stderr.lines().map(str::trim).collect();
    assert!(usage[0].starts_with("error: usage: opendamp <derive|"), "{}", run.stderr);
    assert!(
        usage[0].ends_with("--snapshot FILE (--issuer-key XONLY | --allow-unsigned-snapshot) [...]"),
        "{}",
        run.stderr
    );
    assert!(!usage[0].contains("snapshot-sign"), "{}", run.stderr);
    assert!(
        usage.contains(&"opendamp snapshot-sign --snapshot FILE --issuer-privkey HEX [--out FILE]"),
        "{}",
        run.stderr
    );
    assert!(usage.contains(&"opendamp outpoint-key --txid TXID --vout N"), "{}", run.stderr);
}

#[test]
fn order_address_reads_an_authenticated_snapshot_and_refuses_a_tampered_one() {
    let listed = example("snapshot-contracts.json");
    let terms = TempFile::new(&json!({
        "asset_b": "b2e15d0d7a0c94e4e2ce0fe6e8691b9e451377f6e46e8045a86f7c4b5d4f0f23",
        "rate_num": 3, "rate_den": 2, "min_lot": 1000,
        "maker": "ab".repeat(32), "expiry": 500,
    }));
    let owner = listed["predicates"]["whitelist"]["entries"][0].as_str().unwrap().to_string();
    let issuer = issuer();
    let order = |doc: &Value, trust: &[&str]| {
        let mut args = vec!["--owner", owner.as_str(), "--terms", terms.path()];
        args.extend_from_slice(trust);
        with_snapshot("order-address", doc, &args)
    };

    let run = order(&listed, &["--issuer-key", &issuer]);
    accepted(&run);
    let out: Value = serde_json::from_str(&run.stdout).unwrap();
    assert!(out["address"].as_str().unwrap().starts_with("tb1p"), "{out}");

    // The order's guard is q of V: a document with either changed would name
    // an address whose coins the issuer's verifier does not guard.
    for (member, value) in [("q", json!(1)), ("verifier_asset", json!("77".repeat(32)))] {
        let mut doc = listed.clone();
        doc[member] = value;
        refused(&order(&doc, &["--issuer-key", &issuer]), "changed after it was signed");
        refused(&order(&doc, &[ALLOW]), "changed after it was signed");
    }
    refused(&order(&without_sig(listed.clone()), &[]), "the snapshot is not authenticated");
}

#[test]
fn snapshot_sign_produces_the_published_form() {
    let published = signed();
    let draft = without_sig(published.clone());
    let issuer_sk = hex(&ISSUER_SK);

    let run = with_snapshot("snapshot-sign", &draft, &["--issuer-privkey", &issuer_sk]);
    accepted(&run);
    let out: Value = serde_json::from_str(&run.stdout).unwrap();
    assert_eq!(out, published, "the draft with its signature is the published document");
    assert!(
        run.stderr.contains(&hex(&snapshot::sig_message(&draft).unwrap())),
        "the signed message is shown: {}",
        run.stderr
    );

    // Written to a file, it is what every other command accepts.
    let dest = TempFile::new(&json!(null));
    let run = with_snapshot(
        "snapshot-sign",
        &draft,
        &["--issuer-privkey", &issuer_sk, "--out", dest.path()],
    );
    accepted(&run);
    assert!(run.stdout.is_empty());
    accepted(&run_derive_raw(&[dest.path(), "--issuer-key", &issuer()]));

    // A signature already there is replaced, not trusted.
    let mut stale = published.clone();
    stale["issuer_sig"] = json!("ab".repeat(64));
    let run = with_snapshot("snapshot-sign", &stale, &["--issuer-privkey", &issuer_sk]);
    accepted(&run);
    assert_eq!(serde_json::from_str::<Value>(&run.stdout).unwrap(), published);

    // Only the key the snapshot names signs it, and only a snapshot that loads.
    refused(
        &with_snapshot("snapshot-sign", &draft, &["--issuer-privkey", &hex(&OTHER_SK)]),
        "the private key given controls",
    );
    let mut inconsistent = draft.clone();
    inconsistent["pi"] = json!("00".repeat(32));
    refused(
        &with_snapshot("snapshot-sign", &inconsistent, &["--issuer-privkey", &issuer_sk]),
        "declares pi",
    );
}

/// The network and its genesis sit beside the snapshot, outside what the
/// issuer signs, and are read strictly: mainnet under either of its names with
/// the genesis stated, and nothing unknown taken for a default.
#[test]
fn the_network_is_named_and_never_guessed() {
    let issuer = issuer();
    let on = |network: &str, genesis: Option<&str>| {
        let mut doc = signed();
        doc["network"] = json!(network);
        if let Some(g) = genesis {
            doc["genesis"] = json!(g);
        }
        derive(&doc, &["--issuer-key", &issuer])
    };
    let genesis = format!("{:064x}", 7u8);

    let testnet = on("testnet", None);
    accepted(&testnet);
    let mainnet = on("mainnet", Some(&genesis));
    accepted(&mainnet);
    assert!(verifier_address(&mainnet.stdout).starts_with("bc1p"), "{}", mainnet.stdout);
    assert!(verifier_address(&testnet.stdout).starts_with("tb1p"), "{}", testnet.stdout);
    let sequentia = on("sequentia", Some(&genesis));
    accepted(&sequentia);
    assert_eq!(
        sequentia.stdout.replace("network        sequentia", "network        mainnet"),
        mainnet.stdout
    );

    refused(&on("mainnet", None), "mainnet requires the chain's genesis hash");
    refused(&on("sequentia", None), "sequentia requires the chain's genesis hash");
    refused(&on("regtest", None), "regtest requires the chain's genesis hash");
    refused(&on("liquidv1", Some(&genesis)), "unknown network");
    refused(&on("Mainnet", Some(&genesis)), "unknown network");
    refused(&on("testnet", Some(&genesis)), "is not the Sequentia testnet's");
    refused(&on("mainnet", Some("zz")), "bad genesis hash");
}
