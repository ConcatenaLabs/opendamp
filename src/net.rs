//! Network parameters: Sequentia mainnet and testnet, and elementsregtest.

use std::str::FromStr;

use simplicityhl::elements::bitcoin::bech32::Hrp;
use simplicityhl::elements::secp256k1_zkp::XOnlyPublicKey;
use simplicityhl::elements::{AddressParams, BlockHash};

/// BIP341 nothing-up-my-sleeve internal key; neither covenant has a key path.
pub const NUMS_HEX: &str = "50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0";

pub fn nums_key() -> XOnlyPublicKey {
    XOnlyPublicKey::from_str(NUMS_HEX).expect("valid NUMS key")
}

/// Sequentia mainnet (the node's `sequentia` chain): unblinded addresses are
/// deliberately identical in format to Bitcoin's ("bc", and its base58
/// prefixes), confidential addresses use the distinct "sqb" HRP.
pub static SEQ_MAINNET_ADDRESS_PARAMS: AddressParams = AddressParams {
    p2pkh_prefix: 0,
    p2sh_prefix: 5,
    blinded_prefix: 12,
    bech_hrp: Hrp::parse_unchecked("bc"),
    blech_hrp: Hrp::parse_unchecked("sqb"),
};

/// Sequentia testnet: unblinded addresses are deliberately identical in format
/// to Bitcoin testnet's ("tb", and its base58 prefixes), confidential addresses
/// use the distinct "tsqb" HRP.
pub static SEQ_TESTNET_ADDRESS_PARAMS: AddressParams = AddressParams {
    p2pkh_prefix: 111,
    p2sh_prefix: 196,
    blinded_prefix: 70,
    bech_hrp: Hrp::parse_unchecked("tb"),
    blech_hrp: Hrp::parse_unchecked("tsqb"),
};

/// The `elementsregtest` chain the functional test suite runs on. Sequentia
/// custom chains keep the Elements defaults for address encoding.
pub static ELEMENTS_REGTEST_ADDRESS_PARAMS: AddressParams = AddressParams {
    p2pkh_prefix: 235,
    p2sh_prefix: 75,
    blinded_prefix: 4,
    bech_hrp: Hrp::parse_unchecked("ert"),
    blech_hrp: Hrp::parse_unchecked("el"),
};

/// Genesis hash of the live Sequentia testnet (re-genesis of 2026-07-05).
pub const SEQ_TESTNET_GENESIS: &str =
    "ddd11d54c87a2bd94400fd31ce05d8e1110bb4b78e7103f738342086fc4ea92e";

/// Everything the covenant machinery needs to know about the chain: an
/// Elements sighash commits to the genesis hash, so a witness built against
/// the wrong chain simply will not verify.
#[derive(Clone, Copy, Debug)]
pub struct Net {
    pub address_params: &'static AddressParams,
    pub genesis: BlockHash,
}

impl Net {
    /// Sequentia mainnet. Its genesis block is not fixed until launch: the
    /// node's own parameters carry a placeholder they recompute then. So no
    /// hash is pinned here, where a stale one would yield signatures the
    /// launched chain refuses, and the caller supplies the hash of the chain
    /// they mean (`getblockhash 0`).
    pub fn mainnet(genesis: BlockHash) -> Self {
        Net {
            address_params: &SEQ_MAINNET_ADDRESS_PARAMS,
            genesis,
        }
    }

    pub fn testnet() -> Self {
        Net {
            address_params: &SEQ_TESTNET_ADDRESS_PARAMS,
            genesis: BlockHash::from_str(SEQ_TESTNET_GENESIS).expect("genesis"),
        }
    }

    /// elementsregtest: the genesis hash depends on the node's configuration,
    /// so the caller must supply it (`getblockhash 0`).
    pub fn regtest(genesis: BlockHash) -> Self {
        Net {
            address_params: &ELEMENTS_REGTEST_ADDRESS_PARAMS,
            genesis,
        }
    }

    /// The network a snapshot names, with the genesis hash it states beside
    /// the name.
    ///
    /// Nothing is guessed. A name this build does not know is an error, never
    /// a default; a network whose genesis is not pinned here requires one; and
    /// a genesis stated for the testnet must be the testnet's, since a
    /// document naming one chain and the genesis of another describes neither.
    pub fn parse(name: &str, genesis: Option<&str>) -> Result<Self, String> {
        let genesis = genesis
            .map(|g| BlockHash::from_str(g).map_err(|e| format!("bad genesis hash {g}: {e}")))
            .transpose()?;
        let required = |genesis: Option<BlockHash>| {
            genesis.ok_or_else(|| {
                format!(
                    "{name} requires the chain's genesis hash (`getblockhash 0`), as the \
                     snapshot's `genesis`"
                )
            })
        };
        match name {
            "mainnet" | "sequentia" => required(genesis).map(Self::mainnet),
            "testnet" => {
                let net = Self::testnet();
                match genesis {
                    Some(g) if g != net.genesis => Err(format!(
                        "genesis {g} is not the Sequentia testnet's ({})",
                        net.genesis
                    )),
                    _ => Ok(net),
                }
            }
            "regtest" | "elementsregtest" => required(genesis).map(Self::regtest),
            other => Err(format!(
                "unknown network {other:?} (use mainnet|testnet|regtest)"
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An arbitrary hash, no chain's genesis.
    const SOME_GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000007";

    fn hrps(net: &Net) -> (String, String) {
        (
            net.address_params.bech_hrp.to_string(),
            net.address_params.blech_hrp.to_string(),
        )
    }

    #[test]
    fn mainnet_parses_under_both_names_with_its_own_addresses() {
        for name in ["mainnet", "sequentia"] {
            let net = Net::parse(name, Some(SOME_GENESIS)).unwrap();
            assert_eq!(hrps(&net), ("bc".to_string(), "sqb".to_string()), "{name}");
            assert_eq!(net.address_params.p2pkh_prefix, 0);
            assert_eq!(net.address_params.p2sh_prefix, 5);
            assert_eq!(net.address_params.blinded_prefix, 12);
            assert_eq!(net.genesis.to_string(), SOME_GENESIS);
        }
    }

    #[test]
    fn mainnet_has_no_pinned_genesis_and_refuses_to_guess_one() {
        for name in ["mainnet", "sequentia"] {
            let e = Net::parse(name, None).unwrap_err();
            assert!(e.contains("requires the chain's genesis hash"), "{e}");
        }
    }

    #[test]
    fn testnet_is_pinned_and_refuses_another_chains_genesis() {
        let net = Net::parse("testnet", None).unwrap();
        assert_eq!(hrps(&net), ("tb".to_string(), "tsqb".to_string()));
        // The node's own base58 prefixes, not the Elements regtest defaults.
        assert_eq!(net.address_params.p2pkh_prefix, 111);
        assert_eq!(net.address_params.p2sh_prefix, 196);
        assert_eq!(net.address_params.blinded_prefix, 70);
        assert_eq!(net.genesis.to_string(), SEQ_TESTNET_GENESIS);
        // Stating the testnet's own genesis is redundant, and fine.
        let stated = Net::parse("testnet", Some(SEQ_TESTNET_GENESIS)).unwrap();
        assert_eq!(stated.genesis, net.genesis);
        let e = Net::parse("testnet", Some(SOME_GENESIS)).unwrap_err();
        assert!(e.contains("is not the Sequentia testnet's"), "{e}");
    }

    #[test]
    fn regtest_takes_the_genesis_it_is_given() {
        for name in ["regtest", "elementsregtest"] {
            let net = Net::parse(name, Some(SOME_GENESIS)).unwrap();
            assert_eq!(hrps(&net), ("ert".to_string(), "el".to_string()), "{name}");
            assert_eq!(net.address_params.p2pkh_prefix, 235);
            assert_eq!(net.address_params.p2sh_prefix, 75);
            assert_eq!(net.address_params.blinded_prefix, 4);
            assert_eq!(net.genesis.to_string(), SOME_GENESIS);
            assert!(Net::parse(name, None).is_err(), "{name}");
        }
    }

    #[test]
    fn an_unknown_or_misspelt_network_is_an_error_never_a_default() {
        for name in ["", "main", "Mainnet", "MAINNET", "testnet ", " testnet", "test", "signet", "liquidv1"] {
            for genesis in [None, Some(SOME_GENESIS)] {
                let e = Net::parse(name, genesis).unwrap_err();
                assert!(e.contains("unknown network"), "{name:?}: {e}");
            }
        }
    }

    #[test]
    fn a_malformed_genesis_is_refused_on_every_network() {
        for name in ["mainnet", "testnet", "regtest"] {
            for bad in ["", "00", "zz", &SOME_GENESIS[..62]] {
                let e = Net::parse(name, Some(bad)).unwrap_err();
                assert!(e.contains("bad genesis hash"), "{name} {bad:?}: {e}");
            }
        }
    }

    #[test]
    fn the_three_networks_encode_addresses_differently() {
        let genesis = BlockHash::from_str(SOME_GENESIS).unwrap();
        let all = [Net::mainnet(genesis), Net::testnet(), Net::regtest(genesis)];
        let base58 = |net: &Net| {
            let p = net.address_params;
            (p.p2pkh_prefix, p.p2sh_prefix, p.blinded_prefix)
        };
        for (i, a) in all.iter().enumerate() {
            for b in &all[i + 1..] {
                assert_ne!(hrps(a), hrps(b));
                assert_ne!(base58(a), base58(b));
            }
        }
    }
}
