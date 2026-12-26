// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <addresstype.h>
#include <key.h>
#include <key_io.h>
#include <pubkey.h>
#include <script/descriptor.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/signingprovider.h>
#include <script/solver.h>
#include <test/util/setup_common.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <string>
#include <vector>

namespace {

uint256 ComputeTapLeaf(const CScript& script, uint8_t leaf_version = TAPROOT_LEAF_TAPSCRIPT)
{
    HashWriter hasher = TaggedHash("TapLeaf");
    hasher << leaf_version << script;
    return hasher.GetSHA256();
}

uint256 ComputeTapBranch(const uint256& a, const uint256& b)
{
    HashWriter hasher = TaggedHash("TapBranch");
    if (a < b) {
        hasher << a << b;
    } else {
        hasher << b << a;
    }
    return hasher.GetSHA256();
}

CKey MakeKey(unsigned char seed_byte)
{
    std::vector<unsigned char> secret(32, seed_byte);
    CKey key;
    key.Set(secret.begin(), secret.end(), /*fCompressedIn=*/true);
    BOOST_REQUIRE(key.IsValid());
    return key;
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(p2mr_descriptor_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(tmr_single_pk_outputs_witness_v2_and_xonly_leaf)
{
    const CKey key = MakeKey(0x11);
    const CPubKey pubkey = key.GetPubKey();
    const XOnlyPubKey xonly{pubkey};

    const std::string desc_str_compressed = "tmr(pk(" + HexStr(pubkey) + "))";
    const std::string desc_str_xonly = "tmr(pk(" + HexStr(xonly) + "))";

    FlatSigningProvider keys_comp, keys_xonly;
    std::string err;
    auto descs_comp = Parse(desc_str_compressed, keys_comp, err, /*require_checksum=*/false);
    BOOST_REQUIRE_MESSAGE(descs_comp.size() == 1, err);
    auto descs_xonly = Parse(desc_str_xonly, keys_xonly, err, /*require_checksum=*/false);
    BOOST_REQUIRE_MESSAGE(descs_xonly.size() == 1, err);

    FlatSigningProvider out_comp, out_xonly;
    std::vector<CScript> scripts_comp, scripts_xonly;
    BOOST_REQUIRE(descs_comp[0]->Expand(0, keys_comp, scripts_comp, out_comp));
    BOOST_REQUIRE(descs_xonly[0]->Expand(0, keys_xonly, scripts_xonly, out_xonly));
    BOOST_REQUIRE_EQUAL(scripts_comp.size(), 1U);
    BOOST_REQUIRE_EQUAL(scripts_xonly.size(), 1U);

    // Both compressed and x-only key spellings must produce the same x-only TapLeaf and OP_2 output.
    BOOST_CHECK(scripts_comp[0] == scripts_xonly[0]);

    const CScript expected_leaf = CScript() << ToByteVector(xonly) << OP_CHECKSIG;
    const uint256 expected_root = ComputeTapLeaf(expected_leaf);
    const CScript expected_spk = CScript() << OP_2 << ToByteVector(expected_root);
    BOOST_CHECK(scripts_comp[0] == expected_spk);

    // Verify Solver classifies as WITNESS_V2_P2MR and encodes to a valid bech32m v2 address.
    std::vector<std::vector<unsigned char>> solutions;
    BOOST_CHECK(Solver(scripts_comp[0], solutions) == TxoutType::WITNESS_V2_P2MR);
    CTxDestination dest;
    BOOST_REQUIRE(ExtractDestination(scripts_comp[0], dest));
    BOOST_CHECK(std::holds_alternative<WitnessV2P2MR>(dest));
    const std::string addr = EncodeDestination(dest);
    BOOST_CHECK(addr.starts_with("bc1z"));
}

BOOST_AUTO_TEST_CASE(tmr_tree_clone_and_private_string)
{
    const CKey k1 = MakeKey(0x21);
    const CKey k2 = MakeKey(0x22);
    const CKey k3 = MakeKey(0x23);

    const XOnlyPubKey x1{k1.GetPubKey()};
    const XOnlyPubKey x2{k2.GetPubKey()};
    const XOnlyPubKey x3{k3.GetPubKey()};

    const std::string desc_str = "tmr({pk(" + HexStr(x1) + "),{pk(" + HexStr(x2) + "),pk(" + HexStr(x3) + ")}})";
    FlatSigningProvider keys;
    std::string err;
    auto descs = Parse(desc_str, keys, err, /*require_checksum=*/false);
    BOOST_REQUIRE_MESSAGE(descs.size() == 1, err);

    // Round-trip ToString() and verify identical expansion.
    const std::string roundtrip_str = descs[0]->ToString();
    FlatSigningProvider keys_rt;
    auto descs_rt = Parse(roundtrip_str, keys_rt, err, /*require_checksum=*/true);
    BOOST_REQUIRE_MESSAGE(descs_rt.size() == 1, err);

    FlatSigningProvider out1, out2;
    std::vector<CScript> scripts1, scripts2;
    BOOST_REQUIRE(descs[0]->Expand(0, keys, scripts1, out1));
    BOOST_REQUIRE(descs_rt[0]->Expand(0, keys_rt, scripts2, out2));
    BOOST_REQUIRE_EQUAL(scripts1.size(), 1U);
    BOOST_CHECK(scripts1[0] == scripts2[0]);

    const uint256 l1 = ComputeTapLeaf(CScript() << ToByteVector(x1) << OP_CHECKSIG);
    const uint256 l2 = ComputeTapLeaf(CScript() << ToByteVector(x2) << OP_CHECKSIG);
    const uint256 l3 = ComputeTapLeaf(CScript() << ToByteVector(x3) << OP_CHECKSIG);
    const uint256 expected_root = ComputeTapBranch(l1, ComputeTapBranch(l2, l3));
    BOOST_CHECK(scripts1[0] == (CScript() << OP_2 << ToByteVector(expected_root)));

    // Partial private key availability should succeed for ToPrivateString (matching TRDescriptor).
    FlatSigningProvider partial_priv;
    partial_priv.keys.emplace(k1.GetPubKey().GetID(), k1);
    std::string priv_str;
    BOOST_CHECK(descs[0]->ToPrivateString(partial_priv, priv_str));
    BOOST_CHECK(priv_str.find(EncodeSecret(k1)) != std::string::npos);
}

BOOST_AUTO_TEST_CASE(tmr_empty_and_nesting_rejected)
{
    FlatSigningProvider keys;
    std::string err;

    BOOST_CHECK(Parse("tmr()", keys, err, /*require_checksum=*/false).empty());
    BOOST_CHECK(!err.empty());

    const XOnlyPubKey x1{MakeKey(0x31).GetPubKey()};
    BOOST_CHECK(Parse("sh(tmr(pk(" + HexStr(x1) + ")))", keys, err, /*require_checksum=*/false).empty());
    BOOST_CHECK(Parse("wsh(tmr(pk(" + HexStr(x1) + ")))", keys, err, /*require_checksum=*/false).empty());
}

BOOST_AUTO_TEST_CASE(tmr_multipath_descriptors)
{
    const std::string xpub = "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8";
    FlatSigningProvider keys;
    std::string err;

    auto descs = Parse("tmr(pk(" + xpub + "/<0;1>/*))", keys, err, /*require_checksum=*/false);
    BOOST_REQUIRE_MESSAGE(descs.size() == 2, err);

    FlatSigningProvider out0, out1;
    std::vector<CScript> s0, s1;
    BOOST_REQUIRE(descs[0]->Expand(0, keys, s0, out0));
    BOOST_REQUIRE(descs[1]->Expand(0, keys, s1, out1));
    BOOST_REQUIRE_EQUAL(s0.size(), 1U);
    BOOST_REQUIRE_EQUAL(s1.size(), 1U);
    BOOST_CHECK(s0[0] != s1[0]);
    BOOST_CHECK(s0[0][0] == OP_2);
    BOOST_CHECK(s1[0][0] == OP_2);

    // Mixed single-path and multipath leaves in a tree must expand cleanly.
    const XOnlyPubKey x_static{MakeKey(0x35).GetPubKey()};
    auto mixed = Parse("tmr({pk(" + HexStr(x_static) + "),pk(" + xpub + "/<0;1>/*)})", keys, err, /*require_checksum=*/false);
    BOOST_REQUIRE_MESSAGE(mixed.size() == 2, err);
    FlatSigningProvider out_m0, out_m1;
    std::vector<CScript> sm0, sm1;
    BOOST_REQUIRE(mixed[0]->Expand(0, keys, sm0, out_m0));
    BOOST_REQUIRE(mixed[1]->Expand(0, keys, sm1, out_m1));
    BOOST_REQUIRE_EQUAL(sm0.size(), 1U);
    BOOST_REQUIRE_EQUAL(sm1.size(), 1U);
    BOOST_CHECK(sm0[0] != sm1[0]);
    BOOST_CHECK(sm0[0][0] == OP_2);
    BOOST_CHECK(sm1[0][0] == OP_2);

    // Mismatched multipath lengths must return a parse error rather than asserting.
    auto bad = Parse("tmr({pk(" + xpub + "/<0;1>/*),pk(" + xpub + "/<0;1;2>/*)})", keys, err, /*require_checksum=*/false);
    BOOST_CHECK(bad.empty());
    BOOST_CHECK(!err.empty());
}

BOOST_AUTO_TEST_CASE(tmr_miniscript_multi_a)
{
    const XOnlyPubKey x1{MakeKey(0x41).GetPubKey()};
    const XOnlyPubKey x2{MakeKey(0x42).GetPubKey()};

    FlatSigningProvider keys;
    std::string err;

    // multi_a inside miniscript under tmr() must be accepted.
    const std::string ms_desc = "tmr(and_v(v:older(10),multi_a(2," + HexStr(x1) + "," + HexStr(x2) + ")))";
    auto descs = Parse(ms_desc, keys, err, /*require_checksum=*/false);
    BOOST_REQUIRE_MESSAGE(descs.size() == 1, err);

    FlatSigningProvider out;
    std::vector<CScript> scripts;
    BOOST_REQUIRE(descs[0]->Expand(0, keys, scripts, out));
    BOOST_REQUIRE_EQUAL(scripts.size(), 1U);
    BOOST_CHECK(scripts[0][0] == OP_2);
    BOOST_CHECK_EQUAL(scripts[0].size(), 34U);

    // ECDSA multi() must remain rejected inside tmr().
    const std::string bad_multi = "tmr(multi(1," + HexStr(MakeKey(0x41).GetPubKey()) + "," + HexStr(MakeKey(0x42).GetPubKey()) + "))";
    BOOST_CHECK(Parse(bad_multi, keys, err, /*require_checksum=*/false).empty());
}

BOOST_AUTO_TEST_SUITE_END()
