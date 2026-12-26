// Copyright (c) 2026 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <key.h>
extern "C" {
#include <libbitcoinpqc/slh_dsa.h>
}
#include <primitives/transaction.h>
#include <pubkey.h>
#include <random.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/script_error.h>
#include <test/util/setup_common.h>
#include <uint256.h>

#include <boost/test/unit_test.hpp>

#include <cstdint>
#include <vector>

BOOST_FIXTURE_TEST_SUITE(p2mr_slhdsa_hybrid_tests, BasicTestingSetup)

namespace {

struct P2mrTxFixture {
    CMutableTransaction tx;
    std::vector<CTxOut> spent_outputs;
    PrecomputedTransactionData txdata;
    std::vector<unsigned char> control;
    uint256 tapleaf_hash;
};

P2mrTxFixture BuildP2mrTx(const CScript& leaf_script)
{
    P2mrTxFixture f;
    f.tapleaf_hash = ComputeTapleafHash(TAPROOT_LEAF_TAPSCRIPT, leaf_script);
    f.control = {P2MR_LEAF_TAPSCRIPT};

    CScript spk;
    spk << OP_2 << ToByteVector(f.tapleaf_hash);

    f.spent_outputs.emplace_back(CAmount{100000}, spk);

    f.tx.version = 2;
    f.tx.vin.emplace_back(COutPoint{Txid::FromUint256(uint256::ONE), 0});
    f.tx.vout.emplace_back(CAmount{90000}, CScript{} << OP_TRUE);

    f.txdata.Init(f.tx, std::vector<CTxOut>(f.spent_outputs), /*force=*/true);
    return f;
}

uint256 ComputeTapscriptSighash(const P2mrTxFixture& f, uint8_t hash_type)
{
    ScriptExecutionData execdata;
    execdata.m_annex_present = false;
    execdata.m_annex_init = true;
    execdata.m_tapleaf_hash = f.tapleaf_hash;
    execdata.m_tapleaf_hash_init = true;
    execdata.m_codeseparator_pos = 0xFFFFFFFFUL;
    execdata.m_codeseparator_pos_init = true;

    uint256 sighash;
    BOOST_REQUIRE(SignatureHashSchnorr(sighash, execdata, f.tx, 0, hash_type, SigVersion::TAPSCRIPT, f.txdata, MissingDataBehavior::FAIL));
    return sighash;
}

std::vector<unsigned char> SignSlhDsa(const std::vector<uint8_t>& sk, const uint256& msg_hash)
{
    std::vector<unsigned char> sig(SLH_DSA_SHA2_128S_SIGNATURE_SIZE);
    size_t sig_len = 0;
    int res = slh_dsa_sha2_128s_sign(sig.data(), &sig_len, msg_hash.begin(), msg_hash.size(), sk.data());
    BOOST_REQUIRE_EQUAL(res, 0);
    BOOST_REQUIRE_EQUAL(sig_len, SLH_DSA_SHA2_128S_SIGNATURE_SIZE);
    return sig;
}

std::vector<unsigned char> SignSchnorrSig(const CKey& key, const uint256& msg_hash, uint8_t hash_type)
{
    std::vector<unsigned char> sig(64);
    BOOST_REQUIRE(key.SignSchnorr(msg_hash, sig, nullptr, uint256::ZERO));
    if (hash_type != SIGHASH_DEFAULT) {
        sig.push_back(hash_type);
    }
    return sig;
}

bool VerifyP2mrWitness(const P2mrTxFixture& f, const CScript& leaf_script, std::vector<std::vector<unsigned char>> witness_args, ScriptError& err)
{
    CScriptWitness witness;
    witness.stack = std::move(witness_args);
    witness.stack.emplace_back(leaf_script.begin(), leaf_script.end());
    witness.stack.push_back(f.control);

    const script_verify_flags flags = SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_P2MR;
    MutableTransactionSignatureChecker checker(&f.tx, 0, f.spent_outputs[0].nValue, f.txdata, MissingDataBehavior::FAIL);
    err = SCRIPT_ERR_UNKNOWN_ERROR;
    return VerifyScript(CScript{}, f.spent_outputs[0].scriptPubKey, &witness, flags, checker, &err);
}

} // namespace

BOOST_AUTO_TEST_CASE(p2mr_slhdsa_simple_rejects_explicit_zero_hashtype)
{
    std::vector<uint8_t> entropy(256, 0x42);
    std::vector<uint8_t> slh_pk(SLH_DSA_SHA2_128S_PUBLIC_KEY_SIZE);
    std::vector<uint8_t> slh_sk(SLH_DSA_SHA2_128S_SECRET_KEY_SIZE);
    BOOST_REQUIRE_EQUAL(slh_dsa_sha2_128s_keygen(slh_pk.data(), slh_sk.data(), entropy.data(), entropy.size()), 0);

    CScript leaf_script;
    leaf_script << slh_pk << OP_SUBSTR;
    BOOST_REQUIRE_EQUAL(leaf_script.size(), 34u);

    auto f = BuildP2mrTx(leaf_script);
    const uint256 sighash_default = ComputeTapscriptSighash(f, SIGHASH_DEFAULT);
    const uint256 sighash_all = ComputeTapscriptSighash(f, SIGHASH_ALL);

    const auto sig_default = SignSlhDsa(slh_sk, sighash_default);
    auto sig_all = SignSlhDsa(slh_sk, sighash_all);
    sig_all.push_back(SIGHASH_ALL);

    // Valid bare 7856-byte signature (SIGHASH_DEFAULT).
    ScriptError err;
    BOOST_CHECK(VerifyP2mrWitness(f, leaf_script, {sig_default}, err));
    BOOST_CHECK_EQUAL(err, SCRIPT_ERR_OK);

    // Valid 7857-byte signature with explicit SIGHASH_ALL (0x01).
    BOOST_CHECK(VerifyP2mrWitness(f, leaf_script, {sig_all}, err));
    BOOST_CHECK_EQUAL(err, SCRIPT_ERR_OK);

    // Explicit 0x00 hash type (7857 bytes) must be rejected (matches BIP-341/342 and VerifyOverloadedPqcChecksig).
    auto sig_explicit_zero = sig_default;
    sig_explicit_zero.push_back(SIGHASH_DEFAULT);
    BOOST_CHECK(!VerifyP2mrWitness(f, leaf_script, {sig_explicit_zero}, err));
    BOOST_CHECK_EQUAL(err, SCRIPT_ERR_SCHNORR_SIG_HASHTYPE);

    // Oversized 7858-byte signature must be rejected with SCRIPT_ERR_SLHDSA_SIG_SIZE.
    auto sig_oversized = sig_all;
    sig_oversized.push_back(0x01);
    BOOST_CHECK(!VerifyP2mrWitness(f, leaf_script, {sig_oversized}, err));
    BOOST_CHECK_EQUAL(err, SCRIPT_ERR_SLHDSA_SIG_SIZE);
}

BOOST_AUTO_TEST_CASE(p2mr_hybrid_70byte_verifies_schnorr_and_slhdsa)
{
    // Generate Schnorr key.
    CKey schnorr_key;
    schnorr_key.MakeNewKey(true);
    const XOnlyPubKey schnorr_xonly{schnorr_key.GetPubKey()};
    const std::vector<unsigned char> schnorr_pk(schnorr_xonly.begin(), schnorr_xonly.end());

    // Generate SLH-DSA key.
    std::vector<uint8_t> entropy(256, 0x77);
    std::vector<uint8_t> slh_pk(SLH_DSA_SHA2_128S_PUBLIC_KEY_SIZE);
    std::vector<uint8_t> slh_sk(SLH_DSA_SHA2_128S_SECRET_KEY_SIZE);
    BOOST_REQUIRE_EQUAL(slh_dsa_sha2_128s_keygen(slh_pk.data(), slh_sk.data(), entropy.data(), entropy.size()), 0);

    // Build 70-byte hybrid leaf: <schnorr_pk> OP_CHECKSIG <slh_pk> OP_SUBSTR OP_BOOLAND OP_VERIFY
    CScript leaf_script;
    leaf_script << schnorr_pk << OP_CHECKSIG << slh_pk << OP_SUBSTR << OP_BOOLAND << OP_VERIFY;
    BOOST_REQUIRE_EQUAL(leaf_script.size(), 70u);

    auto f = BuildP2mrTx(leaf_script);
    const uint256 sighash_default = ComputeTapscriptSighash(f, SIGHASH_DEFAULT);
    const uint256 sighash_all = ComputeTapscriptSighash(f, SIGHASH_ALL);

    const auto schnorr_sig_default = SignSchnorrSig(schnorr_key, sighash_default, SIGHASH_DEFAULT);
    const auto schnorr_sig_all = SignSchnorrSig(schnorr_key, sighash_all, SIGHASH_ALL);
    const auto slh_sig_default = SignSlhDsa(slh_sk, sighash_default);
    auto slh_sig_all = SignSlhDsa(slh_sk, sighash_all);
    slh_sig_all.push_back(SIGHASH_ALL);

    ScriptError err;

    // 1. Two-element witness [schnorr(64), slh_dsa(7856)]: valid pair succeeds.
    BOOST_CHECK(VerifyP2mrWitness(f, leaf_script, {schnorr_sig_default, slh_sig_default}, err));
    BOOST_CHECK_EQUAL(err, SCRIPT_ERR_OK);

    // 2. Two-element witness [schnorr(65, 0x01), slh_dsa(7857, 0x01)]: valid pair succeeds.
    BOOST_CHECK(VerifyP2mrWitness(f, leaf_script, {schnorr_sig_all, slh_sig_all}, err));
    BOOST_CHECK_EQUAL(err, SCRIPT_ERR_OK);

    // 3. Two-element witness with zeroed Schnorr sig + valid SLH-DSA sig MUST fail.
    std::vector<unsigned char> zero_schnorr(64, 0x00);
    BOOST_CHECK(!VerifyP2mrWitness(f, leaf_script, {zero_schnorr, slh_sig_default}, err));
    BOOST_CHECK_EQUAL(err, SCRIPT_ERR_SCHNORR_SIG);

    // 4. Two-element witness with explicit 0x00 SLH-DSA hash type MUST fail.
    auto slh_sig_explicit_zero = slh_sig_default;
    slh_sig_explicit_zero.push_back(SIGHASH_DEFAULT);
    BOOST_CHECK(!VerifyP2mrWitness(f, leaf_script, {schnorr_sig_default, slh_sig_explicit_zero}, err));
    BOOST_CHECK_EQUAL(err, SCRIPT_ERR_SCHNORR_SIG_HASHTYPE);

    // 5. Combined 7922-byte witness [schnorr(64)+0x01 + slh_dsa(7856)+0x01]: valid pair succeeds.
    std::vector<unsigned char> combined_valid;
    combined_valid.reserve(7922);
    combined_valid.insert(combined_valid.end(), schnorr_sig_all.begin(), schnorr_sig_all.end());
    combined_valid.insert(combined_valid.end(), slh_sig_all.begin(), slh_sig_all.end());
    BOOST_REQUIRE_EQUAL(combined_valid.size(), 7922u);
    BOOST_CHECK(VerifyP2mrWitness(f, leaf_script, {combined_valid}, err));
    BOOST_CHECK_EQUAL(err, SCRIPT_ERR_OK);

    // 6. Combined 7922-byte witness with corrupted Schnorr sig + valid SLH-DSA sig MUST fail.
    auto combined_bad_schnorr = combined_valid;
    combined_bad_schnorr[0] ^= 0xff;
    BOOST_CHECK(!VerifyP2mrWitness(f, leaf_script, {combined_bad_schnorr}, err));
    BOOST_CHECK_EQUAL(err, SCRIPT_ERR_SCHNORR_SIG);

    // 7. Combined 7922-byte witness with explicit 0x00 SLH-DSA hash type MUST fail.
    auto combined_zero_slh_ht = combined_valid;
    combined_zero_slh_ht.back() = SIGHASH_DEFAULT;
    BOOST_CHECK(!VerifyP2mrWitness(f, leaf_script, {combined_zero_slh_ht}, err));
    BOOST_CHECK_EQUAL(err, SCRIPT_ERR_SCHNORR_SIG_HASHTYPE);

    // 8. Combined 7922-byte witness with corrupted SLH-DSA sig MUST fail.
    auto combined_bad_slh = combined_valid;
    combined_bad_slh[100] ^= 0xff;
    BOOST_CHECK(!VerifyP2mrWitness(f, leaf_script, {combined_bad_slh}, err));
    BOOST_CHECK_EQUAL(err, SCRIPT_ERR_SLHDSA_SIG);

    // 9. Former 3-element bypass [dummy, 0x01, valid_slh_dsa_sig] without Schnorr sig MUST fail.
    BOOST_CHECK(!VerifyP2mrWitness(f, leaf_script, {{0xaa}, {0x01}, slh_sig_default}, err));
    BOOST_CHECK_EQUAL(err, SCRIPT_ERR_SLHDSA_SIG);
}

BOOST_AUTO_TEST_SUITE_END()
