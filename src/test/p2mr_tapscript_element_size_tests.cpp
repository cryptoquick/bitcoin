// Copyright (c) 2026 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <script/interpreter.h>
#include <script/script.h>
#include <script/script_error.h>
#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

#include <vector>

BOOST_FIXTURE_TEST_SUITE(p2mr_tapscript_element_size_tests, BasicTestingSetup)

// Documented size gates for EvalChecksigTapscript (P2MR multi-OP_CHECKSIG).
// Must stay in lockstep with interpreter.cpp PQC_* constants.
static constexpr size_t GATE_SCHNORR_PK = 32;
static constexpr size_t GATE_SCHNORR_SIG = 64;
static constexpr size_t GATE_SLH_PK = 32;
static constexpr size_t GATE_SLH_SIG = 7856;
static constexpr size_t GATE_ML_DSA_PK = 1312;
static constexpr size_t GATE_ML_DSA_SIG = 2420;

BOOST_AUTO_TEST_CASE(p2mr_element_size_constants)
{
    BOOST_CHECK_EQUAL(MAX_SCRIPT_ELEMENT_SIZE, 520u);
    BOOST_CHECK_EQUAL(MAX_SCRIPT_ELEMENT_SIZE_SLHDSA, 8000u);
    BOOST_CHECK_EQUAL(MAX_SCRIPT_ELEMENT_SIZE_P2MR, 8000u);
    BOOST_CHECK_EQUAL(MAX_SCRIPT_ELEMENT_SIZE_P2MR, MAX_SCRIPT_ELEMENT_SIZE_SLHDSA);
    BOOST_CHECK(MAX_SCRIPT_ELEMENT_SIZE_P2MR > MAX_SCRIPT_ELEMENT_SIZE);

    // Document size gates used by multi-CHECKSIG dispatch.
    BOOST_CHECK_EQUAL(GATE_SCHNORR_PK, 32u);
    BOOST_CHECK_EQUAL(GATE_SCHNORR_SIG, 64u);
    BOOST_CHECK_EQUAL(GATE_SLH_PK, 32u);
    BOOST_CHECK_EQUAL(GATE_SLH_SIG, 7856u);
    BOOST_CHECK_EQUAL(GATE_ML_DSA_PK, 1312u);
    BOOST_CHECK_EQUAL(GATE_ML_DSA_SIG, 2420u);

    // Kitchen-sink items that previously failed classic 520.
    BOOST_CHECK(GATE_ML_DSA_PK > MAX_SCRIPT_ELEMENT_SIZE);
    BOOST_CHECK(GATE_ML_DSA_SIG > MAX_SCRIPT_ELEMENT_SIZE);
    BOOST_CHECK(GATE_SLH_SIG > MAX_SCRIPT_ELEMENT_SIZE);
    BOOST_CHECK(GATE_ML_DSA_PK < MAX_SCRIPT_ELEMENT_SIZE_P2MR);
    BOOST_CHECK(GATE_ML_DSA_SIG < MAX_SCRIPT_ELEMENT_SIZE_P2MR);
    BOOST_CHECK(GATE_SLH_SIG < MAX_SCRIPT_ELEMENT_SIZE_P2MR);
}

//! Execution data for a P2MR tapscript leaf (large elements allowed only here).
static ScriptExecutionData P2mrExecData()
{
    ScriptExecutionData execdata;
    execdata.m_p2mr = true;
    return execdata;
}

//! Build OP_PUSHDATA2 <n bytes of 0xab>.
static CScript ScriptPushN(size_t n)
{
    std::vector<unsigned char> payload(n, 0xab);
    CScript script;
    script << payload;
    return script;
}

BOOST_AUTO_TEST_CASE(tapscript_allows_push_between_521_and_8000)
{
    ScriptExecutionData p2mr_exec = P2mrExecData();
    // 600-byte leaf push is over classic 520, under P2MR 8000.
    const size_t n = 600;
    BOOST_REQUIRE(n > MAX_SCRIPT_ELEMENT_SIZE);
    BOOST_REQUIRE(n <= MAX_SCRIPT_ELEMENT_SIZE_P2MR);

    CScript script = ScriptPushN(n);
    // Drop the push so final stack is empty-ok; EvalScript only errors on push size here.
    script << OP_DROP << OP_1;

    ScriptError err = SCRIPT_ERR_UNKNOWN_ERROR;
    std::vector<std::vector<unsigned char>> stack;
    BaseSignatureChecker checker;

    // BASE still enforces classic 520.
    BOOST_CHECK(!EvalScript(stack, script, SCRIPT_VERIFY_NONE, checker, SigVersion::BASE, &err));
    BOOST_CHECK_EQUAL(err, SCRIPT_ERR_PUSH_SIZE);

    // TAPSCRIPT uses MAX_SCRIPT_ELEMENT_SIZE_P2MR (8000).
    stack.clear();
    err = SCRIPT_ERR_UNKNOWN_ERROR;
    BOOST_CHECK(EvalScript(stack, script, SCRIPT_VERIFY_NONE, checker, SigVersion::TAPSCRIPT, p2mr_exec, &err));
    BOOST_CHECK_EQUAL(err, SCRIPT_ERR_OK);
    BOOST_REQUIRE_EQUAL(stack.size(), 1u);
    BOOST_CHECK_EQUAL(stack[0].size(), 1u); // OP_1 → 0x01
}

BOOST_AUTO_TEST_CASE(tapscript_rejects_push_over_8000)
{
    ScriptExecutionData p2mr_exec = P2mrExecData();
    const size_t n = MAX_SCRIPT_ELEMENT_SIZE_P2MR + 1;
    CScript script = ScriptPushN(n);
    script << OP_DROP << OP_1;

    ScriptError err = SCRIPT_ERR_UNKNOWN_ERROR;
    std::vector<std::vector<unsigned char>> stack;
    BaseSignatureChecker checker;

    BOOST_CHECK(!EvalScript(stack, script, SCRIPT_VERIFY_NONE, checker, SigVersion::TAPSCRIPT, p2mr_exec, &err));
    BOOST_CHECK_EQUAL(err, SCRIPT_ERR_PUSH_SIZE);
}

BOOST_AUTO_TEST_CASE(tapscript_allows_ml_dsa_sized_leaf_push)
{
    ScriptExecutionData p2mr_exec = P2mrExecData();
    // ML-DSA-44 public key size is the kitchen-sink leaf push that forced 8000.
    const size_t n = GATE_ML_DSA_PK; // 1312
    BOOST_REQUIRE(n > MAX_SCRIPT_ELEMENT_SIZE);
    BOOST_REQUIRE(n <= MAX_SCRIPT_ELEMENT_SIZE_P2MR);

    CScript script = ScriptPushN(n);
    script << OP_DROP << OP_1;

    ScriptError err = SCRIPT_ERR_UNKNOWN_ERROR;
    std::vector<std::vector<unsigned char>> stack;
    BaseSignatureChecker checker;
    BOOST_CHECK(EvalScript(stack, script, SCRIPT_VERIFY_NONE, checker, SigVersion::TAPSCRIPT, p2mr_exec, &err));
    BOOST_CHECK_EQUAL(err, SCRIPT_ERR_OK);
}

//! Eval TAPSCRIPT: stack = [sig, pk], script = OP_CHECKSIG. Returns (ok, serror).
static std::pair<bool, ScriptError> EvalChecksigOnly(
    const std::vector<unsigned char>& sig,
    const std::vector<unsigned char>& pk)
{
    std::vector<std::vector<unsigned char>> stack;
    stack.push_back(sig);
    stack.push_back(pk);
    CScript script;
    script << OP_CHECKSIG;
    ScriptError err = SCRIPT_ERR_UNKNOWN_ERROR;
    // Need validation weight left for non-empty sigs under TAPSCRIPT.
    ScriptExecutionData execdata;
    execdata.m_validation_weight_left = 1'000'000;
    execdata.m_validation_weight_left_init = true;
    execdata.m_p2mr = true; // PQC CHECKSIG dispatch only applies to P2MR spends
    BaseSignatureChecker checker;
    bool ok = EvalScript(stack, script, SCRIPT_VERIFY_NONE, checker, SigVersion::TAPSCRIPT, execdata, &err);
    return {ok, err};
}

BOOST_AUTO_TEST_CASE(size_gated_checksig_wrong_sizes_reject_without_crash)
{
    // pk 32 + garbage size (not Schnorr 64/65, not SLH 7856/7857) → size error.
    {
        std::vector<unsigned char> sig(100, 0x11);
        std::vector<unsigned char> pk(GATE_SCHNORR_PK, 0x22);
        auto [ok, err] = EvalChecksigOnly(sig, pk);
        BOOST_CHECK(!ok);
        BOOST_CHECK_EQUAL(err, SCRIPT_ERR_SCHNORR_SIG_SIZE);
    }

    // pk 1312 (ML-DSA) + wrong sig size → size error (no crypto call needed).
    {
        std::vector<unsigned char> sig(64, 0x33); // Schnorr-sized, wrong for ML-DSA
        std::vector<unsigned char> pk(GATE_ML_DSA_PK, 0x44);
        auto [ok, err] = EvalChecksigOnly(sig, pk);
        BOOST_CHECK(!ok);
        BOOST_CHECK_EQUAL(err, SCRIPT_ERR_SCHNORR_SIG_SIZE);
    }

    // Empty sig with 32-byte pk: success=false path; no size reject (success empty).
    {
        std::vector<unsigned char> sig; // empty
        std::vector<unsigned char> pk(GATE_SCHNORR_PK, 0x55);
        auto [ok, err] = EvalChecksigOnly(sig, pk);
        // Empty sig: EvalChecksigTapscript succeeds with success=false → pushes 0.
        BOOST_CHECK(ok);
        BOOST_CHECK_EQUAL(err, SCRIPT_ERR_OK);
    }

    // Upgradable / unknown pk size (e.g. 50) without discourage flag: soft-pass empty success.
    {
        std::vector<unsigned char> sig(64, 0x66);
        std::vector<unsigned char> pk(50, 0x77);
        auto [ok, err] = EvalChecksigOnly(sig, pk);
        // Without DISCOURAGE_UPGRADABLE_PUBKEYTYPE, unknown pk size is allowed (soft).
        BOOST_CHECK(ok);
    }
}

BOOST_AUTO_TEST_CASE(size_gated_checksig_known_size_paths_wired)
{
    // Known-size paths must not crash. Without txdata / real keys, crypto verify fails
    // (or Schnorr fails) after size gate accepts — that proves the path is wired.

    // Schnorr size gate (64 + 32): BaseSignatureChecker rejects → hard fail.
    {
        std::vector<unsigned char> sig(GATE_SCHNORR_SIG, 0x01);
        std::vector<unsigned char> pk(GATE_SCHNORR_PK, 0x02);
        auto [ok, err] = EvalChecksigOnly(sig, pk);
        BOOST_CHECK(!ok);
        // Must not be a size error — size gate accepted and crypto path ran.
        BOOST_CHECK(err != SCRIPT_ERR_SCHNORR_SIG_SIZE);
    }

    // SLH size gate (7856 + 32): needs txdata for verify; missing txdata → soft fail, no crash.
    {
        std::vector<unsigned char> sig(GATE_SLH_SIG, 0x03);
        std::vector<unsigned char> pk(GATE_SLH_PK, 0x04);
        auto [ok, err] = EvalChecksigOnly(sig, pk);
        BOOST_CHECK(!ok);
        BOOST_CHECK(err != SCRIPT_ERR_SCHNORR_SIG_SIZE);
        // SCRIPT_ERR_SLHDSA_SIG or similar when txdata missing.
    }

    // ML-DSA size gate (2420 + 1312): same — wired past size check.
    {
        std::vector<unsigned char> sig(GATE_ML_DSA_SIG, 0x05);
        std::vector<unsigned char> pk(GATE_ML_DSA_PK, 0x06);
        auto [ok, err] = EvalChecksigOnly(sig, pk);
        BOOST_CHECK(!ok);
        BOOST_CHECK(err != SCRIPT_ERR_SCHNORR_SIG_SIZE);
    }

    // Hashtyped SLH (7857) also size-accepted.
    {
        std::vector<unsigned char> sig(GATE_SLH_SIG + 1, 0x07);
        sig.back() = 0x01; // SIGHASH_ALL
        std::vector<unsigned char> pk(GATE_SLH_PK, 0x08);
        auto [ok, err] = EvalChecksigOnly(sig, pk);
        BOOST_CHECK(!ok);
        BOOST_CHECK(err != SCRIPT_ERR_SCHNORR_SIG_SIZE);
    }
}

BOOST_AUTO_TEST_CASE(p2tr_tapscript_keeps_520_byte_limit)
{
    // Plain TAPSCRIPT execution data (P2TR script path): pushes above 520 bytes still fail.
    CScript script = ScriptPushN(600);
    script << OP_DROP << OP_1;
    std::vector<std::vector<unsigned char>> stack;
    ScriptError err = SCRIPT_ERR_UNKNOWN_ERROR;
    BaseSignatureChecker checker;
    ScriptExecutionData p2tr_exec; // m_p2mr defaults to false
    BOOST_CHECK(!EvalScript(stack, script, SCRIPT_VERIFY_NONE, checker, SigVersion::TAPSCRIPT, p2tr_exec, &err));
    BOOST_CHECK_EQUAL(err, SCRIPT_ERR_PUSH_SIZE);
}

BOOST_AUTO_TEST_SUITE_END()
