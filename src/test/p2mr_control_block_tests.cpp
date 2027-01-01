// Copyright (c) 2026 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <script/interpreter.h>
#include <script/script.h>
#include <script/script_error.h>
#include <test/util/setup_common.h>
#include <uint256.h>

#include <boost/test/unit_test.hpp>

#include <cstdint>
#include <vector>

BOOST_FIXTURE_TEST_SUITE(p2mr_control_block_tests, BasicTestingSetup)

namespace {

struct P2mrSpendFixture {
    CScript script_pubkey;
    CScriptWitness witness;
};

P2mrSpendFixture BuildP2mrSpend(uint8_t control_byte, const CScript& leaf_script, size_t depth)
{
    const uint8_t leaf_version = control_byte & TAPROOT_LEAF_MASK;
    uint256 node = ComputeTapleafHash(leaf_version, leaf_script);

    std::vector<unsigned char> control;
    control.reserve(P2MR_CONTROL_BASE_SIZE + depth * TAPROOT_CONTROL_NODE_SIZE);
    control.push_back(control_byte);

    for (size_t i = 0; i < depth; ++i) {
        uint256 sibling{};
        sibling.data()[0] = static_cast<uint8_t>(i & 0xff);
        sibling.data()[1] = static_cast<uint8_t>((i >> 8) & 0xff);
        sibling.data()[31] = 0xa5;
        control.insert(control.end(), sibling.begin(), sibling.end());
        node = ComputeTapbranchHash(node, sibling);
    }

    CScript script_pubkey;
    script_pubkey << OP_2 << ToByteVector(node);

    CScriptWitness witness;
    witness.stack.emplace_back(leaf_script.begin(), leaf_script.end());
    witness.stack.push_back(std::move(control));

    return {std::move(script_pubkey), std::move(witness)};
}

} // namespace

BOOST_AUTO_TEST_CASE(p2mr_control_max_size_constant)
{
    BOOST_CHECK_EQUAL(P2MR_CONTROL_BASE_SIZE, 1u);
    BOOST_CHECK_EQUAL(P2MR_CONTROL_MAX_SIZE, 1u + 32u * 128u);
    BOOST_CHECK_EQUAL(P2MR_CONTROL_MAX_SIZE, 4097u);
}

BOOST_AUTO_TEST_CASE(p2mr_control_block_depth_bounds)
{
    const CScript leaf_script = CScript() << OP_1;
    const script_verify_flags flags = SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_P2MR;
    const BaseSignatureChecker checker;

    // Depth 128: control block is 1 + 32 * 128 = 4097 bytes (BIP-360 maximum), must succeed.
    {
        auto spend = BuildP2mrSpend(P2MR_LEAF_TAPSCRIPT, leaf_script, 128);
        BOOST_REQUIRE_EQUAL(spend.witness.stack.back().size(), 4097u);
        ScriptError err = SCRIPT_ERR_UNKNOWN_ERROR;
        BOOST_CHECK(VerifyScript(CScript{}, spend.script_pubkey, &spend.witness, flags, checker, &err));
        BOOST_CHECK_EQUAL(err, SCRIPT_ERR_OK);
    }

    // Depth 129: control block is 1 + 32 * 129 = 4129 bytes, exceeds BIP-360 limit.
    // The Merkle root matches all 129 levels so only the control block size limit rejects it.
    {
        auto spend = BuildP2mrSpend(P2MR_LEAF_TAPSCRIPT, leaf_script, 129);
        BOOST_REQUIRE_EQUAL(spend.witness.stack.back().size(), 4129u);
        ScriptError err = SCRIPT_ERR_UNKNOWN_ERROR;
        BOOST_CHECK(!VerifyScript(CScript{}, spend.script_pubkey, &spend.witness, flags, checker, &err));
        BOOST_CHECK_EQUAL(err, SCRIPT_ERR_P2MR_WRONG_CONTROL_SIZE);
    }
}

BOOST_AUTO_TEST_CASE(p2mr_control_byte_low_bit_all_leaf_versions)
{
    const script_verify_flags flags = SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_P2MR;
    const BaseSignatureChecker checker;

    // Tapscript leaf (0xc0): low bit 1 (0xc1) accepted, low bit 0 (0xc0) rejected.
    {
        const CScript leaf_script = CScript() << OP_1;
        auto valid = BuildP2mrSpend(0xc1, leaf_script, 1);
        ScriptError err = SCRIPT_ERR_UNKNOWN_ERROR;
        BOOST_CHECK(VerifyScript(CScript{}, valid.script_pubkey, &valid.witness, flags, checker, &err));
        BOOST_CHECK_EQUAL(err, SCRIPT_ERR_OK);

        auto invalid = BuildP2mrSpend(0xc0, leaf_script, 1);
        err = SCRIPT_ERR_UNKNOWN_ERROR;
        BOOST_CHECK(!VerifyScript(CScript{}, invalid.script_pubkey, &invalid.witness, flags, checker, &err));
        BOOST_CHECK_EQUAL(err, SCRIPT_ERR_P2MR_WRONG_PARITY_BIT);
    }

    // Unknown leaf versions (0xfa, 0xc2) with OP_RETURN so execution would fail if run.
    // BIP-360 requires (c[0] & 1) == 1 for all leaf versions, at both depth 0 and depth 1.
    const CScript unexecuted_leaf = CScript() << OP_RETURN;
    for (uint8_t leaf_ver : {uint8_t{0xfa}, uint8_t{0xc2}}) {
        for (size_t depth : {size_t{0}, size_t{1}}) {
            auto valid = BuildP2mrSpend(leaf_ver | 1, unexecuted_leaf, depth);
            ScriptError err = SCRIPT_ERR_UNKNOWN_ERROR;
            BOOST_CHECK(VerifyScript(CScript{}, valid.script_pubkey, &valid.witness, flags, checker, &err));
            BOOST_CHECK_EQUAL(err, SCRIPT_ERR_OK);

            auto invalid = BuildP2mrSpend(leaf_ver, unexecuted_leaf, depth);
            err = SCRIPT_ERR_UNKNOWN_ERROR;
            BOOST_CHECK(!VerifyScript(CScript{}, invalid.script_pubkey, &invalid.witness, flags, checker, &err));
            BOOST_CHECK_EQUAL(err, SCRIPT_ERR_P2MR_WRONG_PARITY_BIT);
        }
    }
}

BOOST_AUTO_TEST_SUITE_END()
