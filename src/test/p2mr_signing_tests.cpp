// Copyright (c) 2026 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <addresstype.h>
#include <coins.h>
#include <key.h>
#include <policy/policy.h>
#include <primitives/transaction.h>
#include <script/interpreter.h>
#include <script/sign.h>
#include <script/signingprovider.h>
#include <test/util/setup_common.h>
#include <util/translation.h>

#include <boost/test/unit_test.hpp>

#include <map>
#include <memory>
#include <vector>

BOOST_FIXTURE_TEST_SUITE(p2mr_signing_tests, BasicTestingSetup)

static CScript MakeXOnlyPkScript(const CKey& key)
{
    XOnlyPubKey xpk{key.GetPubKey()};
    return CScript() << std::vector<unsigned char>(xpk.begin(), xpk.end()) << OP_CHECKSIG;
}

static CMutableTransaction MakeSpendingTx(const COutPoint& prevout)
{
    CMutableTransaction mtx;
    mtx.version = 2;
    mtx.vin.emplace_back(prevout);
    mtx.vout.emplace_back(99'000, CScript() << OP_TRUE);
    return mtx;
}

BOOST_AUTO_TEST_CASE(p2mr_single_leaf_sign_and_verify)
{
    CKey key = GenerateRandomKey();
    CScript leaf_script = MakeXOnlyPkScript(key);

    TaprootBuilder builder;
    builder.Add(/*depth=*/0, leaf_script, TAPROOT_LEAF_TAPSCRIPT);
    BOOST_REQUIRE(builder.IsComplete());

    WitnessV2P2MR output = builder.GetP2MROutput();
    CScript spk = GetScriptForDestination(output);
    BOOST_REQUIRE_EQUAL(spk.size(), 34U);
    BOOST_CHECK_EQUAL(spk[0], OP_2);
    BOOST_CHECK_EQUAL(spk[1], 0x20);

    FlatSigningProvider provider;
    provider.keys.emplace(key.GetPubKey().GetID(), key);
    provider.pubkeys.emplace(key.GetPubKey().GetID(), key.GetPubKey());
    provider.p2mr_trees.emplace(output, builder);

    const COutPoint prevout{Txid::FromUint256(uint256::ONE), 0};
    const CAmount amount{100'000};
    CMutableTransaction mtx = MakeSpendingTx(prevout);

    std::map<COutPoint, Coin> coins;
    coins.emplace(prevout, Coin(CTxOut(amount, spk), /*nHeightIn=*/1, /*fCoinBaseIn=*/false));

    std::map<int, bilingual_str> input_errors;
    BOOST_CHECK(SignTransaction(mtx, &provider, coins, SignOptions{}, input_errors));
    BOOST_CHECK(input_errors.empty());

    // Witness stack: [sig, leaf_script, control_block]
    BOOST_CHECK(mtx.vin[0].scriptSig.empty());
    BOOST_REQUIRE_EQUAL(mtx.vin[0].scriptWitness.stack.size(), 3U);
    const auto& control = mtx.vin[0].scriptWitness.stack[2];
    BOOST_REQUIRE_EQUAL(control.size(), P2MR_CONTROL_BASE_SIZE);
    BOOST_CHECK_EQUAL(control[0], P2MR_LEAF_TAPSCRIPT); // 0xc1

    // Verify with STANDARD_SCRIPT_VERIFY_FLAGS and IsWitnessStandard
    const CTransaction tx(mtx);
    PrecomputedTransactionData txdata;
    txdata.Init(tx, {CTxOut(amount, spk)});
    ScriptError serror = SCRIPT_ERR_UNKNOWN_ERROR;
    BOOST_CHECK(VerifyScript(
        tx.vin[0].scriptSig,
        spk,
        &tx.vin[0].scriptWitness,
        STANDARD_SCRIPT_VERIFY_FLAGS,
        TransactionSignatureChecker(&tx, 0, amount, txdata, MissingDataBehavior::FAIL),
        &serror));
    BOOST_CHECK_EQUAL(serror, SCRIPT_ERR_OK);

    CCoinsViewCache coins_cache(&CoinsViewEmpty::Get());
    coins_cache.AddCoin(prevout, Coin(CTxOut(amount, spk), 1, false), false);
    BOOST_CHECK(IsWitnessStandard(tx, coins_cache));
}

BOOST_AUTO_TEST_CASE(p2mr_multi_leaf_chooses_smallest_control_block)
{
    // Tree with 3 leaves:
    //   depth 1: key_shallow (control block = 1 + 32 = 33 bytes)
    //   depth 2: key_deep_a  (control block = 1 + 64 = 65 bytes)
    //   depth 2: key_deep_b  (control block = 1 + 64 = 65 bytes)
    CKey key_shallow = GenerateRandomKey();
    CKey key_deep_a = GenerateRandomKey();
    CKey key_deep_b = GenerateRandomKey();

    CScript s_shallow = MakeXOnlyPkScript(key_shallow);
    CScript s_deep_a = MakeXOnlyPkScript(key_deep_a);
    CScript s_deep_b = MakeXOnlyPkScript(key_deep_b);

    TaprootBuilder builder;
    builder.Add(1, s_shallow, TAPROOT_LEAF_TAPSCRIPT);
    builder.Add(2, s_deep_a, TAPROOT_LEAF_TAPSCRIPT);
    builder.Add(2, s_deep_b, TAPROOT_LEAF_TAPSCRIPT);
    BOOST_REQUIRE(builder.IsComplete());

    WitnessV2P2MR output = builder.GetP2MROutput();
    CScript spk = GetScriptForDestination(output);
    const COutPoint prevout{Txid::FromUint256(uint256::ONE), 1};
    const CAmount amount{100'000};

    // Case 1: Only deep leaf key is available -> signs with depth-2 control block (65 bytes)
    {
        FlatSigningProvider provider;
        provider.keys.emplace(key_deep_b.GetPubKey().GetID(), key_deep_b);
        provider.pubkeys.emplace(key_deep_b.GetPubKey().GetID(), key_deep_b.GetPubKey());
        provider.p2mr_trees.emplace(output, builder);

        CMutableTransaction mtx = MakeSpendingTx(prevout);
        std::map<COutPoint, Coin> coins;
        coins.emplace(prevout, Coin(CTxOut(amount, spk), 1, false));
        std::map<int, bilingual_str> input_errors;

        BOOST_CHECK(SignTransaction(mtx, &provider, coins, SignOptions{}, input_errors));
        BOOST_CHECK(input_errors.empty());
        BOOST_REQUIRE_EQUAL(mtx.vin[0].scriptWitness.stack.size(), 3U);
        const auto& control = mtx.vin[0].scriptWitness.stack[2];
        BOOST_CHECK_EQUAL(control.size(), P2MR_CONTROL_BASE_SIZE + 2 * TAPROOT_CONTROL_NODE_SIZE);
        BOOST_CHECK_EQUAL(control[0], P2MR_LEAF_TAPSCRIPT);
    }

    // Case 2: Both shallow and deep keys are available -> picks smallest witness (depth-1, 33-byte control block)
    {
        FlatSigningProvider provider;
        provider.keys.emplace(key_shallow.GetPubKey().GetID(), key_shallow);
        provider.pubkeys.emplace(key_shallow.GetPubKey().GetID(), key_shallow.GetPubKey());
        provider.keys.emplace(key_deep_b.GetPubKey().GetID(), key_deep_b);
        provider.pubkeys.emplace(key_deep_b.GetPubKey().GetID(), key_deep_b.GetPubKey());
        provider.p2mr_trees.emplace(output, builder);

        CMutableTransaction mtx = MakeSpendingTx(prevout);
        std::map<COutPoint, Coin> coins;
        coins.emplace(prevout, Coin(CTxOut(amount, spk), 1, false));
        std::map<int, bilingual_str> input_errors;

        BOOST_CHECK(SignTransaction(mtx, &provider, coins, SignOptions{}, input_errors));
        BOOST_CHECK(input_errors.empty());
        BOOST_REQUIRE_EQUAL(mtx.vin[0].scriptWitness.stack.size(), 3U);
        const auto& control = mtx.vin[0].scriptWitness.stack[2];
        BOOST_CHECK_EQUAL(control.size(), P2MR_CONTROL_BASE_SIZE + TAPROOT_CONTROL_NODE_SIZE);
        BOOST_CHECK_EQUAL(control[0], P2MR_LEAF_TAPSCRIPT);
    }
}

BOOST_AUTO_TEST_CASE(p2mr_missing_key_and_no_keypath)
{
    CKey leaf_key = GenerateRandomKey();
    CKey other_key = GenerateRandomKey();
    CScript leaf_script = MakeXOnlyPkScript(leaf_key);

    TaprootBuilder builder;
    builder.Add(0, leaf_script, TAPROOT_LEAF_TAPSCRIPT);
    BOOST_REQUIRE(builder.IsComplete());
    // Even if finalized with a known key, P2MR must never produce a key-path signature.
    builder.Finalize(XOnlyPubKey{other_key.GetPubKey()});

    WitnessV2P2MR output = builder.GetP2MROutput();
    CScript spk = GetScriptForDestination(output);

    FlatSigningProvider provider;
    provider.keys.emplace(other_key.GetPubKey().GetID(), other_key);
    provider.pubkeys.emplace(other_key.GetPubKey().GetID(), other_key.GetPubKey());
    provider.p2mr_trees.emplace(output, builder);

    const COutPoint prevout{Txid::FromUint256(uint256::ONE), 2};
    const CAmount amount{100'000};
    CMutableTransaction mtx = MakeSpendingTx(prevout);
    PrecomputedTransactionData txdata;
    txdata.Init(mtx, {CTxOut(amount, spk)}, /*force=*/true);

    SignatureData sigdata;
    BOOST_CHECK(!ProduceSignature(provider, MutableTransactionSignatureCreator(mtx, 0, amount, &txdata, SignOptions{}), spk, sigdata));
    BOOST_CHECK(!sigdata.complete);
    BOOST_CHECK(sigdata.taproot_key_path_sig.empty());
}

BOOST_AUTO_TEST_CASE(p2mr_provider_forwarding_and_merge)
{
    CKey key = GenerateRandomKey();
    CScript leaf_script = MakeXOnlyPkScript(key);

    TaprootBuilder builder;
    builder.Add(0, leaf_script, TAPROOT_LEAF_TAPSCRIPT);
    BOOST_REQUIRE(builder.IsComplete());
    WitnessV2P2MR output = builder.GetP2MROutput();

    FlatSigningProvider tree_provider;
    tree_provider.p2mr_trees.emplace(output, builder);

    FlatSigningProvider key_provider;
    key_provider.keys.emplace(key.GetPubKey().GetID(), key);
    key_provider.pubkeys.emplace(key.GetPubKey().GetID(), key.GetPubKey());

    // FlatSigningProvider::Merge preserves p2mr_trees
    FlatSigningProvider merged;
    merged.Merge(FlatSigningProvider{tree_provider});
    merged.Merge(FlatSigningProvider{key_provider});

    TaprootSpendData spd;
    TaprootBuilder out_builder;
    BOOST_CHECK(merged.GetP2MRSpendData(output, spd));
    BOOST_CHECK(merged.GetP2MRBuilder(output, out_builder));
    BOOST_CHECK_EQUAL(spd.merkle_root.ToString(), uint256(output).ToString());
    BOOST_REQUIRE_EQUAL(spd.scripts.size(), 1U);

    // HidingSigningProvider forwards P2MR lookups
    HidingSigningProvider hiding(&merged, /*hide_secret=*/true, /*hide_origin=*/true);
    TaprootSpendData hiding_spd;
    TaprootBuilder hiding_builder;
    BOOST_CHECK(hiding.GetP2MRSpendData(output, hiding_spd));
    BOOST_CHECK(hiding.GetP2MRBuilder(output, hiding_builder));

    // MultiSigningProvider forwards P2MR lookups across split providers
    MultiSigningProvider multi;
    multi.AddProvider(std::make_unique<FlatSigningProvider>(key_provider));
    multi.AddProvider(std::make_unique<FlatSigningProvider>(tree_provider));

    const COutPoint prevout{Txid::FromUint256(uint256::ONE), 3};
    const CAmount amount{100'000};
    CScript spk = GetScriptForDestination(output);
    CMutableTransaction mtx = MakeSpendingTx(prevout);
    std::map<COutPoint, Coin> coins;
    coins.emplace(prevout, Coin(CTxOut(amount, spk), 1, false));
    std::map<int, bilingual_str> input_errors;

    BOOST_CHECK(SignTransaction(mtx, &multi, coins, SignOptions{}, input_errors));
    BOOST_CHECK(input_errors.empty());
}

BOOST_AUTO_TEST_SUITE_END()
