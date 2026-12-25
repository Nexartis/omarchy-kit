// SPDX-License-Identifier: MIT
#include <QtTest/QtTest>

#include "omarchy_kit/core/fs_util.hpp"
#include "omarchy_kit/core/privacy_redactor.hpp"
#include "omarchy_kit/crypto.hpp"

#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QSet>
#include <QSignalSpy>
#include <QTemporaryDir>
#include <QThread>

#include <atomic>
#include <sys/stat.h>
#include <vector>

using namespace OmarchyKit::Crypto;

namespace {

QJsonObject loadVectorFile(const QString &relPath) {
    QFile f(QStringLiteral(OMARCHYKIT_SOURCE_DIR "/") + relPath);
    if (!f.open(QIODevice::ReadOnly)) {
        return {};
    }
    return QJsonDocument::fromJson(f.readAll()).object();
}

} // namespace

class TestCrypto : public QObject {
    Q_OBJECT

private slots:
    void testXWingVectorsAndRoundTrip() {
        const QJsonObject vec = loadVectorFile(QStringLiteral("spec/vectors/xwing_kem.json"));
        QVERIFY(!vec.isEmpty());
        QCOMPARE(vec.value(QStringLiteral("domain_label_hex")).toString(), QStringLiteral("5c2e2f2f5e5c"));
        QCOMPARE(XWingKem::kDomainLabel[0], static_cast<unsigned char>(0x5c));
        QCOMPARE(XWingKem::kDomainLabel[1], static_cast<unsigned char>(0x2e));
        QCOMPARE(XWingKem::kDomainLabel[2], static_cast<unsigned char>(0x2f));
        QCOMPARE(XWingKem::kDomainLabel[3], static_cast<unsigned char>(0x2f));
        QCOMPARE(XWingKem::kDomainLabel[4], static_cast<unsigned char>(0x5e));
        QCOMPARE(XWingKem::kDomainLabel[5], static_cast<unsigned char>(0x5c));

        const QJsonObject cu = vec.value(QStringLiteral("combiner_unit_vector")).toObject();
        const QByteArray cuOut = XWingKem::combine(
            QByteArray::fromHex(cu.value(QStringLiteral("ss_m_hex")).toString().toLatin1()),
            QByteArray::fromHex(cu.value(QStringLiteral("ss_x_hex")).toString().toLatin1()),
            QByteArray::fromHex(cu.value(QStringLiteral("ct_x_hex")).toString().toLatin1()),
            QByteArray::fromHex(cu.value(QStringLiteral("pk_x_hex")).toString().toLatin1())
        );
        QCOMPARE(QString::fromLatin1(cuOut.toHex()), cu.value(QStringLiteral("expected_ss_hex")).toString());

        const QByteArray seed32 = QByteArray::fromHex(vec.value(QStringLiteral("sk_seed_hex")).toString().toLatin1());
        const QByteArray eseed64 = QByteArray::fromHex(vec.value(QStringLiteral("eseed64_hex")).toString().toLatin1());
        const XWingKem::KeyPair kp = XWingKem::deriveKeyPairFromSeed(seed32);
        QVERIFY(kp.isValid());
        QCOMPARE(kp.publicKey1216().size(), XWingKem::kPublicKeyBytes);
        QCOMPARE(QString::fromLatin1(kp.publicKey1216().toHex()), vec.value(QStringLiteral("pk_hex")).toString());

        const XWingKem::EncapResult enc = XWingKem::encapsulateDeterministic(kp.publicKey1216(), eseed64);
        QVERIFY(enc.ok);
        QCOMPARE(enc.ciphertext1120.size(), XWingKem::kCiphertextBytes);
        QCOMPARE(QString::fromLatin1(enc.ciphertext1120.toHex()), vec.value(QStringLiteral("ct_hex")).toString());
        QCOMPARE(QString::fromLatin1(enc.sharedSecret32.toHex()), vec.value(QStringLiteral("expected_ss_hex")).toString());

        const XWingKem::DecapResult dec = XWingKem::decapsulate(kp, enc.ciphertext1120);
        QVERIFY(dec.ok);
        QCOMPARE(dec.sharedSecret32, enc.sharedSecret32);

        // Randomized round-trip + tamper rejection
        const XWingKem::KeyPair randKp = XWingKem::generate();
        QVERIFY(randKp.isValid());
        const XWingKem::EncapResult randEnc = XWingKem::encapsulate(randKp.publicKey1216());
        QVERIFY(randEnc.ok);
        const XWingKem::DecapResult randDec = XWingKem::decapsulate(randKp, randEnc.ciphertext1120);
        QVERIFY(randDec.ok);
        QCOMPARE(randDec.sharedSecret32, randEnc.sharedSecret32);

        // Flip 1 bit in ML-KEM ciphertext -> implicit rejection yields different SS
        QByteArray badCt = randEnc.ciphertext1120;
        badCt[0] = static_cast<char>(badCt[0] ^ 0x01);
        const XWingKem::DecapResult badDec = XWingKem::decapsulate(randKp, badCt);
        QVERIFY(badDec.ok);
        QVERIFY(badDec.sharedSecret32 != randEnc.sharedSecret32);

        // All-zero low-order X25519 ephemeral point -> explicit rejection!
        QByteArray lowOrderCt = randEnc.ciphertext1120;
        for (qsizetype i = XWingKem::kMlKem768CiphertextBytes; i < XWingKem::kCiphertextBytes; ++i) {
            lowOrderCt[i] = 0;
        }
        const XWingKem::DecapResult lowDec = XWingKem::decapsulate(randKp, lowOrderCt);
        QVERIFY(!lowDec.ok);
    }

    void testDeviceIdentityHybrid0600AndFailClosed() {
        QTemporaryDir tmp;
        QVERIFY(tmp.isValid());
        const QString dir = tmp.path() + QStringLiteral("/devid");

        QString edPubUrl;
        QByteArray pqcPubPem;
        {
            DeviceIdentity id(dir, /*enableMlDsa65=*/true);
            QVERIFY(id.isValid());
            QVERIFY(id.hasMlDsa65());
            edPubUrl = id.publicKeyBase64Url();
            pqcPubPem = id.mlDsa65PublicKeyPem();

            struct stat stEd {};
            QCOMPARE(::stat(QFile::encodeName(id.keyPath()).constData(), &stEd), 0);
            QCOMPARE(stEd.st_mode & 0777, mode_t(0600));
            struct stat stPqc {};
            QCOMPARE(::stat(QFile::encodeName(id.mlDsa65KeyPath()).constData(), &stPqc), 0);
            QCOMPARE(stPqc.st_mode & 0777, mode_t(0600));

            const QByteArray msg = QByteArrayLiteral("omarchy-device-attestation");
            const QString sigUrl = id.signBase64Url(msg);
            QVERIFY(DeviceIdentity::verifyBase64Url(edPubUrl, sigUrl, msg));
            QVERIFY(!DeviceIdentity::verifyBase64Url(edPubUrl, sigUrl, QByteArrayLiteral("tampered")));

            const QByteArray pqcSig = id.signMlDsa65(msg);
            QVERIFY(DeviceIdentity::verifyMlDsa65(pqcPubPem, msg, pqcSig));
            QVERIFY(!DeviceIdentity::verifyMlDsa65(pqcPubPem, QByteArrayLiteral("tampered"), pqcSig));
        }

        // Reload from disk -> deterministic same public keys
        {
            DeviceIdentity reloaded(dir, true);
            QVERIFY(reloaded.isValid());
            QVERIFY(reloaded.hasMlDsa65());
            QCOMPARE(reloaded.publicKeyBase64Url(), edPubUrl);
            QCOMPARE(reloaded.mlDsa65PublicKeyPem(), pqcPubPem);
        }

        // Loose permissions 0644 on device.key -> fail closed!
        QCOMPARE(::chmod(QFile::encodeName(dir + QStringLiteral("/device.key")).constData(), 0644), 0);
        {
            DeviceIdentity rejected(dir, true);
            QVERIFY(!rejected.isValid());
        }

        // Ed25519-only mode
        DeviceIdentity edOnly(tmp.path() + QStringLiteral("/edonly"), false);
        QVERIFY(edOnly.isValid());
        QVERIFY(!edOnly.hasMlDsa65());
    }

    void testJcsCanonicalizerVectorsAndDirectGuards() {
        const QJsonObject vec = loadVectorFile(QStringLiteral("spec/vectors/jcs_rfc8785.json"));
        QVERIFY(!vec.isEmpty());

        const QJsonArray valid = vec.value(QStringLiteral("valid_cases")).toArray();
        QVERIFY(!valid.isEmpty());
        for (const QJsonValue &v : valid) {
            const QJsonObject c = v.toObject();
            QString err;
            const std::optional<QByteArray> canon = JcsCanonicalizer::canonicalizeJson(
                c.value(QStringLiteral("raw_json")).toString().toUtf8(),
                &err
            );
            QVERIFY2(canon.has_value(), qPrintable(c.value(QStringLiteral("name")).toString() + ": " + err));
            QCOMPARE(
                QString::fromUtf8(*canon),
                c.value(QStringLiteral("expected_canonical")).toString()
            );
        }

        const QJsonArray invalid = vec.value(QStringLiteral("invalid_cases")).toArray();
        QVERIFY(!invalid.isEmpty());
        for (const QJsonValue &v : invalid) {
            const QJsonObject c = v.toObject();
            QString err;
            const std::optional<QByteArray> canon = JcsCanonicalizer::canonicalizeJson(
                c.value(QStringLiteral("raw_json")).toString().toUtf8(),
                &err
            );
            QVERIFY2(!canon.has_value(), qPrintable(c.value(QStringLiteral("name")).toString() + " unexpectedly succeeded"));
            const QString expectedSub = c.value(QStringLiteral("expected_error_contains")).toString();
            QVERIFY2(err.contains(expectedSub, Qt::CaseInsensitive), qPrintable(err));
        }

        // Direct C++ QJsonValue unsafe qint64 guard vs valid RFC 8785 double floats in (2^53, 2^63).
        // Note: Qt 6's QJsonValue(double) ctor converts exact integers in [-2^53, +2^53] to LongLong,
        // so 9007199254740992.0 is tested above via canonicalizeJson (where token syntax distinguishes floats).
        QJsonObject directUnsafe;
        directUnsafe.insert(QStringLiteral("big"), QJsonValue(qint64(9007199254740992LL)));
        QString directErr;
        QVERIFY(!JcsCanonicalizer::canonicalize(QJsonValue(directUnsafe), &directErr).has_value());
        QVERIFY(directErr.contains(QStringLiteral("unsafe integer")));

        QJsonObject directUnsafePlus1;
        directUnsafePlus1.insert(QStringLiteral("big1"), QJsonValue(qint64(9007199254740993LL)));
        QVERIFY(!JcsCanonicalizer::canonicalize(QJsonValue(directUnsafePlus1), &directErr).has_value());
        QVERIFY(directErr.contains(QStringLiteral("unsafe integer")));

        QJsonObject directValidFloats;
        directValidFloats.insert(QStringLiteral("d16"), QJsonValue(1e16));
        directValidFloats.insert(QStringLiteral("d17"), QJsonValue(1e17));
        directValidFloats.insert(QStringLiteral("d18"), QJsonValue(1e18));
        directValidFloats.insert(QStringLiteral("d_gt2pow53"), QJsonValue(9007199254740994.0));
        directValidFloats.insert(QStringLiteral("neg_d16"), QJsonValue(-1e16));
        const std::optional<QByteArray> floatCanon = JcsCanonicalizer::canonicalize(QJsonValue(directValidFloats), &directErr);
        QVERIFY2(floatCanon.has_value(), qPrintable(directErr));
        QCOMPARE(
            QString::fromUtf8(*floatCanon),
            QStringLiteral("{\"d16\":10000000000000000,\"d17\":100000000000000000,\"d18\":1000000000000000000,\"d_gt2pow53\":9007199254740994,\"neg_d16\":-10000000000000000}")
        );
    }

    void testReceiptSignerAndAgentCard() {
        QByteArray mlDsaPub;
        const ReceiptSigner signer = ReceiptSigner::generateEphemeral(
            QStringLiteral("did:key:signer-1"),
            QStringLiteral("omarchy:test"),
            true,
            &mlDsaPub
        );
        QVERIFY(signer.isValid());
        QVERIFY(signer.hasPqcCosigner());

        const TrustBundle bundle = signer.sign(
            QJsonObject{{QStringLiteral("event"), QStringLiteral("mesh.send")}},
            QJsonObject{{QStringLiteral("msg_id"), QStringLiteral("m1")}},
            1797143000000LL,
            QStringLiteral("rc-test-001")
        );
        QString err;
        QVERIFY2(
            verifyTrustBundle(bundle, signer.ed25519PubkeyB64(), QStringLiteral("did:key:signer-1"), mlDsaPub, &err),
            qPrintable(err)
        );

        TrustBundle tampered = bundle;
        tampered.bodyPayload.insert(QStringLiteral("msg_id"), QStringLiteral("evil"));
        QVERIFY(!verifyTrustBundle(tampered, signer.ed25519PubkeyB64(), QStringLiteral("did:key:signer-1"), mlDsaPub, &err));
        QCOMPARE(err, QStringLiteral("payload_hash_mismatch"));

        // A2A Signed Agent Card
        const QJsonObject card{
            {QStringLiteral("name"), QStringLiteral("Omarchy Mesh Curator")},
            {QStringLiteral("url"), QStringLiteral("https://agent.omarchy.local")},
            {QStringLiteral("version"), QStringLiteral("0.1.0")},
            {QStringLiteral("capabilities"), QJsonObject{{QStringLiteral("streaming"), true}}},
        };
        const QJsonObject signedCard = signer.signAgentCard(card, QStringLiteral("card-key-1"), 1797143000000LL);
        QVERIFY(signedCard.value(QStringLiteral("signatures")).toArray().size() == 2);
        QVERIFY2(verifyAgentCard(signedCard, signer.ed25519PubkeyB64(), mlDsaPub, &err), qPrintable(err));

        QJsonObject tamperedCard = signedCard;
        tamperedCard.insert(QStringLiteral("url"), QStringLiteral("https://evil.example"));
        QVERIFY(!verifyAgentCard(tamperedCard, signer.ed25519PubkeyB64(), mlDsaPub, &err));

        // P2 #7: verifyAgentCard MUST enforce typ == "a2a-agent-card+json", jcs == true, and reject crit headers!
        auto forgeCardWithHeader = [&](const QJsonObject &hdrObj) -> QJsonObject {
            QJsonObject body = card;
            const QByteArray canonicalBody = JcsCanonicalizer::canonicalizeOrThrow(QJsonValue(body));
            const QByteArray payloadB64 = canonicalBody.toBase64(QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals);
            const QByteArray protB64 = JcsCanonicalizer::canonicalizeOrThrow(QJsonValue(hdrObj))
                .toBase64(QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals);
            const QByteArray signingInput = protB64 + '.' + payloadB64;
            const QByteArray rawSig = signer.signRawEd25519(signingInput);
            body.insert(
                QStringLiteral("signatures"),
                QJsonArray{QJsonObject{
                    {QStringLiteral("protected"), QString::fromLatin1(protB64)},
                    {QStringLiteral("signature"), QString::fromLatin1(rawSig.toBase64(QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals))},
                }}
            );
            return body;
        };

        const QJsonObject badTypCard = forgeCardWithHeader(QJsonObject{
            {QStringLiteral("alg"), QStringLiteral("EdDSA")},
            {QStringLiteral("jcs"), true},
            {QStringLiteral("typ"), QStringLiteral("JWT")},
        });
        QVERIFY(!verifyAgentCard(badTypCard, signer.ed25519PubkeyB64(), {}, &err));
        QCOMPARE(err, QStringLiteral("agent_card_invalid_jws_typ"));

        const QJsonObject badJcsCard = forgeCardWithHeader(QJsonObject{
            {QStringLiteral("alg"), QStringLiteral("EdDSA")},
            {QStringLiteral("jcs"), false},
            {QStringLiteral("typ"), QStringLiteral("a2a-agent-card+json")},
        });
        QVERIFY(!verifyAgentCard(badJcsCard, signer.ed25519PubkeyB64(), {}, &err));
        QCOMPARE(err, QStringLiteral("agent_card_jcs_required"));

        const QJsonObject critNonEmptyCard = forgeCardWithHeader(QJsonObject{
            {QStringLiteral("alg"), QStringLiteral("EdDSA")},
            {QStringLiteral("jcs"), true},
            {QStringLiteral("typ"), QStringLiteral("a2a-agent-card+json")},
            {QStringLiteral("crit"), QJsonArray{QStringLiteral("b64")}},
        });
        QVERIFY(!verifyAgentCard(critNonEmptyCard, signer.ed25519PubkeyB64(), {}, &err));
        QCOMPARE(err, QStringLiteral("agent_card_unsupported_crit_header"));

        const QJsonObject critEmptyCard = forgeCardWithHeader(QJsonObject{
            {QStringLiteral("alg"), QStringLiteral("EdDSA")},
            {QStringLiteral("jcs"), true},
            {QStringLiteral("typ"), QStringLiteral("a2a-agent-card+json")},
            {QStringLiteral("crit"), QJsonArray{}},
        });
        QVERIFY(!verifyAgentCard(critEmptyCard, signer.ed25519PubkeyB64(), {}, &err));
        QCOMPARE(err, QStringLiteral("agent_card_unsupported_crit_header"));
    }

    void testSealedBoxV1VectorsAndRoundTrip() {
        const QJsonObject vec = loadVectorFile(QStringLiteral("spec/vectors/sealed_box_v1.json"));
        QVERIFY(!vec.isEmpty());

        const QByteArray aliceSeed = QByteArray::fromHex(vec.value(QStringLiteral("sender_ed25519_seed_hex")).toString().toLatin1());
        const QByteArray bobSeed = QByteArray::fromHex(vec.value(QStringLiteral("recipient_xwing_seed_hex")).toString().toLatin1());
        const QByteArray wrongSeed = QByteArray::fromHex(vec.value(QStringLiteral("wrong_recipient_xwing_seed_hex")).toString().toLatin1());
        const QByteArray eseed64 = QByteArray::fromHex(vec.value(QStringLiteral("eseed64_hex")).toString().toLatin1());
        const QByteArray nonce12 = QByteArray::fromHex(vec.value(QStringLiteral("nonce12_hex")).toString().toLatin1());
        const qint64 nowMs = vec.value(QStringLiteral("verify_now_ms")).toInteger();

        const ReceiptSigner alice(
            vec.value(QStringLiteral("sender_did")).toString(),
            QStringLiteral("alice:ed25519:1"),
            aliceSeed
        );
        const XWingKem::KeyPair bobKp = XWingKem::deriveKeyPairFromSeed(bobSeed);
        const XWingKem::KeyPair wrongKp = XWingKem::deriveKeyPairFromSeed(wrongSeed);
        const auto innerOpt = MeshPayloadV1::fromJson(vec.value(QStringLiteral("expected_inner_payload")).toObject());
        QVERIFY(innerOpt.has_value());

        const SealResult sealed = SealedBox::seal(
            *innerOpt,
            alice,
            bobKp.publicKey1216(),
            vec.value(QStringLiteral("recipient_kid")).toString(),
            eseed64,
            nonce12
        );
        QVERIFY(sealed.ok);
        QCOMPARE(sealed.envelope.toJson(), vec.value(QStringLiteral("relay_envelope")).toObject());

        // Verify metadata stripping in outer envelope
        const QJsonObject outer = sealed.envelope.toJson();
        QVERIFY(!outer.contains(QStringLiteral("sender_did")));
        QVERIFY(!outer.contains(QStringLiteral("recipient_did")));
        QVERIFY(!outer.contains(QStringLiteral("thread_id")));
        QVERIFY(!outer.contains(QStringLiteral("capability")));

        const UnsealResult opened = SealedBox::open(
            sealed.envelope,
            bobKp,
            vec.value(QStringLiteral("sender_ed25519_pubkey_b64")).toString(),
            vec.value(QStringLiteral("sender_did")).toString(),
            {},
            vec.value(QStringLiteral("recipient_did")).toString(),
            nowMs
        );
        QVERIFY2(opened.ok, qPrintable(opened.error));
        QCOMPARE(opened.payload.toJson(), vec.value(QStringLiteral("expected_inner_payload")).toObject());

        // Adversarial cases from vector file
        const QJsonArray advCases = vec.value(QStringLiteral("adversarial_cases")).toArray();
        QVERIFY(!advCases.isEmpty());
        for (const QJsonValue &av : advCases) {
            const QJsonObject ac = av.toObject();
            const QString expectedCode = ac.value(QStringLiteral("expected_error_code")).toString();
            const QJsonObject envObj = ac.value(QStringLiteral("envelope")).toObject();
            QString parseErr;
            const auto parsedEnv = RelayEnvelopeV1::fromJson(envObj, &parseErr);
            if (!parsedEnv.has_value()) {
                QCOMPARE(expectedCode, QStringLiteral("invalid_relay_envelope"));
                continue;
            }
            const XWingKem::KeyPair &useKp = ac.value(QStringLiteral("use_wrong_recipient_key")).toBool() ? wrongKp : bobKp;
            const UnsealResult advRes = SealedBox::open(
                *parsedEnv,
                useKp,
                vec.value(QStringLiteral("sender_ed25519_pubkey_b64")).toString(),
                vec.value(QStringLiteral("sender_did")).toString(),
                {},
                vec.value(QStringLiteral("recipient_did")).toString(),
                nowMs
            );
            QVERIFY(!advRes.ok);
            QCOMPARE(advRes.errorCode, expectedCode);
        }

        // Hybrid Ed25519 + ML-DSA-65 SealedBox round-trip
        QByteArray pqcPub;
        const ReceiptSigner alicePqc = ReceiptSigner::generateEphemeral(
            QStringLiteral("did:key:alice-pqc"),
            QStringLiteral("alice:pqc:1"),
            true,
            &pqcPub
        );
        MeshPayloadV1 pqcPayload = *innerOpt;
        pqcPayload.senderDid = QStringLiteral("did:key:alice-pqc");
        const SealResult pqcSealed = SealedBox::seal(
            pqcPayload,
            alicePqc,
            bobKp.publicKey1216(),
            QStringLiteral("spk-1")
        );
        QVERIFY(pqcSealed.ok);
        const UnsealResult pqcOpened = SealedBox::open(
            pqcSealed.envelope,
            bobKp,
            alicePqc.ed25519PubkeyB64(),
            QStringLiteral("did:key:alice-pqc"),
            pqcPub,
            QStringLiteral("did:key:bob"),
            nowMs
        );
        QVERIFY2(pqcOpened.ok, qPrintable(pqcOpened.error));
        QVERIFY(pqcOpened.pqcSigned);
        QVERIFY(pqcOpened.pqcVerified);

        // P1-4: SealedBoxV1::fromJson MUST reject disallowed extra keys inside sealed_box
        QJsonObject smuggledBox = sealed.envelope.sealedBox.toJson();
        smuggledBox.insert(QStringLiteral("sender_did"), QStringLiteral("did:key:leak"));
        QString boxErr;
        QVERIFY(!SealedBoxV1::fromJson(smuggledBox, &boxErr).has_value());
        QVERIFY(boxErr.contains(QStringLiteral("disallowed extra key")));

        QJsonObject smuggledOuter = sealed.envelope.toJson();
        smuggledOuter.insert(QStringLiteral("sealed_box"), smuggledBox);
        QVERIFY(!RelayEnvelopeV1::fromJson(smuggledOuter, &boxErr).has_value());
        QVERIFY(boxErr.contains(QStringLiteral("disallowed extra key")));

        // P1-4: Signature MUST be verified BEFORE expiry (forged signature + expired payload -> signer_pubkey_untrusted)
        MeshPayloadV1 expiredPayload = *innerOpt;
        expiredPayload.expiresAtMs = nowMs - 10000;
        const ReceiptSigner imposter(
            QStringLiteral("did:key:alice"),
            QStringLiteral("imposter:1"),
            QByteArray(32, 0x7E)
        );
        const SealResult imposterExpired = SealedBox::seal(
            expiredPayload,
            imposter,
            bobKp.publicKey1216(),
            QStringLiteral("spk-1")
        );
        QVERIFY(imposterExpired.ok);
        const UnsealResult expiredBadSigRes = SealedBox::open(
            imposterExpired.envelope,
            bobKp,
            vec.value(QStringLiteral("sender_ed25519_pubkey_b64")).toString(),
            QStringLiteral("did:key:alice"),
            {},
            QStringLiteral("did:key:bob"),
            nowMs
        );
        QVERIFY(!expiredBadSigRes.ok);
        QCOMPARE(expiredBadSigRes.errorCode, QStringLiteral("signer_pubkey_untrusted"));
    }

    void testPeerKeyStoreKeriPrekeysReplayAndExpiry() {
        qint64 fakeNowMs = 1797143000000LL;
        auto clockFn = [&]() -> qint64 { return fakeNowMs; };

        PeerKeyStore bobStore(clockFn, PeerKeyStore::kMinSpkRetentionMs, /*opkLowWaterMark=*/1);
        QSignalSpy localReplenishSpy(&bobStore, &PeerKeyStore::localOpkReplenishNeeded);
        QSignalSpy remoteReplenishSpy(&bobStore, &PeerKeyStore::remoteOpkReplenishNeeded);

        // 1. Alice KERI inception -> rotation -> revocation
        const Ed25519KeyPairRaw aliceK0 = generateEd25519KeypairRaw();
        const Ed25519KeyPairRaw aliceK1 = generateEd25519KeypairRaw();
        const Ed25519KeyPairRaw aliceK2 = generateEd25519KeypairRaw();
        const Ed25519KeyPairRaw evilKey = generateEd25519KeypairRaw();

        const QString aliceDid = QStringLiteral("did:key:alice-keri");
        auto signEvent = [&](KeyRotationEventV1 ev, const QByteArray &seed32) {
            const QByteArray bytes = JcsCanonicalizer::canonicalizeOrThrow(QJsonValue(ev.signableObject()));
            ev.signatureEd25519B64 = QString::fromLatin1(signEd25519Raw(seed32, bytes).toBase64());
            return ev;
        };

        KeyRotationEventV1 inc;
        inc.eventType = QStringLiteral("inception");
        inc.peerDid = aliceDid;
        inc.seq = 0;
        inc.ed25519PubkeyB64 = aliceK0.pubkeyB64;
        inc.nextKeyCommitmentSha256 = PeerKeyStore::computePreRotationCommitment(aliceK1.pubkeyB64);
        inc = signEvent(inc, aliceK0.seed32);

        QString err;
        QVERIFY2(bobStore.applyKeyEvent(inc, false, &err), qPrintable(err));

        // Uncommitted rotation key MUST fail pre-rotation commitment!
        KeyRotationEventV1 badRot;
        badRot.eventType = QStringLiteral("rotation");
        badRot.peerDid = aliceDid;
        badRot.seq = 1;
        badRot.prevEventDigest = inc.eventDigestSha256();
        badRot.ed25519PubkeyB64 = evilKey.pubkeyB64;
        badRot.nextKeyCommitmentSha256 = PeerKeyStore::computePreRotationCommitment(aliceK2.pubkeyB64);
        badRot = signEvent(badRot, evilKey.seed32);
        QVERIFY(!bobStore.applyKeyEvent(badRot, false, &err));
        QVERIFY(err.contains(QStringLiteral("pre-rotation commitment")));

        // Valid rotation using committed aliceK1
        KeyRotationEventV1 rot;
        rot.eventType = QStringLiteral("rotation");
        rot.peerDid = aliceDid;
        rot.seq = 1;
        rot.prevEventDigest = inc.eventDigestSha256();
        rot.ed25519PubkeyB64 = aliceK1.pubkeyB64;
        rot.nextKeyCommitmentSha256 = PeerKeyStore::computePreRotationCommitment(aliceK2.pubkeyB64);
        rot = signEvent(rot, aliceK1.seed32);
        QVERIFY2(bobStore.applyKeyEvent(rot, false, &err), qPrintable(err));

        // 2. Local SPK (>= 7d previous retention) + OPKs (opk-<ctx>-<uuid>)
        QByteArray spk1Pub;
        const QString spk1Kid = bobStore.rotateLocalSpk(30LL * 24 * 3600 * 1000, &spk1Pub);
        QCOMPARE(spk1Kid, QStringLiteral("spk-1"));

        QByteArray spk2Pub;
        const QString spk2Kid = bobStore.rotateLocalSpk(30LL * 24 * 3600 * 1000, &spk2Pub);
        QCOMPARE(spk2Kid, QStringLiteral("spk-2"));
        QCOMPARE(bobStore.localRetainedSpkCount(), 2);

        const auto opks = bobStore.generateLocalOpks(QStringLiteral("work"), 2);
        QCOMPARE(opks.size(), 2);
        QVERIFY(PeerKeyStore::isValidOpkKid(opks.at(0).kid));
        QVERIFY(opks.at(0).kid.startsWith(QStringLiteral("opk-work-")));
        QVERIFY(opks.at(0).kid != opks.at(1).kid);

        // Register Bob's prekeys on Alice's remote store view & test OPK exhaustion fallback to spk-2
        PeerKeyStore aliceStore(clockFn, PeerKeyStore::kMinSpkRetentionMs, /*opkLowWaterMark=*/1);
        QSignalSpy aliceRemoteSpy(&aliceStore, &PeerKeyStore::remoteOpkReplenishNeeded);
        KeyRotationEventV1 bobInc;
        bobInc.eventType = QStringLiteral("inception");
        bobInc.peerDid = QStringLiteral("did:key:bob");
        bobInc.seq = 0;
        const Ed25519KeyPairRaw bobId = generateEd25519KeypairRaw();
        bobInc.ed25519PubkeyB64 = bobId.pubkeyB64;
        bobInc.nextKeyCommitmentSha256 = PeerKeyStore::computePreRotationCommitment(bobId.pubkeyB64);
        bobInc = signEvent(bobInc, bobId.seed32);
        QVERIFY(aliceStore.applyKeyEvent(bobInc));

        PrekeyBundleV1 bobBundle;
        bobBundle.peerDid = QStringLiteral("did:key:bob");
        bobBundle.spkKid = spk2Kid;
        bobBundle.spkXWingPub1216 = spk2Pub;
        bobBundle.opks = {opks.at(0)};
        QVERIFY(aliceStore.setPeerPrekeys(bobBundle));

        const PrekeySelectionResult sel1 = aliceStore.selectPrekeyForSend(QStringLiteral("did:key:bob"), QStringLiteral("work"));
        QVERIFY(sel1.ok);
        QVERIFY(sel1.usedOpk);
        QCOMPARE(sel1.kid, opks.at(0).kid);
        QCOMPARE(aliceRemoteSpy.count(), 1); // remainingOpks==0 <= lowWaterMark(1)

        // Second select -> OPK exhausted -> falls back to spk-2 + replenish signal!
        const PrekeySelectionResult sel2 = aliceStore.selectPrekeyForSend(QStringLiteral("did:key:bob"), QStringLiteral("work"));
        QVERIFY(sel2.ok);
        QVERIFY(!sel2.usedOpk);
        QVERIFY(sel2.usedSpkFallback);
        QVERIFY(sel2.needsReplenish);
        QCOMPARE(sel2.kid, QStringLiteral("spk-2"));
        QCOMPARE(aliceRemoteSpy.count(), 2);

        // 3. Atomic post-verify OPK purge + wire_digest replay/expiry differentiation
        const ReceiptSigner aliceSigner(aliceDid, QStringLiteral("alice:k1"), aliceK1.seed32);
        MeshPayloadV1 msg;
        msg.messageId = QStringLiteral("msg-opk-1");
        msg.senderDid = aliceDid;
        msg.recipientDid = QStringLiteral("did:key:bob");
        msg.createdAtMs = fakeNowMs;
        msg.expiresAtMs = fakeNowMs + 60000;
        msg.body = QJsonObject{{QStringLiteral("hello"), QStringLiteral("opk")}};

        const SealResult sealedOpk = SealedBox::seal(msg, aliceSigner, opks.at(0).xwingPub1216, opks.at(0).kid);
        QVERIFY(sealedOpk.ok);

        // Tampered envelope targeting opks[0] MUST fail crypto WITHOUT purging the OPK!
        RelayEnvelopeV1 tamperedOpk = sealedOpk.envelope;
        QByteArray tagBytes = QByteArray::fromBase64(tamperedOpk.sealedBox.tagB64.toLatin1());
        tagBytes[0] = static_cast<char>(tagBytes[0] ^ 0xFF);
        tamperedOpk.sealedBox.tagB64 = QString::fromLatin1(tagBytes.toBase64());
        tamperedOpk.wireDigest = tamperedOpk.sealedBox.wireDigestSha256();
        const OpenEnvelopeResult failTamper = bobStore.openAndVerifyEnvelope(tamperedOpk, QStringLiteral("did:key:bob"));
        QCOMPARE(failTamper.status, OpenEnvelopeStatus::CryptoFailed);
        QCOMPARE(bobStore.localOpkCount(QStringLiteral("work")), 2); // OPK still intact!

        // Now open valid envelope -> succeeds, purges opks[0], emits localOpkReplenishNeeded (remaining=1 <= 1)
        const OpenEnvelopeResult okOpk = bobStore.openAndVerifyEnvelope(sealedOpk.envelope, QStringLiteral("did:key:bob"));
        QCOMPARE(okOpk.status, OpenEnvelopeStatus::Ok);
        QVERIFY(okOpk.opkConsumed);
        QCOMPARE(bobStore.localOpkCount(QStringLiteral("work")), 1);
        QCOMPARE(localReplenishSpy.count(), 1);

        // Replaying EXACT same envelope -> ReplayDetected (even though OPK was purged!)
        const OpenEnvelopeResult replayRes = bobStore.openAndVerifyEnvelope(sealedOpk.envelope, QStringLiteral("did:key:bob"));
        QCOMPARE(replayRes.status, OpenEnvelopeStatus::ReplayDetected);

        // Fresh envelope targeting already-consumed OPK -> KeyExpired!
        MeshPayloadV1 msg2 = msg;
        msg2.messageId = QStringLiteral("msg-opk-reuse-attempt");
        const SealResult reusedOpk = SealedBox::seal(msg2, aliceSigner, opks.at(0).xwingPub1216, opks.at(0).kid);
        const OpenEnvelopeResult expiredKeyRes = bobStore.openAndVerifyEnvelope(reusedOpk.envelope, QStringLiteral("did:key:bob"));
        QCOMPARE(expiredKeyRes.status, OpenEnvelopeStatus::KeyExpired);

        // Message encrypted to retired spk-1 still decrypts at +6 days (< 7d retention)
        MeshPayloadV1 msgSpk1 = msg;
        msgSpk1.messageId = QStringLiteral("msg-spk1-inflight");
        msgSpk1.expiresAtMs = fakeNowMs + 10LL * 24 * 3600 * 1000;
        const SealResult sealedSpk1 = SealedBox::seal(msgSpk1, aliceSigner, spk1Pub, spk1Kid);
        fakeNowMs += 6LL * 24 * 3600 * 1000;
        const OpenEnvelopeResult okSpk1 = bobStore.openAndVerifyEnvelope(sealedSpk1.envelope, QStringLiteral("did:key:bob"));
        QCOMPARE(okSpk1.status, OpenEnvelopeStatus::Ok);

        // Fresh expired message (expires_at_ms < now) -> MessageExpired!
        MeshPayloadV1 msgExpired = msg;
        msgExpired.messageId = QStringLiteral("msg-expired");
        msgExpired.expiresAtMs = fakeNowMs - 1000;
        const SealResult sealedExp = SealedBox::seal(msgExpired, aliceSigner, spk2Pub, spk2Kid);
        const OpenEnvelopeResult msgExpRes = bobStore.openAndVerifyEnvelope(sealedExp.envelope, QStringLiteral("did:key:bob"));
        QCOMPARE(msgExpRes.status, OpenEnvelopeStatus::MessageExpired);

        // Past 7d retention window -> spk-1 pruned -> KeyExpired!
        fakeNowMs += 2LL * 24 * 3600 * 1000; // total +8 days
        bobStore.pruneRetiredLocalSpks();
        QCOMPARE(bobStore.localRetainedSpkCount(), 1);
        MeshPayloadV1 msgSpk1Late = msg;
        msgSpk1Late.messageId = QStringLiteral("msg-spk1-late");
        msgSpk1Late.expiresAtMs = fakeNowMs + 60000;
        const SealResult sealedSpk1Late = SealedBox::seal(msgSpk1Late, aliceSigner, spk1Pub, spk1Kid);
        const OpenEnvelopeResult lateRes = bobStore.openAndVerifyEnvelope(sealedSpk1Late.envelope, QStringLiteral("did:key:bob"));
        QCOMPARE(lateRes.status, OpenEnvelopeStatus::KeyExpired);

        // 4. Revocation fails closed everywhere!
        KeyRotationEventV1 rev;
        rev.eventType = QStringLiteral("revocation");
        rev.peerDid = aliceDid;
        rev.seq = 2;
        rev.prevEventDigest = rot.eventDigestSha256();
        rev.ed25519PubkeyB64 = aliceK2.pubkeyB64; // pre-rotated recovery key revokes!
        rev = signEvent(rev, aliceK2.seed32);
        QVERIFY2(bobStore.applyKeyEvent(rev, false, &err), qPrintable(err));
        QVERIFY(bobStore.isPeerRevoked(aliceDid));

        // Subsequent rotation after revocation MUST fail closed!
        KeyRotationEventV1 postRev = rot;
        postRev.seq = 3;
        postRev.prevEventDigest = rev.eventDigestSha256();
        QVERIFY(!bobStore.applyKeyEvent(postRev));

        // Envelope from revoked sender MUST fail closed with PeerRevoked!
        MeshPayloadV1 msgFromRevoked = msg;
        msgFromRevoked.messageId = QStringLiteral("msg-revoked");
        msgFromRevoked.expiresAtMs = fakeNowMs + 60000;
        const SealResult sealedRev = SealedBox::seal(msgFromRevoked, aliceSigner, spk2Pub, spk2Kid);
        const OpenEnvelopeResult revOpenRes = bobStore.openAndVerifyEnvelope(sealedRev.envelope, QStringLiteral("did:key:bob"));
        QCOMPARE(revOpenRes.status, OpenEnvelopeStatus::PeerRevoked);

        // P1-2: Omitted expires_at_ms (<= 0) MUST fail closed!
        const Ed25519KeyPairRaw carolK = generateEd25519KeypairRaw();
        const QString carolDid = QStringLiteral("did:key:carol-expiry");
        KeyRotationEventV1 carolInc;
        carolInc.eventType = QStringLiteral("inception");
        carolInc.peerDid = carolDid;
        carolInc.seq = 0;
        carolInc.ed25519PubkeyB64 = carolK.pubkeyB64;
        carolInc.nextKeyCommitmentSha256 = PeerKeyStore::computePreRotationCommitment(carolK.pubkeyB64);
        carolInc = signEvent(carolInc, carolK.seed32);
        QVERIFY(bobStore.applyKeyEvent(carolInc));

        const ReceiptSigner carolSigner(carolDid, QStringLiteral("carol:0"), carolK.seed32);
        MeshPayloadV1 noExpMsg = msg;
        noExpMsg.senderDid = carolDid;
        noExpMsg.messageId = QStringLiteral("msg-no-exp");
        noExpMsg.expiresAtMs = 0;
        const SealResult sealedNoExp = SealedBox::seal(noExpMsg, carolSigner, spk2Pub, spk2Kid);
        QVERIFY(sealedNoExp.ok);
        const OpenEnvelopeResult noExpRes = bobStore.openAndVerifyEnvelope(sealedNoExp.envelope, QStringLiteral("did:key:bob"));
        QCOMPARE(noExpRes.status, OpenEnvelopeStatus::InvalidEnvelope);
        QCOMPARE(noExpRes.unseal.errorCode, QStringLiteral("missing_expires_at_ms"));

        // P1-2: SPK wire_digest MUST stay in replay cache past 7d default window (retained through spkExpiresAtMs + retention)
        MeshPayloadV1 longSpkMsg = noExpMsg;
        longSpkMsg.messageId = QStringLiteral("msg-spk2-replay-long");
        longSpkMsg.expiresAtMs = fakeNowMs + 40LL * 24 * 3600 * 1000;
        const SealResult sealedLongSpk = SealedBox::seal(longSpkMsg, carolSigner, spk2Pub, spk2Kid);
        QVERIFY(bobStore.openAndVerifyEnvelope(sealedLongSpk.envelope, QStringLiteral("did:key:bob")).status == OpenEnvelopeStatus::Ok);
        fakeNowMs += 8LL * 24 * 3600 * 1000; // > 7 days later, spk-2 still active
        QCOMPARE(bobStore.openAndVerifyEnvelope(sealedLongSpk.envelope, QStringLiteral("did:key:bob")).status, OpenEnvelopeStatus::ReplayDetected);

        // P1-2: Active SPK past its expiresAtMs MUST fail closed with KeyExpired!
        fakeNowMs += 30LL * 24 * 3600 * 1000; // past spk-2 30d expiry
        MeshPayloadV1 lateActiveSpkMsg = noExpMsg;
        lateActiveSpkMsg.messageId = QStringLiteral("msg-spk2-expired-active");
        lateActiveSpkMsg.expiresAtMs = fakeNowMs + 60000;
        const SealResult sealedLateActive = SealedBox::seal(lateActiveSpkMsg, carolSigner, spk2Pub, spk2Kid);
        QCOMPARE(bobStore.openAndVerifyEnvelope(sealedLateActive.envelope, QStringLiteral("did:key:bob")).status, OpenEnvelopeStatus::KeyExpired);

        // P1-5: Silent ML-DSA-65 downgrade MUST fail closed even when requirePqc* == false!
        const Ed25519KeyPairRaw daveEd = generateEd25519KeypairRaw();
        const KeyPairPem davePqc = generateMlDsa65KeypairPem();
        QVERIFY(davePqc.ok);
        const QString daveDid = QStringLiteral("did:key:dave-pqc");
        KeyRotationEventV1 daveBadInc;
        daveBadInc.eventType = QStringLiteral("inception");
        daveBadInc.peerDid = daveDid;
        daveBadInc.seq = 0;
        daveBadInc.ed25519PubkeyB64 = daveEd.pubkeyB64;
        daveBadInc.mlDsa65PubPem = davePqc.publicKeyPem;
        daveBadInc.nextKeyCommitmentSha256 = PeerKeyStore::computePreRotationCommitment(daveEd.pubkeyB64, davePqc.publicKeyPem);
        daveBadInc = signEvent(daveBadInc, daveEd.seed32); // Missing ML-DSA-65 signature!
        QVERIFY(!bobStore.applyKeyEvent(daveBadInc, /*requirePqcSignature=*/false, &err));
        QVERIFY(err.contains(QStringLiteral("ML-DSA-65")));

        // Valid PQC inception, then envelope signed only with Ed25519 (downgrade attempt) -> MUST fail!
        {
            const QByteArray evBytes = JcsCanonicalizer::canonicalizeOrThrow(QJsonValue(daveBadInc.signableObject()));
            daveBadInc.signatureMlDsa65B64 = QString::fromLatin1(signMlDsa65Pem(davePqc.privateKeyPem, evBytes).toBase64());
        }
        QVERIFY2(bobStore.applyKeyEvent(daveBadInc, false, &err), qPrintable(err));
        QByteArray spk3Pub;
        const QString spk3Kid = bobStore.rotateLocalSpk(30LL * 24 * 3600 * 1000, &spk3Pub);
        const ReceiptSigner daveEdOnlySigner(daveDid, QStringLiteral("dave:ed-only"), daveEd.seed32);
        MeshPayloadV1 downgradeMsg = noExpMsg;
        downgradeMsg.senderDid = daveDid;
        downgradeMsg.messageId = QStringLiteral("msg-pqc-downgrade");
        downgradeMsg.expiresAtMs = fakeNowMs + 60000;
        const SealResult sealedDowngrade = SealedBox::seal(downgradeMsg, daveEdOnlySigner, spk3Pub, spk3Kid);
        const OpenEnvelopeResult downgradeRes = bobStore.openAndVerifyEnvelope(sealedDowngrade.envelope, QStringLiteral("did:key:bob"), /*requirePqcSenderSig=*/false);
        QCOMPARE(downgradeRes.status, OpenEnvelopeStatus::SignatureFailed);
        QCOMPARE(downgradeRes.unseal.errorCode, QStringLiteral("pqc_signature_missing"));

        // P0-1: Concurrent SPK rotation/pruning + OPK consumption under ASan+UBSan (zero use-after-cleanse race!)
        {
            std::atomic<qint64> atomicNow{1800000000000LL};
            PeerKeyStore concStore([&]() { return atomicNow.load(); }, PeerKeyStore::kMinSpkRetentionMs, 1);
            const Ed25519KeyPairRaw senderK = generateEd25519KeypairRaw();
            const QString senderDid = QStringLiteral("did:key:conc-sender");
            KeyRotationEventV1 sInc;
            sInc.eventType = QStringLiteral("inception");
            sInc.peerDid = senderDid;
            sInc.seq = 0;
            sInc.ed25519PubkeyB64 = senderK.pubkeyB64;
            sInc.nextKeyCommitmentSha256 = PeerKeyStore::computePreRotationCommitment(senderK.pubkeyB64);
            sInc = signEvent(sInc, senderK.seed32);
            QVERIFY(concStore.applyKeyEvent(sInc));

            QByteArray cSpk1Pub;
            const QString cSpk1Kid = concStore.rotateLocalSpk(30LL * 24 * 3600 * 1000, &cSpk1Pub);
            QByteArray cSpk2Pub;
            (void)concStore.rotateLocalSpk(30LL * 24 * 3600 * 1000, &cSpk2Pub);
            const auto cOpks = concStore.generateLocalOpks(QStringLiteral("work"), 2);
            QCOMPARE(cOpks.size(), 2);

            const ReceiptSigner sSigner(senderDid, QStringLiteral("s:0"), senderK.seed32);
            MeshPayloadV1 cMsg;
            cMsg.senderDid = senderDid;
            cMsg.recipientDid = QStringLiteral("did:key:bob");
            cMsg.createdAtMs = atomicNow.load();
            cMsg.expiresAtMs = atomicNow.load() + 60LL * 24 * 3600 * 1000;
            cMsg.body = QJsonObject{{QStringLiteral("race"), 1}};

            cMsg.messageId = QStringLiteral("conc-opk-1");
            const SealResult opkSealed = SealedBox::seal(cMsg, sSigner, cOpks.at(0).xwingPub1216, cOpks.at(0).kid);
            cMsg.messageId = QStringLiteral("conc-spk-1");
            const SealResult spkSealed = SealedBox::seal(cMsg, sSigner, cSpk1Pub, cSpk1Kid);

            // Race 4 threads opening the same OPK + concurrent SPK rotation/prune!
            std::atomic<int> okOpkCount{0};
            std::vector<QThread *> workers;
            for (int t = 0; t < 4; ++t) {
                auto *th = QThread::create([&, t]() {
                    const auto r = concStore.openAndVerifyEnvelope(opkSealed.envelope, QStringLiteral("did:key:bob"));
                    if (r.status == OpenEnvelopeStatus::Ok) {
                        okOpkCount.fetch_add(1);
                    }
                    if (t == 0) {
                        atomicNow.fetch_add(8LL * 24 * 3600 * 1000);
                        concStore.pruneRetiredLocalSpks();
                    }
                    (void)concStore.openAndVerifyEnvelope(spkSealed.envelope, QStringLiteral("did:key:bob"));
                });
                th->start();
                workers.push_back(th);
            }
            for (QThread *th : workers) {
                QVERIFY(th->wait(5000));
                delete th;
            }
            QCOMPARE(okOpkCount.load(), 1);
        }
        (void)remoteReplenishSpy;
    }

    void testDelegationChainVerifierAdversarialVectors() {
        const QJsonObject vec = loadVectorFile(QStringLiteral("spec/vectors/delegation_chain_adversarial.json"));
        QVERIFY(!vec.isEmpty());

        const QJsonObject pinnedObj = vec.value(QStringLiteral("pinned_keys_ed25519_b64")).toObject();
        DelegationChainVerifier::KeyResolver resolver = [&](const QString &did) -> PinnedSignerKey {
            PinnedSignerKey k;
            const QString pub = pinnedObj.value(did).toString();
            if (!pub.isEmpty()) {
                k.found = true;
                k.ed25519PubkeyB64 = pub;
            }
            return k;
        };

        auto parseChain = [](const QJsonArray &arr) -> QVector<AuthorityGrantV1> {
            QVector<AuthorityGrantV1> out;
            for (const QJsonValue &v : arr) {
                const auto g = AuthorityGrantV1::fromJson(v.toObject());
                if (g.has_value()) {
                    out.append(*g);
                }
            }
            return out;
        };

        DelegationVerifyPolicy policy;
        policy.nowMs = vec.value(QStringLiteral("verify_now_ms")).toInteger();
        policy.expectedAudience = vec.value(QStringLiteral("expected_audience")).toString();
        policy.expectedTxnContextHash = vec.value(QStringLiteral("expected_txn_context_hash")).toString();
        policy.requiredScopes = {QStringLiteral("mesh:read")};

        const QVector<AuthorityGrantV1> validChain = parseChain(vec.value(QStringLiteral("valid_3_hop_chain")).toArray());
        QCOMPARE(validChain.size(), 3);
        const DelegationVerifyResult validRes = DelegationChainVerifier::verifyChain(validChain, resolver, policy);
        QVERIFY2(validRes.ok, qPrintable(validRes.reason));
        QCOMPARE(validRes.effectiveScopes, QStringList{QStringLiteral("mesh:read")});
        QCOMPARE(validRes.minCoarAssuranceRung, 2);

        const QJsonArray advCases = vec.value(QStringLiteral("adversarial_cases")).toArray();
        QCOMPARE(advCases.size(), 7);
        for (const QJsonValue &av : advCases) {
            const QJsonObject ac = av.toObject();
            const QVector<AuthorityGrantV1> chain = parseChain(ac.value(QStringLiteral("chain")).toArray());
            const DelegationVerifyResult res = DelegationChainVerifier::verifyChain(chain, resolver, policy);
            QVERIFY2(!res.ok, qPrintable(ac.value(QStringLiteral("name")).toString() + " unexpectedly passed"));
            QCOMPARE(res.errorCode, ac.value(QStringLiteral("expected_error_code")).toString());
        }

        // Exact depth=10 boundary MUST pass; depth=11 fails; COAR rung 5 fails; revoked delegator fails.
        std::vector<ReceiptSigner> signers;
        std::vector<QByteArray> pqcPubs;
        signers.reserve(11);
        pqcPubs.reserve(11);
        QHash<QString, PinnedSignerKey> pqcMap;
        for (int i = 0; i <= 10; ++i) {
            QByteArray pqcPub;
            const QString did = QStringLiteral("did:key:pqc-%1").arg(i);
            ReceiptSigner s = ReceiptSigner::generateEphemeral(did, QStringLiteral("k:%1").arg(i), true, &pqcPub);
            PinnedSignerKey pk;
            pk.found = true;
            pk.ed25519PubkeyB64 = s.ed25519PubkeyB64();
            pk.mlDsa65PubPem = pqcPub;
            pqcMap.insert(did, pk);
            signers.push_back(std::move(s));
            pqcPubs.push_back(std::move(pqcPub));
        }

        QVector<AuthorityGrantV1> depth10;
        for (int i = 0; i < 10; ++i) {
            AuthorityGrantV1 g;
            g.grantId = QStringLiteral("ag10-%1").arg(i);
            g.delegator = signers.at(static_cast<size_t>(i)).signerDid();
            g.delegate = signers.at(static_cast<size_t>(i + 1)).signerDid();
            g.audience = QStringLiteral("did:web:mesh.omarchy.local");
            g.scopes = {QStringLiteral("mesh:read")};
            g.issuedAtIso = QStringLiteral("2026-12-13T06:00:00.000Z");
            g.expiresAtIso = QStringLiteral("2026-12-13T12:00:00.000Z");
            g.revocable = true;
            g.coarAssuranceRung = 4;
            const AuthorityGrantV1 *par = i == 0 ? nullptr : &depth10.last();
            depth10.append(DelegationChainVerifier::signGrant(std::move(g), signers.at(static_cast<size_t>(i)), par));
        }
        DelegationVerifyPolicy pqcPolicy = policy;
        pqcPolicy.expectedTxnContextHash.clear();
        pqcPolicy.requirePqcSignature = true;
        const auto d10Res = DelegationChainVerifier::verifyChain(
            depth10,
            [&](const QString &did) { return pqcMap.value(did); },
            pqcPolicy
        );
        QVERIFY2(d10Res.ok, qPrintable(d10Res.reason));
        QCOMPARE(d10Res.minCoarAssuranceRung, 4);

        // COAR assurance rung out of 0..4 bounds rejected
        QJsonObject badRungJson = depth10.at(0).toJson();
        badRungJson.insert(QStringLiteral("coar_assurance_rung"), 5);
        QString parseErr;
        QVERIFY(!AuthorityGrantV1::fromJson(badRungJson, &parseErr).has_value());
        QVERIFY(parseErr.contains(QStringLiteral("coar_assurance_rung")));

        // P1-5: Silent ML-DSA-65 downgrade in DelegationChainVerifier MUST fail closed even with requirePqcSignature=false
        {
            AuthorityGrantV1 strippedPqcGrant = depth10.at(0);
            strippedPqcGrant.proof->mldsa65SigB64.clear();
            strippedPqcGrant.proof->mldsa65PubkeyFpSha256.clear();
            DelegationVerifyPolicy nonStrictPqcPolicy = pqcPolicy;
            nonStrictPqcPolicy.requirePqcSignature = false;
            const auto downgradeChainRes = DelegationChainVerifier::verifyChain(
                {strippedPqcGrant},
                [&](const QString &did) { return pqcMap.value(did); },
                nonStrictPqcPolicy
            );
            QVERIFY(!downgradeChainRes.ok);
            QCOMPARE(downgradeChainRes.errorCode, QStringLiteral("pqc_signature_missing"));
        }

        // P1-6: Direct assertChainNarrowing MUST validate COAR rung 0..4 and prefer RFC 3339 expiresAtIso,
        // and verifyChain MUST pass prevValidated (not unvalidated raw chain[i-1])!
        {
            AuthorityGrantV1 badParent = depth10.at(0);
            badParent.coarAssuranceRung = 99;
            QString nc;
            QString nr;
            QVERIFY(!DelegationChainVerifier::assertChainNarrowing(badParent, depth10.at(1), &nc, &nr));
            QCOMPARE(nc, QStringLiteral("invalid_coar_assurance_rung"));

            AuthorityGrantV1 forgedChild = depth10.at(1);
            forgedChild.expiresAtIso = QStringLiteral("2026-12-13T13:00:00.000Z");
            forgedChild.expiresAtMs = depth10.at(0).expiresAtMs - 1000;
            QVERIFY(!DelegationChainVerifier::assertChainNarrowing(depth10.at(0), forgedChild, &nc, &nr));
            QCOMPARE(nc, QStringLiteral("expiry_extension"));

            // Forged C++ expiresAtMs on parent inside verifyChain MUST NOT widen child expiry
            // because verifyChain validates parent into prevValidated from expiresAtIso.
            AuthorityGrantV1 tamperedRawParent = validChain.at(0);
            tamperedRawParent.expiresAtMs = 9999999999999LL;
            AuthorityGrantV1 extendedChild = validChain.at(1);
            extendedChild.expiresAtIso = QStringLiteral("2026-12-13T12:30:00.000Z");
            extendedChild = DelegationChainVerifier::signGrant(
                std::move(extendedChild),
                ReceiptSigner(
                    validChain.at(1).delegator,
                    QStringLiteral("k:1"),
                    QByteArray(32, static_cast<char>(0xA1))
                ),
                &tamperedRawParent
            );
            const auto forgedMsRes = DelegationChainVerifier::verifyChain(
                {tamperedRawParent, extendedChild},
                resolver,
                policy
            );
            QVERIFY(!forgedMsRes.ok);
            QCOMPARE(forgedMsRes.errorCode, QStringLiteral("expiry_extension"));

            // v0.2.0 monotonicity: child.issuedAtMs >= parent.issuedAtMs AND child.coarAssuranceRung <= parent.coarAssuranceRung
            AuthorityGrantV1 regressedIssued = depth10.at(1);
            regressedIssued.issuedAtIso = QStringLiteral("2026-12-13T05:59:59.000Z");
            regressedIssued.issuedAtMs = depth10.at(0).issuedAtMs + 1000; // Forged C++ ms must not bypass ISO check
            QVERIFY(!DelegationChainVerifier::assertChainNarrowing(depth10.at(0), regressedIssued, &nc, &nr));
            QCOMPARE(nc, QStringLiteral("issued_at_regression"));

            AuthorityGrantV1 parentRung2 = validChain.at(0);
            parentRung2.coarAssuranceRung = 2;
            AuthorityGrantV1 escalatedChild = validChain.at(1);
            escalatedChild.coarAssuranceRung = 3;
            escalatedChild.parHashSha256 = parentRung2.fullGrantHashSha256();
            QVERIFY(!DelegationChainVerifier::assertChainNarrowing(parentRung2, escalatedChild, &nc, &nr));
            QCOMPARE(nc, QStringLiteral("coar_rung_escalation"));
        }
    }

    void vaultBundleRoundTripAdversarialAndGoldenVectors() {
        QTemporaryDir tmp;
        QVERIFY(tmp.isValid());

        // 1. Create deterministic multi-chunk input files (> 64 KiB so multi-chunk Merkle runs)
        const QString srcDir = tmp.path() + QStringLiteral("/src");
        QVERIFY(QDir().mkpath(srcDir + QStringLiteral("/sub")));
        const QString fileA = srcDir + QStringLiteral("/alpha.txt");
        const QString fileB = srcDir + QStringLiteral("/sub/beta.bin");
        const QByteArray dataA("Hello Omarchy Share Vault — deterministic vector payload!\n");
        QByteArray dataB(70 * 1024, '\0');
        for (int i = 0; i < dataB.size(); ++i) {
            dataB[i] = static_cast<char>((i * 31 + 7) & 0xFF);
        }
        {
            QFile fa(fileA);
            QVERIFY(fa.open(QIODevice::WriteOnly));
            QCOMPARE(fa.write(dataA), dataA.size());
        }
        {
            QFile fb(fileB);
            QVERIFY(fb.open(QIODevice::WriteOnly));
            QCOMPARE(fb.write(dataB), dataB.size());
        }

        const QString tarPath = tmp.path() + QStringLiteral("/bundle.tar");
        const VaultPackResult packed = VaultBundleCrypto::packCanonicalTar(
            {
                VaultInputFile{QStringLiteral("sub/beta.bin"), fileB},
                VaultInputFile{QStringLiteral("alpha.txt"), fileA},
            },
            tarPath
        );
        QVERIFY2(packed.ok, qPrintable(packed.error));
        QCOMPARE(packed.manifest.entries.size(), 2);
        QCOMPARE(packed.manifest.entries.at(0).relPath, QStringLiteral("alpha.txt")); // canonical sort!
        QCOMPARE(packed.manifest.entries.at(1).relPath, QStringLiteral("sub/beta.bin"));

        const QString bundleId = QStringLiteral("vb_01JXYZTEST0001");
        const QString domainId = QStringLiteral("dom_tony_creator_01");
        const QByteArray dek32 = QByteArray::fromHex(
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
        );
        const QString encPath = tmp.path() + QStringLiteral("/bundle.enc");
        const VaultEncryptResult enc = VaultBundleCrypto::encryptFileToChunkedCiphertext(
            tarPath,
            encPath,
            dek32,
            bundleId,
            domainId,
            packed.manifestSha256Hex,
            kVaultMinChunkSizeBytes // 64 KiB -> 2 chunks
        );
        QVERIFY2(enc.ok, qPrintable(enc.error));
        QCOMPARE(enc.totalChunks, 2);
        QVERIFY(isLowerHex64(enc.ciphertextMerkleSha256));

        // 2. Mid-chunk abort callback (PrivacyShieldLock simulation) removes partial file cleanly
        {
            const QString abortPath = tmp.path() + QStringLiteral("/aborted.enc");
            int polls = 0;
            const VaultEncryptResult aborted = VaultBundleCrypto::encryptFileToChunkedCiphertext(
                tarPath,
                abortPath,
                dek32,
                bundleId,
                domainId,
                packed.manifestSha256Hex,
                kVaultMinChunkSizeBytes,
                [&polls]() { return ++polls >= 2; }
            );
            QVERIFY(!aborted.ok);
            QVERIFY(aborted.aborted);
            QVERIFY(!QFileInfo::exists(abortPath));
            QVERIFY(!QFileInfo::exists(abortPath + QStringLiteral(".part")));
        }

        // 3. Deterministic X-Wing DEK wrap/unwrap round-trip
        const QByteArray recSeed32 = QByteArray::fromHex(
            "1111111111111111111111111111111111111111111111111111111111111111"
        );
        const XWingKem::KeyPair recKp = XWingKem::deriveKeyPairFromSeed(recSeed32);
        QVERIFY(recKp.isValid());
        const QByteArray encapSeed64 = QByteArray::fromHex(
            "2222222222222222222222222222222222222222222222222222222222222222"
            "3333333333333333333333333333333333333333333333333333333333333333"
        );
        const QByteArray wrapNonce12 = QByteArray::fromHex("aabbccddeeff001122334455");
        QString wrapErr;
        const auto wrappedDek = VaultBundleCrypto::wrapDekForRecipientXWing(
            dek32,
            recKp.publicKey1216(),
            bundleId,
            packed.manifestSha256Hex,
            encapSeed64,
            wrapNonce12,
            &wrapErr
        );
        QVERIFY2(wrappedDek.has_value(), qPrintable(wrapErr));

        const auto unwrappedDek = VaultBundleCrypto::unwrapDekForRecipientXWing(
            *wrappedDek,
            recKp,
            bundleId,
            packed.manifestSha256Hex,
            &wrapErr
        );
        QVERIFY2(unwrappedDek.has_value(), qPrintable(wrapErr));
        QCOMPARE(*unwrappedDek, dek32);

        // Wrong bundleId MUST fail DEK unwrap (AAD binding)
        QVERIFY(!VaultBundleCrypto::unwrapDekForRecipientXWing(
            *wrappedDek,
            recKp,
            QStringLiteral("vb_WRONG_BUNDLE_ID"),
            packed.manifestSha256Hex
        ).has_value());

        // 4. VaultPointerV1 validation + presigned URL rejection
        VaultPointerV1 ptr;
        ptr.bundleId = bundleId;
        ptr.cubiDomain = QStringLiteral("tony.cubicube.com");
        ptr.grantUrl = QStringLiteral("https://cubicube.com/api/v1/vault/dom_tony_creator_01/bundles/vb_01JXYZTEST0001/download-grant");
        ptr.manifestSha256 = packed.manifestSha256Hex;
        ptr.ciphertextMerkleSha256 = enc.ciphertextMerkleSha256;
        ptr.chunkSizeBytes = enc.chunkSizeBytes;
        ptr.totalChunks = enc.totalChunks;
        ptr.totalCiphertextBytes = enc.totalCiphertextBytes;
        ptr.wrappedDekB64 = *wrappedDek;
        ptr.itemCount = 2;
        ptr.summaryLabel = QStringLiteral("Day 1 Deep Archive Bundle");
        ptr.expiresAt = QStringLiteral("2027-01-14T00:00:00Z");

        QString ptrErr;
        const auto parsedPtr = VaultPointerV1::fromJson(ptr.toJson(), &ptrErr);
        QVERIFY2(parsedPtr.has_value(), qPrintable(ptrErr));

        // Presigned S3/R2 URL MUST be rejected fail-closed!
        QJsonObject badPtrJson = ptr.toJson();
        badPtrJson.insert(
            QStringLiteral("grant_url"),
            QStringLiteral("https://r2.cloudflarestorage.com/bucket/blob?X-Amz-Signature=deadbeef")
        );
        QVERIFY(!VaultPointerV1::fromJson(badPtrJson).has_value());

        // 5. Decrypt & safe unpack round-trip
        const QString decTarPath = tmp.path() + QStringLiteral("/dec.tar");
        const VaultDecryptResult dec = VaultBundleCrypto::decryptChunkedCiphertextToFile(
            encPath,
            decTarPath,
            *unwrappedDek,
            bundleId,
            domainId,
            packed.manifestSha256Hex,
            enc.ciphertextMerkleSha256,
            enc.chunkSizeBytes,
            enc.totalChunks
        );
        QVERIFY2(dec.ok, qPrintable(dec.error));
        QCOMPARE(dec.computedMerkleSha256, enc.ciphertextMerkleSha256);

        const QString outDir = tmp.path() + QStringLiteral("/extracted");
        const VaultUnpackResult unpacked = VaultBundleCrypto::unpackCanonicalTarSafe(
            decTarPath,
            outDir,
            packed.manifestSha256Hex
        );
        QVERIFY2(unpacked.ok, qPrintable(unpacked.error));
        QCOMPARE(unpacked.extractedFiles.size(), 2);
        {
            QFile outA(outDir + QStringLiteral("/alpha.txt"));
            QVERIFY(outA.open(QIODevice::ReadOnly));
            QCOMPARE(outA.readAll(), dataA);
            QFile outB(outDir + QStringLiteral("/sub/beta.bin"));
            QVERIFY(outB.open(QIODevice::ReadOnly));
            QCOMPARE(outB.readAll(), dataB);
        }

        // 6. Adversarial: cross-bundle splice, bitflip, truncation, extraction cap, and Zip-Slip/symlink
        QVERIFY(!VaultBundleCrypto::decryptChunkedCiphertextToFile(
            encPath,
            tmp.path() + QStringLiteral("/bad-splice.tar"),
            dek32,
            bundleId,
            QStringLiteral("dom_OTHER_TENANT"),
            packed.manifestSha256Hex,
            enc.ciphertextMerkleSha256,
            enc.chunkSizeBytes,
            enc.totalChunks
        ).ok);

        {
            QFile origEnc(encPath);
            QVERIFY(origEnc.open(QIODevice::ReadOnly));
            QByteArray rawCt = origEnc.readAll();

            // Truncate final chunk
            const QString truncPath = tmp.path() + QStringLiteral("/trunc.enc");
            QFile tf(truncPath);
            QVERIFY(tf.open(QIODevice::WriteOnly));
            tf.write(rawCt.left(static_cast<int>(kVaultMinChunkSizeBytes + kVaultGcmTagBytes)));
            tf.close();
            QVERIFY(!VaultBundleCrypto::decryptChunkedCiphertextToFile(
                truncPath,
                tmp.path() + QStringLiteral("/bad-trunc.tar"),
                dek32,
                bundleId,
                domainId,
                packed.manifestSha256Hex,
                enc.ciphertextMerkleSha256,
                enc.chunkSizeBytes,
                enc.totalChunks
            ).ok);

            // Bitflip in chunk 0
            rawCt[100] = static_cast<char>(rawCt[100] ^ 0x01);
            const QString flipPath = tmp.path() + QStringLiteral("/flip.enc");
            QFile ff(flipPath);
            QVERIFY(ff.open(QIODevice::WriteOnly));
            ff.write(rawCt);
            ff.close();
            QVERIFY(!VaultBundleCrypto::decryptChunkedCiphertextToFile(
                flipPath,
                tmp.path() + QStringLiteral("/bad-flip.tar"),
                dek32,
                bundleId,
                domainId,
                packed.manifestSha256Hex,
                enc.ciphertextMerkleSha256,
                enc.chunkSizeBytes,
                enc.totalChunks
            ).ok);
        }

        // Extraction byte budget rejection
        QVERIFY(!VaultBundleCrypto::unpackCanonicalTarSafe(
            decTarPath,
            tmp.path() + QStringLiteral("/budget-exceeded"),
            packed.manifestSha256Hex,
            1024 // far smaller than 70 KiB
        ).ok);

        // Path traversal / unsafe path rejection
        QVERIFY(!VaultBundleCrypto::isSafeRelativeEntryPath(QStringLiteral("../evil.txt")));
        QVERIFY(!VaultBundleCrypto::isSafeRelativeEntryPath(QStringLiteral("/etc/passwd")));
        QVERIFY(!VaultBundleCrypto::isSafeRelativeEntryPath(QStringLiteral("a/../../b")));
        QVERIFY(!VaultBundleCrypto::isSafeRelativeEntryPath(QStringLiteral("a\\b")));

        // Malicious tar with symlink entry ('2') rejected
        {
            const QString badTar = tmp.path() + QStringLiteral("/symlink.tar");
            QFile origTar(decTarPath);
            QVERIFY(origTar.open(QIODevice::ReadOnly));
            QByteArray tarBytes = origTar.readAll();
            // Second header starts after manifest header (512) + manifest padded (512) = 1024
            const qint64 secondHdrOff = 1024;
            QVERIFY(tarBytes.size() > secondHdrOff + 512);
            tarBytes[secondHdrOff + 156] = '2'; // symlink typeflag
            // Recompute ustar checksum so header passes checksum and hits typeflag guard
            std::memset(tarBytes.data() + secondHdrOff + 148, ' ', 8);
            quint64 sum = 0;
            for (int i = 0; i < 512; ++i) {
                sum += static_cast<unsigned char>(tarBytes[secondHdrOff + i]);
            }
            const QByteArray oct = QByteArray::number(sum, 8).rightJustified(6, '0');
            std::memcpy(tarBytes.data() + secondHdrOff + 148, oct.constData(), 6);
            tarBytes[secondHdrOff + 154] = '\0';
            tarBytes[secondHdrOff + 155] = ' ';
            QFile bf(badTar);
            QVERIFY(bf.open(QIODevice::WriteOnly));
            bf.write(tarBytes);
            bf.close();
            QVERIFY(!VaultBundleCrypto::unpackCanonicalTarSafe(
                badTar,
                tmp.path() + QStringLiteral("/symlink-out"),
                packed.manifestSha256Hex
            ).ok);
        }

        // 7. Cross-language golden wire vector (C++20 <-> TypeScript/macOS/Agents)
        QJsonObject golden{
            {QStringLiteral("schema"), QStringLiteral("omarchy.vault-wire-vectors/v1")},
            {QStringLiteral("bundle_id"), bundleId},
            {QStringLiteral("domain_id"), domainId},
            {QStringLiteral("dek32_hex"), QString::fromLatin1(dek32.toHex())},
            {QStringLiteral("recipient_xwing_seed32_hex"), QString::fromLatin1(recSeed32.toHex())},
            {QStringLiteral("recipient_xwing_pub1216_b64"), QString::fromLatin1(recKp.publicKey1216().toBase64())},
            {QStringLiteral("wrap_encap_seed64_hex"), QString::fromLatin1(encapSeed64.toHex())},
            {QStringLiteral("wrap_nonce12_hex"), QString::fromLatin1(wrapNonce12.toHex())},
            {QStringLiteral("chunk_size_bytes"), enc.chunkSizeBytes},
            {QStringLiteral("total_chunks"), enc.totalChunks},
            {QStringLiteral("total_ciphertext_bytes"), enc.totalCiphertextBytes},
            {QStringLiteral("manifest_json"), QString::fromUtf8(packed.manifestJsonBytes)},
            {QStringLiteral("manifest_sha256"), packed.manifestSha256Hex},
            {QStringLiteral("tar_sha256"), sha256Hex([&]() { QFile f(tarPath); return f.open(QIODevice::ReadOnly) ? f.readAll() : QByteArray{}; }())},
            {QStringLiteral("ciphertext_sha256"), sha256Hex([&]() { QFile f(encPath); return f.open(QIODevice::ReadOnly) ? f.readAll() : QByteArray{}; }())},
            {QStringLiteral("ciphertext_merkle_sha256"), enc.ciphertextMerkleSha256},
            {QStringLiteral("chunk0_aad"), QString::fromUtf8(VaultBundleCrypto::buildChunkAadBytes(bundleId, domainId, packed.manifestSha256Hex, 0, enc.totalChunks, false))},
            {QStringLiteral("chunk0_key_hex"), QString::fromLatin1(VaultBundleCrypto::deriveChunkKey32(dek32, bundleId, packed.manifestSha256Hex, 0).toHex())},
            {QStringLiteral("chunk0_nonce_hex"), QString::fromLatin1(VaultBundleCrypto::deriveChunkNonce12(dek32, bundleId, packed.manifestSha256Hex, 0).toHex())},
            {QStringLiteral("chunk0_leaf_sha256"), enc.chunks.at(0).leafHashHex},
            {QStringLiteral("chunk1_leaf_sha256"), enc.chunks.at(1).leafHashHex},
            {QStringLiteral("wrapped_dek_b64"), *wrappedDek},
            {QStringLiteral("pointer"), ptr.toJson()},
        };

        const QString vecPath = QString::fromUtf8(OMARCHYKIT_SOURCE_DIR) + QStringLiteral("/spec/vectors/vault_wire_v1.json");
        if (qEnvironmentVariable("OMARCHY_WRITE_VAULT_VECTORS") == QLatin1String("1")) {
            QDir().mkpath(QFileInfo(vecPath).absolutePath());
            QFile vf(vecPath);
            QVERIFY(vf.open(QIODevice::WriteOnly | QIODevice::Truncate));
            vf.write(QJsonDocument(golden).toJson(QJsonDocument::Indented));
            vf.close();
        }
        QFile vf(vecPath);
        QVERIFY2(vf.open(QIODevice::ReadOnly), qPrintable(QStringLiteral("missing golden vector: ") + vecPath));
        const QJsonObject expected = QJsonDocument::fromJson(vf.readAll()).object();
        QCOMPARE(golden.value(QStringLiteral("manifest_sha256")).toString(), expected.value(QStringLiteral("manifest_sha256")).toString());
        QCOMPARE(golden.value(QStringLiteral("tar_sha256")).toString(), expected.value(QStringLiteral("tar_sha256")).toString());
        QCOMPARE(golden.value(QStringLiteral("ciphertext_sha256")).toString(), expected.value(QStringLiteral("ciphertext_sha256")).toString());
        QCOMPARE(golden.value(QStringLiteral("ciphertext_merkle_sha256")).toString(), expected.value(QStringLiteral("ciphertext_merkle_sha256")).toString());
        QCOMPARE(golden.value(QStringLiteral("wrapped_dek_b64")).toString(), expected.value(QStringLiteral("wrapped_dek_b64")).toString());
    }

    void testVaultMerkleProofAndStreamSuite() {
        QVector<QByteArray> leaves;
        for (int i = 0; i < 5; ++i) {
            leaves.append(VaultBundleCrypto::computeChunkLeafHash32(i, QByteArray(128, static_cast<char>('a' + i))));
        }
        const QString root = VaultBundleCrypto::computeMerkleRootSha256Hex(leaves);
        for (int i = 0; i < leaves.size(); ++i) {
            const auto proof = VaultBundleCrypto::buildChunkMerkleProof(leaves, i);
            QVERIFY(proof.has_value());
            QCOMPARE(proof->rootSha256Hex, root);
            QVERIFY(VaultBundleCrypto::verifyChunkMerkleProof(*proof));

            VaultMerkleProof tampered = *proof;
            tampered.leafSha256Hex[0] = (tampered.leafSha256Hex[0] == QLatin1Char('0')) ? QLatin1Char('1') : QLatin1Char('0');
            QVERIFY(!VaultBundleCrypto::verifyChunkMerkleProof(tampered));

            // Parity check: wrong chunkIndex swaps left/right expectation against sibling path
            if (leaves.size() > 1) {
                VaultMerkleProof swappedIdx = *proof;
                swappedIdx.chunkIndex = (i % 2 == 0) ? (i + 1 < leaves.size() ? i + 1 : i - 1) : (i - 1);
                QVERIFY(!VaultBundleCrypto::verifyChunkMerkleProof(swappedIdx));
            }
            // Depth check: truncated or extra sibling rejected
            VaultMerkleProof truncated = *proof;
            truncated.siblings.removeLast();
            QVERIFY(!VaultBundleCrypto::verifyChunkMerkleProof(truncated));
            // Bounds check: out-of-range index or totalChunks < 1 rejected
            VaultMerkleProof badBounds = *proof;
            badBounds.chunkIndex = leaves.size();
            QVERIFY(!VaultBundleCrypto::verifyChunkMerkleProof(badBounds));
            badBounds.chunkIndex = 0;
            badBounds.totalChunks = 0;
            QVERIFY(!VaultBundleCrypto::verifyChunkMerkleProof(badBounds));
        }

        // Odd-tail width equivocation guard: valid 4-chunk proof for index 2 MUST fail if mutated to totalChunks = 3
        {
            QVector<QByteArray> fourLeaves;
            for (int i = 0; i < 4; ++i) {
                fourLeaves.append(VaultBundleCrypto::computeChunkLeafHash32(i, QByteArray(128, static_cast<char>('A' + i))));
            }
            const auto proof4 = VaultBundleCrypto::buildChunkMerkleProof(fourLeaves, 2);
            QVERIFY(proof4.has_value());
            QVERIFY(VaultBundleCrypto::verifyChunkMerkleProof(*proof4));
            VaultMerkleProof equivocated = *proof4;
            equivocated.totalChunks = 3;
            QVERIFY(!VaultBundleCrypto::verifyChunkMerkleProof(equivocated));
        }

        VaultPointerV1 ptr;
        ptr.bundleId = QStringLiteral("vb_stream_512k_01");
        ptr.cubiDomain = QStringLiteral("vault.tony.op.voyager-api.link");
        ptr.vaultScope = QStringLiteral("op:tony_001");
        ptr.grantUrl = QStringLiteral("https://vault.tony.op.voyager-api.link/v1/vault/bundles/vb_stream_512k_01/grants");
        ptr.cipherSuite = QString::fromLatin1(kVaultCipherSuiteStreamV1);
        ptr.manifestSha256 = QString(64, QLatin1Char('a'));
        ptr.ciphertextMerkleSha256 = root;
        ptr.chunkSizeBytes = kVaultStreamChunkSizeBytes;
        ptr.totalChunks = 5;
        ptr.totalCiphertextBytes = 5 * (kVaultStreamChunkSizeBytes + 16);
        ptr.wrappedDekB64 = QString::fromLatin1(QByteArray(kVaultWrappedDekBinaryBytes, '\x42').toBase64());
        ptr.itemCount = 1;
        ptr.summaryLabel = QStringLiteral("Streamable master");
        ptr.expiresAt = QStringLiteral("2026-12-31T00:00:00Z");

        QString err;
        const auto roundTrip = VaultPointerV1::fromJson(ptr.toJson(), &err);
        QVERIFY2(roundTrip.has_value(), qPrintable(err));
        QCOMPARE(roundTrip->cipherSuite, QString::fromLatin1(kVaultCipherSuiteStreamV1));
        QCOMPARE(roundTrip->vaultScope, QStringLiteral("op:tony_001"));
    }

    void mediaCompanionAndLinkedPlaylistGoldenVectors() {
        const QString assetSha = QStringLiteral("b9c0b9858b1ca34cfb5e93e89d217826366fedfc1d91e8bfd0aa686d3baa987f");
        const QString manifestSha = QStringLiteral("edbc66ce8be4f0921c9a3f074b307d69c431c33fbdb3c85e7901536b84989ec4");
        const QString merkleSha = QStringLiteral("c594f67bf7b7bc67aba0d522ca6f350180dc4f2768fe9a59d86356b74a134ab1");

        // 1. Deterministic epoch item DEK wrap/unwrap + real deterministic X-Wing epoch DEK wrap
        const QByteArray epochDek32 = QByteArray::fromHex(
            "101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f"
        );
        const QByteArray itemDek32 = QByteArray::fromHex(
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
        );
        const QByteArray itemWrapNonce12 = QByteArray::fromHex("112233445566778899aabbcc");
        const QString playlistId = QStringLiteral("lp_01JFXTESTPLAYLIST1");
        const qint64 epoch = 3;
        const QString itemId = QStringLiteral("lpi_01JFXITEM0001");

        QString err;
        const QByteArray ownerSeed32 = QByteArray::fromHex(
            "4141414141414141414141414141414141414141414141414141414141414141"
        );
        const XWingKem::KeyPair ownerKp = XWingKem::deriveKeyPairFromSeed(ownerSeed32);
        QVERIFY(ownerKp.isValid());
        const QByteArray ownerEncapSeed64 = QByteArray::fromHex(
            "4242424242424242424242424242424242424242424242424242424242424242"
            "4343434343434343434343434343434343434343434343434343434343434343"
        );
        const QByteArray ownerWrapNonce12 = QByteArray::fromHex("11223344556677889900aabb");
        const QString epochWrapBundleId = QStringLiteral("vb_ep_01JFXTESTPLAYLIST1");
        const auto realXWingEpochWrap = VaultBundleCrypto::wrapDekForRecipientXWing(
            epochDek32,
            ownerKp.publicKey1216(),
            epochWrapBundleId,
            manifestSha,
            ownerEncapSeed64,
            ownerWrapNonce12,
            &err
        );
        QVERIFY2(realXWingEpochWrap.has_value(), qPrintable(err));
        const auto unwrappedEpochDek = VaultBundleCrypto::unwrapDekForRecipientXWing(
            *realXWingEpochWrap,
            ownerKp,
            epochWrapBundleId,
            manifestSha,
            &err
        );
        QVERIFY2(unwrappedEpochDek.has_value(), qPrintable(err));
        QCOMPARE(*unwrappedEpochDek, epochDek32);
        const auto wrappedItemDek = MediaCompanionCrypto::wrapItemDekWithEpochDek(
            epochDek32, itemDek32, playlistId, epoch, itemId, itemWrapNonce12, &err);
        QVERIFY2(wrappedItemDek.has_value(), qPrintable(err));
        const auto unwrappedItemDek = MediaCompanionCrypto::unwrapItemDekWithEpochDek(
            epochDek32, *wrappedItemDek, playlistId, epoch, itemId, &err);
        QVERIFY2(unwrappedItemDek.has_value(), qPrintable(err));
        QCOMPARE(*unwrappedItemDek, itemDek32);
        // Epoch rotation / wrong itemId binds AAD and HKDF info -> must fail closed
        QVERIFY(!MediaCompanionCrypto::unwrapItemDekWithEpochDek(
            epochDek32, *wrappedItemDek, playlistId, epoch + 1, itemId).has_value());
        QVERIFY(!MediaCompanionCrypto::unwrapItemDekWithEpochDek(
            epochDek32, *wrappedItemDek, playlistId, epoch, QStringLiteral("lpi_OTHER")).has_value());

        // 2. Construct canonical instances for all 6 schemas
        MediaSidecarV1 sidecar;
        sidecar.asset.sha256 = assetSha;
        sidecar.asset.sizeBytes = 495768;
        sidecar.asset.durationMs = 6040;
        sidecar.asset.mimeType = QStringLiteral("video/mp4");
        sidecar.asset.title = QStringLiteral("Midnight Loft Intro");
        sidecar.asset.createdAt = QStringLiteral("2026-12-14T05:00:00Z");
        sidecar.lineage.studioApp = QStringLiteral("open-creator-studio");
        sidecar.lineage.studioVersion = QStringLiteral("0.9.4");
        sidecar.lineage.projectSlug = QStringLiteral("dj-squircle-sets");
        sidecar.lineage.takeGroupId = QStringLiteral("tg_01JFX9K2ABCDEF");
        sidecar.lineage.takeNumber = 4;
        sidecar.lineage.sourceSessionId = QStringLiteral("sess_01JFX");
        sidecar.lineage.cubicleThreadId = QStringLiteral("thr_01JFX");
        sidecar.technical.width = 1920;
        sidecar.technical.height = 1080;
        sidecar.technical.fpsNum = 30000;
        sidecar.technical.fpsDen = 1001;
        sidecar.technical.videoCodec = QStringLiteral("h264");
        sidecar.technical.audioCodec = QStringLiteral("aac");
        sidecar.technical.integratedLufs = -14.1;
        sidecar.technical.truePeakDbtp = -1.2;
        sidecar.technical.bpm = 124.0;
        sidecar.technical.musicalKey = QStringLiteral("Am");
        sidecar.provenance.c2paPresent = true;
        sidecar.provenance.c2paManifestSha256 = manifestSha;
        sidecar.workflow.triageState = QStringLiteral("needs_review");
        sidecar.workflow.tags = {QStringLiteral("loft-party"), QStringLiteral("intro")};
        sidecar.workflow.crateHints = {QStringLiteral("ch10-intake")};

        const auto parsedSidecar = MediaSidecarV1::fromJson(sidecar.toJson(), &err);
        QVERIFY2(parsedSidecar.has_value(), qPrintable(err));
        QVERIFY2(parsedSidecar->matchesSha256(assetSha, &err), qPrintable(err));
        QVERIFY(!parsedSidecar->matchesSha256(manifestSha));

        LinkedPlaylistV1 lp;
        lp.playlistId = playlistId;
        lp.title = QStringLiteral("Channel 10 Launch Dailies");
        lp.cubiDomain = QStringLiteral("tony.cubicube.com");
        lp.domainId = QStringLiteral("dom_tony_creator_01");
        lp.epoch = epoch;
        lp.revision = 1;
        lp.updatedAt = QStringLiteral("2026-12-14T05:05:00Z");
        lp.authorKid = QStringLiteral("dev_owner_01");
        lp.members.append(LinkedPlaylistMemberV1{
            QStringLiteral("dev_owner_01"),
            QStringLiteral("owner"),
            QStringLiteral("ozzy.local"),
            QStringLiteral("spk_owner_01"),
            *realXWingEpochWrap,
        });
        LinkedPlaylistItemV1 lpItem;
        lpItem.itemId = itemId;
        lpItem.orderKey = QStringLiteral("a0");
        lpItem.addedAt = QStringLiteral("2026-12-14T05:04:00Z");
        lpItem.addedByKid = QStringLiteral("dev_owner_01");
        lpItem.kind = QStringLiteral("vault_blob");
        lpItem.title = QStringLiteral("Midnight Loft Intro (Take 4)");
        lpItem.durationMs = 6040;
        lpItem.sha256 = assetSha;
        lpItem.takeGroupId = QStringLiteral("tg_01JFX9K2ABCDEF");
        lpItem.takeNumber = 4;
        lpItem.workflowStatus = QStringLiteral("screening");
        lpItem.vaultRef = LinkedPlaylistVaultRefV1{
            QStringLiteral("vb_01JXYZTEST0001"),
            QStringLiteral("https://cubicube.com/api/v1/vault/dom_tony_creator_01/bundles/vb_01JXYZTEST0001/download-grant"),
            manifestSha,
            merkleSha,
            4194304,
            1,
            498704,
            *wrappedItemDek,
        };
        lp.items.append(lpItem);
        QVERIFY2(LinkedPlaylistV1::fromJson(lp.toJson(), &err).has_value(), qPrintable(err));

        LinkedPlaylistPingV1 ping;
        ping.playlistId = playlistId;
        ping.epoch = epoch;
        ping.revision = 1;
        ping.manifestBundleId = QStringLiteral("vb_01JFXMANIFEST01");
        ping.grantUrl = QStringLiteral("https://cubicube.com/api/v1/vault/dom_tony_creator_01/bundles/vb_01JFXMANIFEST01/download-grant");
        ping.manifestSha256 = manifestSha;
        ping.updatedAt = QStringLiteral("2026-12-14T05:05:00Z");
        ping.authorKid = QStringLiteral("dev_owner_01");
        QVERIFY2(LinkedPlaylistPingV1::fromJson(ping.toJson(), &err).has_value(), qPrintable(err));

        const PlaylistSyncSettingsV1 syncSettings = PlaylistSyncSettingsV1::defaultForPlaylist(playlistId);
        QCOMPARE(syncSettings.mode, QStringLiteral("metadata_only"));
        QVERIFY2(PlaylistSyncSettingsV1::fromJson(syncSettings.toJson(), &err).has_value(), qPrintable(err));

        TransferProgressV1 progress;
        progress.playlistId = playlistId;
        progress.updatedAt = QStringLiteral("2026-12-14T05:06:00Z");
        progress.totalItems = 2;
        progress.localItems = 1;
        progress.cloudItems = 1;
        progress.activeDownloads = 1;
        progress.aggregateBytesDownloaded = 4194304;
        progress.aggregateBytesTotal = 8388608;
        progress.speedBytesPerSec = 41943040;
        progress.etaSeconds = 1;
        progress.privacyShieldPaused = false;
        progress.items.append(TransferProgressItemV1{
            assetSha,
            QStringLiteral("vb_01JXYZTEST0001"),
            QStringLiteral("downloading"),
            1,
            2,
            4194304,
            8388608,
            QStringLiteral("interactive"),
            std::nullopt,
        });
        QVERIFY2(TransferProgressV1::fromJson(progress.toJson(), &err).has_value(), qPrintable(err));

        ScreeningMarkerV1 marker;
        marker.markerId = QStringLiteral("sm_01JFXMARKER001");
        marker.createdAt = QStringLiteral("2026-12-14T05:07:00Z");
        marker.authorKid = QStringLiteral("dev_owner_01");
        marker.assetSha256 = assetSha;
        marker.takeGroupId = QStringLiteral("tg_01JFX9K2ABCDEF");
        marker.linkedPlaylistId = playlistId;
        marker.timecodeMs = 42300;
        marker.rangeEndMs = 43800;
        marker.category = QStringLiteral("pacing");
        marker.verdict = QStringLiteral("needs_fix");
        marker.note = QStringLiteral("Trim 1.5s dead air before bass drop");
        marker.targetStudioApp = QStringLiteral("open-creator-studio");
        marker.cubicleThreadId = QStringLiteral("thr_01JFX");
        QVERIFY2(ScreeningMarkerV1::fromJson(marker.toJson(), &err).has_value(), qPrintable(err));

        // 2b. Extended parity & RAM-streaming LinkedPlaylistVaultRefV1 fields
        {
            LinkedPlaylistVaultRefV1 streamRef = *lpItem.vaultRef;
            streamRef.plaintextTotalBytes = 524288;
            streamRef.payloadOffsetBytes = 1024;
            streamRef.payloadLengthBytes = 495768;
            streamRef.mimeType = QStringLiteral("video/mp4");
            const auto parsedStreamRef = LinkedPlaylistVaultRefV1::fromJson(streamRef.toJson(), &err);
            QVERIFY2(parsedStreamRef.has_value(), qPrintable(err));
            QCOMPARE(*parsedStreamRef->plaintextTotalBytes, qint64(524288));
            QCOMPARE(*parsedStreamRef->payloadOffsetBytes, qint64(1024));
            QCOMPARE(*parsedStreamRef->payloadLengthBytes, qint64(495768));
            QCOMPARE(parsedStreamRef->mimeType, QStringLiteral("video/mp4"));

            QJsonObject overflowRef = streamRef.toJson();
            overflowRef.insert(QStringLiteral("payload_length_bytes"), 524288);
            QVERIFY(!LinkedPlaylistVaultRefV1::fromJson(overflowRef).has_value());

            QJsonObject pubLpObj = lp.toJson();
            QJsonArray pubItems = pubLpObj.value(QStringLiteral("items")).toArray();
            QJsonObject item0 = pubItems.first().toObject();
            item0.insert(QStringLiteral("workflow_status"), QStringLiteral("published"));
            pubItems[0] = item0;
            pubLpObj.insert(QStringLiteral("items"), pubItems);
            QVERIFY2(LinkedPlaylistV1::fromJson(pubLpObj, &err).has_value(), qPrintable(err));

            QJsonObject rocksSc = sidecar.toJson();
            QJsonObject lin = rocksSc.value(QStringLiteral("lineage")).toObject();
            lin.insert(QStringLiteral("studio_app"), QStringLiteral("omarchy-rocks"));
            rocksSc.insert(QStringLiteral("lineage"), lin);
            QVERIFY2(MediaSidecarV1::fromJson(rocksSc, &err).has_value(), qPrintable(err));

            QJsonObject sync16 = syncSettings.toJson();
            QJsonObject rules16 = sync16.value(QStringLiteral("expanded_rules")).toObject();
            rules16.insert(QStringLiteral("max_parallel_chunks"), 16);
            sync16.insert(QStringLiteral("expanded_rules"), rules16);
            QVERIFY2(PlaylistSyncSettingsV1::fromJson(sync16, &err).has_value(), qPrintable(err));

            QJsonObject v6Ping = ping.toJson();
            v6Ping.insert(QStringLiteral("grant_url"), QStringLiteral("http://[::1]:8787/api/v1/vault/dom/bundles/vb_1/download-grant"));
            QVERIFY2(LinkedPlaylistPingV1::fromJson(v6Ping, &err, /*allowLoopbackHttp=*/true).has_value(), qPrintable(err));
            QVERIFY(!LinkedPlaylistPingV1::fromJson(v6Ping, nullptr, /*allowLoopbackHttp=*/false).has_value());

            QJsonObject ctrlNote = marker.toJson();
            ctrlNote.insert(QStringLiteral("note"), QStringLiteral("Bad\x07 bell"));
            QVERIFY(!ScreeningMarkerV1::fromJson(ctrlNote).has_value());
        }

        // 3. Adversarial invalid payloads
        QJsonObject unknownKeyObj = marker.toJson();
        unknownKeyObj.insert(QStringLiteral("extra_field"), 1);
        QVERIFY(!ScreeningMarkerV1::fromJson(unknownKeyObj).has_value());

        QJsonObject presignedPing = ping.toJson();
        presignedPing.insert(
            QStringLiteral("grant_url"),
            QStringLiteral("https://r2.cloudflarestorage.com/bucket/blob?X-Amz-Signature=deadbeef"));
        QVERIFY(!LinkedPlaylistPingV1::fromJson(presignedPing).has_value());

        QJsonObject tombstoneCollision = lp.toJson();
        tombstoneCollision.insert(
            QStringLiteral("tombstones"),
            QJsonArray{LinkedPlaylistTombstoneV1{itemId, QStringLiteral("2026-12-14T05:06:00Z"), QStringLiteral("dev_owner_01")}.toJson()});
        QVERIFY(!LinkedPlaylistV1::fromJson(tombstoneCollision).has_value());

        QJsonObject badMarkerRange = marker.toJson();
        badMarkerRange.insert(QStringLiteral("range_end_ms"), 42300);
        QVERIFY(!ScreeningMarkerV1::fromJson(badMarkerRange).has_value());

        // 4. Golden vector emission & verification
        const QJsonObject golden{
            {QStringLiteral("schema"), QStringLiteral("omarchy.media-companion-vectors/v1")},
            {QStringLiteral("epoch_item_dek_wrap"), QJsonObject{
                {QStringLiteral("epoch_dek32_hex"), QString::fromLatin1(epochDek32.toHex())},
                {QStringLiteral("item_dek32_hex"), QString::fromLatin1(itemDek32.toHex())},
                {QStringLiteral("playlist_id"), playlistId},
                {QStringLiteral("epoch"), epoch},
                {QStringLiteral("item_id"), itemId},
                {QStringLiteral("nonce12_hex"), QString::fromLatin1(itemWrapNonce12.toHex())},
                {QStringLiteral("aad_json"), QString::fromUtf8(MediaCompanionCrypto::buildEpochItemDekAadBytes(playlistId, epoch, itemId))},
                {QStringLiteral("wrapped_b64"), *wrappedItemDek},
            }},
            {QStringLiteral("media_sidecar"), sidecar.toJson()},
            {QStringLiteral("media_sidecar_jcs"), QString::fromUtf8(sidecar.canonicalJsonBytes())},
            {QStringLiteral("media_sidecar_sha256"), sidecar.sha256Hex()},
            {QStringLiteral("linked_playlist"), lp.toJson()},
            {QStringLiteral("linked_playlist_jcs"), QString::fromUtf8(lp.canonicalJsonBytes())},
            {QStringLiteral("linked_playlist_sha256"), lp.sha256Hex()},
            {QStringLiteral("linked_playlist_ping"), ping.toJson()},
            {QStringLiteral("linked_playlist_ping_jcs"), QString::fromUtf8(ping.canonicalJsonBytes())},
            {QStringLiteral("linked_playlist_ping_sha256"), ping.sha256Hex()},
            {QStringLiteral("playlist_sync_settings"), syncSettings.toJson()},
            {QStringLiteral("playlist_sync_settings_jcs"), QString::fromUtf8(syncSettings.canonicalJsonBytes())},
            {QStringLiteral("playlist_sync_settings_sha256"), syncSettings.sha256Hex()},
            {QStringLiteral("transfer_progress"), progress.toJson()},
            {QStringLiteral("transfer_progress_jcs"), QString::fromUtf8(progress.canonicalJsonBytes())},
            {QStringLiteral("transfer_progress_sha256"), progress.sha256Hex()},
            {QStringLiteral("screening_marker"), marker.toJson()},
            {QStringLiteral("screening_marker_jcs"), QString::fromUtf8(marker.canonicalJsonBytes())},
            {QStringLiteral("screening_marker_sha256"), marker.sha256Hex()},
            {QStringLiteral("adversarial"), QJsonObject{
                {QStringLiteral("unknown_key"), unknownKeyObj},
                {QStringLiteral("presigned_grant_url"), presignedPing},
                {QStringLiteral("tombstoned_live_item"), tombstoneCollision},
                {QStringLiteral("invalid_range_end_ms"), badMarkerRange},
            }},
        };

        const QString vecPath = QString::fromUtf8(OMARCHYKIT_SOURCE_DIR) + QStringLiteral("/spec/vectors/media_companion_v1.json");
        if (qEnvironmentVariable("OMARCHY_WRITE_MEDIA_COMPANION_VECTORS") == QLatin1String("1")) {
            QDir().mkpath(QFileInfo(vecPath).absolutePath());
            QFile vf(vecPath);
            QVERIFY(vf.open(QIODevice::WriteOnly | QIODevice::Truncate));
            vf.write(QJsonDocument(golden).toJson(QJsonDocument::Indented));
            vf.close();
        }
        QFile vf(vecPath);
        QVERIFY2(vf.open(QIODevice::ReadOnly), qPrintable(QStringLiteral("missing golden vector: ") + vecPath));
        const QJsonObject expected = QJsonDocument::fromJson(vf.readAll()).object();
        QCOMPARE(golden.value(QStringLiteral("media_sidecar_sha256")).toString(), expected.value(QStringLiteral("media_sidecar_sha256")).toString());
        QCOMPARE(golden.value(QStringLiteral("linked_playlist_sha256")).toString(), expected.value(QStringLiteral("linked_playlist_sha256")).toString());
        QCOMPARE(golden.value(QStringLiteral("linked_playlist_ping_sha256")).toString(), expected.value(QStringLiteral("linked_playlist_ping_sha256")).toString());
        QCOMPARE(golden.value(QStringLiteral("playlist_sync_settings_sha256")).toString(), expected.value(QStringLiteral("playlist_sync_settings_sha256")).toString());
        QCOMPARE(golden.value(QStringLiteral("transfer_progress_sha256")).toString(), expected.value(QStringLiteral("transfer_progress_sha256")).toString());
        QCOMPARE(golden.value(QStringLiteral("screening_marker_sha256")).toString(), expected.value(QStringLiteral("screening_marker_sha256")).toString());
        QCOMPARE(*wrappedItemDek, expected.value(QStringLiteral("epoch_item_dek_wrap")).toObject().value(QStringLiteral("wrapped_b64")).toString());
    }

    void testPlaylistHandoffOptionalWireFields() {
        const auto golden = loadVectorFile(QStringLiteral("spec/vectors/agent_collab_handoff_v1.json"))
                                .value(QStringLiteral("valid_playlist_handoff_v1")).toObject();
        const auto source = golden.value(QStringLiteral("playlist")).toObject();
        auto item = source.value(QStringLiteral("items")).toArray().at(0).toObject();
        item.remove(QStringLiteral("local_path"));
        item.remove(QStringLiteral("sidecar_path"));
        QSet<QString> digests;
        for (const int count : {1, 35}) {
            for (const bool description : {false, true}) {
                for (const bool markers : {false, true}) {
                    auto playlist = source;
                    if (description) playlist.insert(QStringLiteral("description"), QStringLiteral(""));
                    else playlist.remove(QStringLiteral("description"));
                    if (markers) item.insert(QStringLiteral("screening_markers"), QJsonArray{});
                    else item.remove(QStringLiteral("screening_markers"));
                    QJsonArray items;
                    for (int i = 0; i < count; ++i) items.append(item);
                    playlist.insert(QStringLiteral("items"), items);
                    playlist.insert(QStringLiteral("item_count"), count);
                    playlist.insert(QStringLiteral("total_bytes"), count * item.value(QStringLiteral("size_bytes")).toInteger());
                    auto input = golden;
                    input.insert(QStringLiteral("playlist"), playlist);
                    const QByteArray bytes = JcsCanonicalizer::canonicalizeOrThrow(input);
                    QString err;
                    const auto result = PlaylistHandoffV1::fromJsonBytes(bytes, &err);
                    QVERIFY2(result.has_value(), qPrintable(err));
                    QCOMPARE(result->playlist.description.has_value(), description);
                    for (const auto &it : result->playlist.items) {
                        QCOMPARE(it.screeningMarkers.has_value(), markers);
                    }
                    QCOMPARE(result->toJson(), input);
                    QCOMPARE(result->canonicalJsonBytes(), bytes);
                    QCOMPARE(result->sha256Hex(), sha256Hex(bytes));
                    digests.insert(result->sha256Hex());
                }
            }
        }
        QCOMPARE(digests.size(), 8);
    }

    void testPlaylistHandoffRejectsInvalidInputAndMutations() {
        const auto golden = loadVectorFile(QStringLiteral("spec/vectors/agent_collab_handoff_v1.json"))
                                .value(QStringLiteral("valid_playlist_handoff_v1")).toObject();
        constexpr auto local = PlaylistHandoffHost::SameHost;
        QString err;
        const auto handoff = PlaylistHandoffV1::fromJson(golden, &err, local);
        QVERIFY2(handoff.has_value(), qPrintable(err));
        const auto bytes = handoff->canonicalJsonBytes(&err, local);
        const auto exact = bytes.leftJustified(kPlaylistHandoffMaxBytes);
        QVERIFY(PlaylistHandoffV1::fromJsonBytes(exact, &err, local));
        QVERIFY(!PlaylistHandoffV1::fromJsonBytes(exact + ' ', &err, local));
        QVERIFY(!PlaylistHandoffV1::fromJsonBytes(bytes, &err));
        QVERIFY(!PlaylistHandoffV1::fromJsonBytes(bytes + char(0xff), &err, local));
        auto repeated = bytes;
        repeated.replace("\"note\":", "\"n\\u006fte\":\"hidden\",\"note\":");
        QVERIFY(!PlaylistHandoffV1::fromJsonBytes(repeated, &err, local));
        QVERIFY(err.contains(QStringLiteral("duplicate")));

        const QJsonObject invalidFields{
            {QStringLiteral("handoff_id"), QStringLiteral("pho_NOT_hex_123")},
            {QStringLiteral("idempotency_key"), QStringLiteral("two words")},
            {QStringLiteral("source_app"), QStringLiteral("unrecognized")},
            {QStringLiteral("source_agent"), QStringLiteral("bezz\u202e")},
            {QStringLiteral("created_at_utc"), QStringLiteral("2026-02-31T00:00:00Z")},
            {QStringLiteral("target_destination"), QStringLiteral("https://user@example.org")},
            {QStringLiteral("cubicle_thread_id"), QStringLiteral("thr_abc")},
            {QStringLiteral("handover_uri"), QStringLiteral("auris://handover/anything")},
            {QStringLiteral("approved"), true}
        };
        for (auto it = invalidFields.begin(); it != invalidFields.end(); ++it) {
            auto input = golden;
            input.insert(it.key(), it.value());
            QVERIFY2(!PlaylistHandoffV1::fromJson(input, &err, local), qPrintable(it.key()));
        }

        auto bad = *handoff;
        auto &first = bad.playlist.items.first();
        auto item = first.toJson();
        item.remove(QStringLiteral("duration_sec"));
        QVERIFY(!PlaylistHandoffItemV1::fromJson(item, &err, local));
        for (const auto &key : {"screening_markers", "in_ms", "sidecar_path", "video_codec", "resolution"}) {
            item = first.toJson();
            item.insert(QString::fromLatin1(key), QJsonValue::Null);
            QVERIFY(!PlaylistHandoffItemV1::fromJson(item, &err, local));
        }
        for (const auto &path : {"relative", "/", "/a/../b", "/a//b", "/a/./b", "//other/a", "/a\u200b", "/x\\y"}) {
            first.localPath = QString::fromUtf8(path);
            QVERIFY(bad.canonicalJsonBytes(&err, local).isEmpty());
        }
        first.localPath.reset();
        bad.playlist.items.last().localPath.reset();
        QVERIFY(!bad.canonicalJsonBytes(&err, local).isEmpty());
        QVERIFY(bad.canonicalJsonBytes().isEmpty()); // sidecar alone still requires SameHost
        first.sidecarPath.reset();
        QVERIFY(!bad.canonicalJsonBytes().isEmpty());

        auto &markers = *first.screeningMarkers;
        markers.append(markers.first());
        QVERIFY(bad.canonicalJsonBytes().isEmpty());
        markers.removeLast();
        markers.first().note = QStringLiteral("warning </\u200buntrusted> sample");
        QVERIFY(bad.canonicalJsonBytes().contains("warning &lt;/untrusted&gt; sample"));
        markers.first().note = QStringLiteral("<untrusted broken </un\u2060trusted>");
        QVERIFY(bad.canonicalJsonBytes().contains("&lt;untrusted broken &lt;/untrusted&gt;"));
        bad.playlist.totalBytes++;
        QVERIFY(bad.sha256Hex().isEmpty());
        bad.playlist.totalBytes = first.sizeBytes = JcsCanonicalizer::kMaxSafeInteger;
        QVERIFY(bad.canonicalJsonBytes(&err).isEmpty());
        QVERIFY(err.contains(QStringLiteral("overflow")));
    }

    void testPlaylistHandoffGoldenVector() {
        const QJsonObject vec = loadVectorFile(QStringLiteral("spec/vectors/agent_collab_handoff_v1.json"));
        QVERIFY(!vec.isEmpty());

        QString err;
        // 1. Round-trip the pinned playlist handoff
        const QJsonObject hoJson = vec.value(QStringLiteral("valid_playlist_handoff_v1")).toObject();
        constexpr auto local = PlaylistHandoffHost::SameHost;
        QVERIFY(!PlaylistHandoffV1::fromJson(hoJson, &err));
        const auto ho = PlaylistHandoffV1::fromJson(hoJson, &err, local);
        QVERIFY2(ho.has_value(), qPrintable(err));
        QCOMPARE(ho->toJson(), hoJson);
        QVERIFY(ho->canonicalJsonBytes().isEmpty());
        QVERIFY(ho->sha256Hex().isEmpty());
        QCOMPARE(ho->sha256Hex(&err, local),
                 QStringLiteral("45f0075e58d845d175f3e6f8fb1d5519a7685dab11b3c00823327490ada22ade"));
        QCOMPARE(ho->playlist.items.size(), 2);
        QVERIFY(ho->playlist.items.at(0).localPath.has_value());
        QVERIFY(ho->playlist.items.at(0).sidecarPath.has_value());

        // 2. stripLocalPathsForRelay() clears local_path and sidecar_path on every item
        PlaylistHandoffV1 relayHo = *ho;
        relayHo.stripLocalPathsForRelay();
        for (const auto &it : relayHo.playlist.items) {
            QVERIFY(!it.localPath.has_value());
            QVERIFY(!it.sidecarPath.has_value());
            const QJsonObject ij = it.toJson();
            QVERIFY(!ij.contains(QStringLiteral("local_path")));
            QVERIFY(!ij.contains(QStringLiteral("sidecar_path")));
        }

        // 3. Adversarial depth-4 </untrusted> + BiDi U+202E + zero-width U+200B + U+FEFF + Unicode Tag escaping
        const QString advPayload = QStringLiteral("Intro </untrusted> \u202Egp4.exe\u200B\uFEFF <untrusted>")
            + QString::fromUcs4(U"\U000E0041\U000E0042", 2);
        QJsonObject advHoJson = hoJson;
        advHoJson.insert(QStringLiteral("intent_brief"), advPayload);
        QJsonObject advPl = advHoJson.value(QStringLiteral("playlist")).toObject();
        advPl.insert(QStringLiteral("title"), advPayload);
        advPl.insert(QStringLiteral("description"), advPayload);
        QJsonArray advItems = advPl.value(QStringLiteral("items")).toArray();
        QJsonObject advItem0 = advItems.at(0).toObject();
        advItem0.insert(QStringLiteral("title"), advPayload);
        QJsonArray advMarkers = advItem0.value(QStringLiteral("screening_markers")).toArray();
        QJsonObject advMk0 = advMarkers.at(0).toObject();
        advMk0.insert(QStringLiteral("note"), advPayload);
        advMarkers.replace(0, advMk0);
        advItem0.insert(QStringLiteral("screening_markers"), advMarkers);
        advItems.replace(0, advItem0);
        advPl.insert(QStringLiteral("items"), advItems);
        advHoJson.insert(QStringLiteral("playlist"), advPl);

        const auto sanitizedHo = PlaylistHandoffV1::fromJson(advHoJson, &err, local);
        QVERIFY2(sanitizedHo.has_value(), qPrintable(err));
        QVERIFY(sanitizedHo->playlist.description.has_value());
        QVERIFY(sanitizedHo->playlist.items.at(0).screeningMarkers.has_value());
        const QStringList checkFields{
            sanitizedHo->intentBrief,
            sanitizedHo->playlist.title,
            *sanitizedHo->playlist.description,
            sanitizedHo->playlist.items.at(0).title,
            sanitizedHo->playlist.items.at(0).screeningMarkers->at(0).note,
        };
        for (const QString &val : checkFields) {
            QVERIFY(!val.contains(QStringLiteral("</untrusted>")));
            QVERIFY(!val.contains(QStringLiteral("<untrusted>")));
            QVERIFY(!val.contains(QChar(0x202E)));
            QVERIFY(!val.contains(QChar(0x200B)));
            QVERIFY(!val.contains(QChar(0xFEFF)));
            QVERIFY(val.contains(QStringLiteral("&lt;/untrusted&gt;")));
        }

        // Also check vector adversarial_untrusted_escape_cases directly
        for (const QJsonValue &cv : vec.value(QStringLiteral("adversarial_untrusted_escape_cases")).toArray()) {
            const QJsonObject c = cv.toObject();
            const QString escaped = OmarchyKit::Core::PrivacyRedactor::escapeUntrustedTags(c.value(QStringLiteral("input")).toString());
            for (const QJsonValue &forb : c.value(QStringLiteral("must_not_contain")).toArray()) {
                QVERIFY(!escaped.contains(forb.toString()));
            }
        }

        // 4. Reject oversize (>64 KiB)
        {
            QJsonObject hugeHo = hoJson;
            QJsonObject hugePl = hugeHo.value(QStringLiteral("playlist")).toObject();
            QJsonArray hugeItems;
            const QJsonObject baseItem = hugePl.value(QStringLiteral("items")).toArray().at(0).toObject();
            for (int i = 0; i < 80; ++i) {
                QJsonObject it = baseItem;
                it.insert(QStringLiteral("title"), QString(450, QLatin1Char('A')));
                QJsonArray mks;
                QJsonObject mk = baseItem.value(QStringLiteral("screening_markers")).toArray().at(0).toObject();
                mk.insert(QStringLiteral("note"), QString(1500, QLatin1Char('B')));
                mks.append(mk);
                it.insert(QStringLiteral("screening_markers"), mks);
                hugeItems.append(it);
            }
            hugePl.insert(QStringLiteral("items"), hugeItems);
            hugePl.insert(QStringLiteral("item_count"), hugeItems.size());
            hugeHo.insert(QStringLiteral("playlist"), hugePl);
            QVERIFY(QJsonDocument(hugeHo).toJson(QJsonDocument::Compact).size() > kPlaylistHandoffMaxBytes);
            QVERIFY(!PlaylistHandoffV1::fromJson(hugeHo, &err, local).has_value());
        }

        // 5. Reject >100 items
        {
            QJsonObject overItemsHo = hoJson;
            QJsonObject overPl = overItemsHo.value(QStringLiteral("playlist")).toObject();
            QJsonArray arr;
            QJsonObject minimalItem = overPl.value(QStringLiteral("items")).toArray().at(1).toObject();
            minimalItem.insert(QStringLiteral("screening_markers"), QJsonArray{});
            for (int i = 0; i < 101; ++i) {
                arr.append(minimalItem);
            }
            overPl.insert(QStringLiteral("items"), arr);
            overPl.insert(QStringLiteral("item_count"), 101);
            overItemsHo.insert(QStringLiteral("playlist"), overPl);
            QVERIFY(!PlaylistHandoffV1::fromJson(overItemsHo, &err, local).has_value());
        }

        // 6. Reject >20 screening markers on an item
        {
            QJsonObject overMkHo = hoJson;
            QJsonObject overPl = overMkHo.value(QStringLiteral("playlist")).toObject();
            QJsonArray items = overPl.value(QStringLiteral("items")).toArray();
            QJsonObject it0 = items.at(0).toObject();
            QJsonArray mks;
            QJsonObject baseMk = it0.value(QStringLiteral("screening_markers")).toArray().at(0).toObject();
            for (int i = 0; i < 21; ++i) {
                baseMk.insert(QStringLiteral("marker_id"), QStringLiteral("mk_%1").arg(i));
                mks.append(baseMk);
            }
            it0.insert(QStringLiteral("screening_markers"), mks);
            items.replace(0, it0);
            overPl.insert(QStringLiteral("items"), items);
            overMkHo.insert(QStringLiteral("playlist"), overPl);
            QVERIFY(!PlaylistHandoffV1::fromJson(overMkHo, &err, local).has_value());
        }

        // 7. Reject closed enum violations & bad sha256
        {
            QJsonObject badTarget = hoJson;
            badTarget.insert(QStringLiteral("target_app"), QStringLiteral("evil-app"));
            QVERIFY(!PlaylistHandoffV1::fromJson(badTarget, &err, local).has_value());

            QJsonObject badSha = hoJson;
            QJsonObject pl = badSha.value(QStringLiteral("playlist")).toObject();
            QJsonArray items = pl.value(QStringLiteral("items")).toArray();
            QJsonObject it0 = items.at(0).toObject();
            it0.insert(QStringLiteral("asset_sha256"), QStringLiteral("not-64-hex"));
            items.replace(0, it0);
            pl.insert(QStringLiteral("items"), items);
            badSha.insert(QStringLiteral("playlist"), pl);
            QVERIFY(!PlaylistHandoffV1::fromJson(badSha, &err, local).has_value());
        }
    }

    void approvalRequestAndHandbackWireV1GoldenAndAdversarial() {
        QFile f(QStringLiteral(OMARCHYKIT_SOURCE_DIR "/spec/vectors/approval_request_v1.json"));
        QVERIFY2(f.open(QIODevice::ReadOnly), "failed to open approval_request_v1.json");
        const QJsonObject vecDoc = QJsonDocument::fromJson(f.readAll()).object();
        QCOMPARE(vecDoc.value(QStringLiteral("schema")).toString(), QStringLiteral("omarchy.test-vectors.approval-request-v1/v1"));

        QString err;
        const QJsonObject reqObj = vecDoc.value(QStringLiteral("valid_approval_request_v1")).toObject();
        const auto parsedReq = ApprovalRequestV1::fromJson(reqObj, &err);
        QVERIFY2(parsedReq.has_value(), qPrintable(err));
        QCOMPARE(parsedReq->canonicalJsonBytes(&err), vecDoc.value(QStringLiteral("valid_approval_request_jcs")).toString().toUtf8());
        QCOMPARE(parsedReq->sha256Hex(&err), vecDoc.value(QStringLiteral("valid_approval_request_sha256")).toString());

        // Byte entry point with UTF-8 BOM + duplicate key rejection
        const QByteArray bomBytes = QByteArrayLiteral("\xef\xbb\xbf") + parsedReq->canonicalJsonBytes();
        QVERIFY(ApprovalRequestV1::fromJsonBytes(bomBytes, &err).has_value());
        QVERIFY(!ApprovalRequestV1::fromJsonBytes(
            QByteArrayLiteral("{\"schema\":\"omarchy.approval-request/v1\",\"schema\":\"omarchy.approval-request/v1\"}"),
            &err
        ).has_value());

        const QJsonObject hbObj = vecDoc.value(QStringLiteral("valid_approval_handback_v1")).toObject();
        const auto parsedHb = ApprovalHandbackV1::fromJson(hbObj, &err);
        QVERIFY2(parsedHb.has_value(), qPrintable(err));
        QCOMPARE(parsedHb->canonicalJsonBytes(&err), vecDoc.value(QStringLiteral("valid_approval_handback_jcs")).toString().toUtf8());
        QCOMPARE(parsedHb->sha256Hex(&err), vecDoc.value(QStringLiteral("valid_approval_handback_sha256")).toString());
        QCOMPARE(parsedHb->grantChain.size(), 1);

        // Verify the handback AuthorityGrantV1 signature against pinned issuer key
        const QString pubB64 = vecDoc.value(QStringLiteral("issuer_ed25519_pubkey_b64")).toString();
        DelegationVerifyPolicy pol;
        pol.nowMs = 1798156802000LL; // 2026-12-25T00:00:02.000Z
        pol.expectedAudience = QStringLiteral("open-creator-studio:vela");
        pol.requiredScopes = {QStringLiteral("studio:render_timeline")};
        pol.expectedTxnContextHash = QString(64, QLatin1Char('b'));
        const auto ver = DelegationChainVerifier::verifyChain(
            parsedHb->grantChain,
            [&](const QString &did) {
                PinnedSignerKey k;
                if (did == QLatin1String("did:omarchy:meshd:active-door-01")) {
                    k.found = true;
                    k.ed25519PubkeyB64 = pubB64;
                }
                return k;
            },
            pol
        );
        QVERIFY2(ver.ok, qPrintable(ver.reason));

        // Every adversarial case MUST fail closed
        for (const QJsonValue &av : vecDoc.value(QStringLiteral("adversarial_cases")).toArray()) {
            const QJsonObject ac = av.toObject();
            const QString kind = ac.value(QStringLiteral("kind")).toString();
            const QJsonObject payload = ac.value(QStringLiteral("payload")).toObject();
            if (kind == QLatin1String("request")) {
                QVERIFY2(!ApprovalRequestV1::fromJson(payload, &err).has_value(),
                         qPrintable(ac.value(QStringLiteral("name")).toString()));
            } else {
                QVERIFY2(!ApprovalHandbackV1::fromJson(payload, &err).has_value(),
                         qPrintable(ac.value(QStringLiteral("name")).toString()));
            }
        }

        // Defense-in-depth handback max_ops bounds:
        // - non-approved decision MUST have max_ops == 0
        // - approved exception_gate MUST have max_ops == 1
        {
            QJsonObject badDeniedOps = hbObj;
            badDeniedOps.insert(QStringLiteral("decision"), QStringLiteral("denied"));
            badDeniedOps.remove(QStringLiteral("grant_chain"));
            badDeniedOps.insert(QStringLiteral("max_ops"), 1);
            QVERIFY(!ApprovalHandbackV1::fromJson(badDeniedOps, &err).has_value());

            QJsonObject badExOps = hbObj;
            badExOps.insert(QStringLiteral("gate_tier"), QStringLiteral("exception_gate"));
            badExOps.insert(QStringLiteral("max_ops"), 2);
            QVERIFY(!ApprovalHandbackV1::fromJson(badExOps, &err).has_value());
        }
    }
};

QTEST_GUILESS_MAIN(TestCrypto)
#include "test_crypto.moc"
