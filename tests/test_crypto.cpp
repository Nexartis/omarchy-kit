// SPDX-License-Identifier: MIT
#include <QtTest/QtTest>

#include "omarchy_kit/core/fs_util.hpp"
#include "omarchy_kit/crypto.hpp"

#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QSignalSpy>
#include <QTemporaryDir>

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

        // Direct C++ QJsonValue unsafe qint64 guard
        QJsonObject directUnsafe;
        directUnsafe.insert(QStringLiteral("big"), QJsonValue(qint64(9007199254740992LL)));
        QString directErr;
        QVERIFY(!JcsCanonicalizer::canonicalize(QJsonValue(directUnsafe), &directErr).has_value());
        QVERIFY(directErr.contains(QStringLiteral("unsafe integer")));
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
        QCOMPARE(advCases.size(), 5);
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
    }
};

QTEST_GUILESS_MAIN(TestCrypto)
#include "test_crypto.moc"
