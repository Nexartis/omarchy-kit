#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Independent Python verifier for Nexartis OmarchyKit spec/vectors/*.json."""

from __future__ import annotations

import base64
import datetime
import hashlib
import hmac
import json
import math
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

try:
    from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    HAS_CRYPTOGRAPHY = True
except ImportError:
    HAS_CRYPTOGRAPHY = False

MAX_SAFE_INT = 9007199254740991  # 2^53 - 1
XWING_LABEL = b"\\.//^\\"
VECTORS_DIR = Path(__file__).resolve().parent


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int = 32) -> bytes:
    prk = hmac.new(salt if salt else b"\x00" * 32, ikm, hashlib.sha256).digest()
    okm = bytearray()
    t = b""
    counter = 1
    while len(okm) < length:
        t = hmac.new(prk, t + info + bytes([counter]), hashlib.sha256).digest()
        okm.extend(t)
        counter += 1
    return bytes(okm[:length])


def format_ecma_number(val: int | float) -> str:
    if isinstance(val, bool):
        raise ValueError("bool is not a number")
    if isinstance(val, int):
        if abs(val) > MAX_SAFE_INT:
            raise ValueError(f"unsafe integer exceeds 2^53 - 1: {val}")
        return str(val)
    if not math.isfinite(val):
        raise ValueError("non-finite float")
    if val == 0.0:
        return "0"
    sign = "-" if val < 0 else ""
    d = abs(val)
    # Use Python shortest round-trip repr formatted per ECMA-262 §7.1.12.1.
    s_rep = repr(d)
    if "e" in s_rep or "E" in s_rep:
        mant, exp_str = s_rep.lower().split("e")
        exp_val = int(exp_str)
    else:
        if "." in s_rep:
            whole, frac = s_rep.split(".")
            if whole != "0":
                exp_val = len(whole) - 1
                mant = whole[0] + "." + whole[1:] + frac
            else:
                stripped = frac.lstrip("0")
                zeros = len(frac) - len(stripped)
                exp_val = -(zeros + 1)
                mant = stripped[0] + ("." + stripped[1:] if len(stripped) > 1 else "")
        else:
            exp_val = len(s_rep) - 1
            mant = s_rep[0] + ("." + s_rep[1:] if len(s_rep) > 1 else "")
    digits = mant.replace(".", "").rstrip("0") or "0"
    k = len(digits)
    n = exp_val + 1
    if k <= n <= 21:
        body = digits + ("0" * (n - k))
    elif 0 < n <= 21:
        body = digits[:n] + "." + digits[n:]
    elif -6 < n <= 0:
        body = "0." + ("0" * (-n)) + digits
    else:
        e = n - 1
        body = digits[0] + (("." + digits[1:]) if k > 1 else "") + "e" + ("+" if e >= 0 else "-") + str(abs(e))
    return sign + body


def check_no_lone_surrogates_raw(raw_json: str) -> None:
    i = 0
    in_str = False
    n = len(raw_json)
    while i < n:
        ch = raw_json[i]
        if not in_str:
            if ch == '"':
                in_str = True
            i += 1
            continue
        if ch == '"':
            in_str = False
            i += 1
            continue
        if ch == "\\":
            if i + 1 < n and raw_json[i + 1] == "u" and i + 6 <= n:
                u1 = int(raw_json[i + 2 : i + 6], 16)
                if 0xD800 <= u1 <= 0xDBFF:
                    if i + 12 <= n and raw_json[i + 6 : i + 8] == "\\u":
                        u2 = int(raw_json[i + 8 : i + 12], 16)
                        if 0xDC00 <= u2 <= 0xDFFF:
                            i += 12
                            continue
                    raise ValueError("lone high surrogate escape")
                if 0xDC00 <= u1 <= 0xDFFF:
                    raise ValueError("lone low surrogate escape")
                i += 6
                continue
            i += 2
            continue
        i += 1


def parse_strict_json(raw_json: str) -> Any:
    check_no_lone_surrogates_raw(raw_json)

    def no_dups_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"duplicate object key rejected: {k!r}")
            out[k] = v
        return out

    def check_int(tok: str) -> int:
        val = int(tok)
        if abs(val) > MAX_SAFE_INT:
            raise ValueError(f"unsafe integer exceeds 2^53 - 1: {tok}")
        return val

    return json.loads(raw_json, object_pairs_hook=no_dups_hook, parse_int=check_int)


def format_jcs_string(s: str) -> str:
    # Reject lone surrogates if constructed directly
    s.encode("utf-8")
    out = ['"']
    for ch in s:
        o = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif ch == "\b":
            out.append("\\b")
        elif ch == "\f":
            out.append("\\f")
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif o < 0x20:
            out.append(f"\\u{o:04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def jcs_canonicalize(val: Any) -> bytes:
    if val is None:
        return b"null"
    if isinstance(val, bool):
        return b"true" if val else b"false"
    if isinstance(val, (int, float)):
        return format_ecma_number(val).encode("utf-8")
    if isinstance(val, str):
        return format_jcs_string(val).encode("utf-8")
    if isinstance(val, list):
        return b"[" + b",".join(jcs_canonicalize(item) for item in val) + b"]"
    if isinstance(val, dict):
        # RFC 8785 §3.2.3: sort by UTF-16 code units!
        items = sorted(val.items(), key=lambda kv: kv[0].encode("utf-16-be"))
        parts = []
        for k, v in items:
            parts.append(format_jcs_string(k).encode("utf-8") + b":" + jcs_canonicalize(v))
        return b"{" + b",".join(parts) + b"}"
    raise TypeError(f"unsupported JSON type: {type(val)}")


def verify_xwing_vectors() -> None:
    doc = json.loads((VECTORS_DIR / "xwing_kem.json").read_text(encoding="utf-8"))
    assert doc["schema"] == "omarchy.test-vectors.xwing-kem/v1"
    label = bytes.fromhex(doc["domain_label_hex"])
    assert label == XWING_LABEL == b"\\.//^\\", "X-Wing domain label mismatch"

    pk = bytes.fromhex(doc["pk_hex"])
    ct = bytes.fromhex(doc["ct_hex"])
    pk_x = bytes.fromhex(doc["pk_x_hex"])
    ct_x = bytes.fromhex(doc["ct_x_hex"])
    ss_m = bytes.fromhex(doc["ss_m_hex"])
    ss_x = bytes.fromhex(doc["ss_x_hex"])
    expected_ss = bytes.fromhex(doc["expected_ss_hex"])

    assert len(pk) == 1216
    assert len(ct) == 1120
    assert pk[-32:] == pk_x
    assert ct[-32:] == ct_x

    recomputed = hashlib.sha3_256(ss_m + ss_x + ct_x + pk_x + XWING_LABEL).digest()
    assert recomputed == expected_ss, "X-Wing SHA3-256 combiner mismatch"

    cu = doc["combiner_unit_vector"]
    cu_ss = hashlib.sha3_256(
        bytes.fromhex(cu["ss_m_hex"])
        + bytes.fromhex(cu["ss_x_hex"])
        + bytes.fromhex(cu["ct_x_hex"])
        + bytes.fromhex(cu["pk_x_hex"])
        + XWING_LABEL
    ).digest()
    assert cu_ss == bytes.fromhex(cu["expected_ss_hex"])

    if HAS_CRYPTOGRAPHY:
        sk_seed = bytes.fromhex(doc["sk_seed_hex"])
        eseed64 = bytes.fromhex(doc["eseed64_hex"])
        expanded = hashlib.shake_256(sk_seed).digest(96)
        sk_x = x25519.X25519PrivateKey.from_private_bytes(expanded[64:96])
        assert sk_x.public_key().public_bytes_raw() == pk_x
        ek_x = x25519.X25519PrivateKey.from_private_bytes(eseed64[32:64])
        assert ek_x.public_key().public_bytes_raw() == ct_x
        assert sk_x.exchange(x25519.X25519PublicKey.from_public_bytes(ct_x)) == ss_x
        assert ek_x.exchange(x25519.X25519PublicKey.from_public_bytes(pk_x)) == ss_x


def verify_jcs_vectors() -> None:
    doc = json.loads((VECTORS_DIR / "jcs_rfc8785.json").read_text(encoding="utf-8"))
    assert doc["schema"] == "omarchy.test-vectors.jcs-rfc8785/v1"

    for case in doc["valid_cases"]:
        parsed = parse_strict_json(case["raw_json"])
        canon = jcs_canonicalize(parsed).decode("utf-8")
        assert canon == case["expected_canonical"], (
            f"JCS mismatch in {case['name']}: got {canon!r}, expected {case['expected_canonical']!r}"
        )

    for bad in doc["invalid_cases"]:
        rejected = False
        try:
            parsed = parse_strict_json(bad["raw_json"])
            _ = jcs_canonicalize(parsed)
        except Exception:
            rejected = True
        assert rejected, f"JCS invalid case was NOT rejected: {bad['name']}"


def verify_sealed_box_vectors() -> None:
    doc = json.loads((VECTORS_DIR / "sealed_box_v1.json").read_text(encoding="utf-8"))
    assert doc["schema"] == "omarchy.test-vectors.sealed-box-v1/v1"

    env = doc["relay_envelope"]
    allowed_outer_keys = {"schema", "v", "recipient_kid", "sealed_box", "wire_digest"}
    assert set(env.keys()) == allowed_outer_keys
    assert env["schema"] == "omarchy.relay-envelope/v1"
    assert env["v"] == 1
    assert not env["recipient_kid"].lower().startswith("did:")

    box = env["sealed_box"]
    assert box["schema"] == "omarchy.sealed-box/v1"
    assert box["v"] == 1
    assert box["suite"] == "X-Wing+HKDF-SHA256+AES-256-GCM"
    assert box["recipient_kid"] == env["recipient_kid"]
    assert sha256_hex(jcs_canonicalize(box)) == env["wire_digest"]

    if HAS_CRYPTOGRAPHY:
        alice_pub_raw = base64.b64decode(doc["sender_ed25519_pubkey_b64"])
        alice_seed = bytes.fromhex(doc["sender_ed25519_seed_hex"])
        assert ed25519.Ed25519PrivateKey.from_private_bytes(alice_seed).public_key().public_bytes_raw() == alice_pub_raw

    # Check outer metadata leak case actually violates allowed_outer_keys
    leak_cases = [c for c in doc["adversarial_cases"] if c["name"] == "outer_metadata_leak_rejected"]
    assert len(leak_cases) == 1
    assert set(leak_cases[0]["envelope"].keys()) - allowed_outer_keys != set()


def parse_rfc3339_utc_ms(iso_str: str) -> int:
    if iso_str.endswith("Z"):
        iso_str = iso_str[:-1] + "+00:00"
    dt = datetime.datetime.fromisoformat(iso_str)
    assert dt.tzinfo is not None
    return int(round(dt.timestamp() * 1000))


def check_delegation_chain(
    chain: list[dict[str, Any]],
    pinned_keys: dict[str, str],
    now_ms: int,
    expected_audience: str,
    expected_txn_hash: str,
) -> tuple[bool, str]:
    if not chain:
        return False, "empty_chain"
    if len(chain) > 10:
        return False, "delegation_depth_exceeded"

    for i, g in enumerate(chain):
        assert g["schema"] == "authority-grant/1"
        rung = g["coar_assurance_rung"]
        if not isinstance(rung, int) or isinstance(rung, bool) or rung < 0 or rung > 4:
            return False, "invalid_coar_assurance_rung"
        if i == 0 and g.get("par_hash_sha256"):
            return False, "root_has_parent_hash"
        if i > 0:
            par = chain[i - 1]
            expected_par_hash = sha256_hex(jcs_canonicalize(par))
            if g.get("par_hash_sha256") != expected_par_hash:
                return False, "parent_hash_mismatch"
            if g["delegator"] != par["delegate"]:
                return False, "delegator_chain_mismatch"
            if g["audience"] != par["audience"]:
                return False, "audience_mismatch"
            if not set(g["scopes"]).issubset(set(par["scopes"])) or not g["scopes"]:
                return False, "scope_widening"
            if parse_rfc3339_utc_ms(g["expires_at"]) > parse_rfc3339_utc_ms(par["expires_at"]):
                return False, "expiry_extension"
            if parse_rfc3339_utc_ms(g["issued_at"]) < parse_rfc3339_utc_ms(par["issued_at"]):
                return False, "issued_at_regression"
            if rung > par["coar_assurance_rung"]:
                return False, "coar_rung_escalation"
            if par["revocable"] and not g["revocable"]:
                return False, "revocable_flip"
            if par.get("txn_context_hash") and g.get("txn_context_hash") != par.get("txn_context_hash"):
                return False, "txn_context_hash_mismatch"

        exp_ms = parse_rfc3339_utc_ms(g["expires_at"])
        iss_ms = parse_rfc3339_utc_ms(g["issued_at"])
        if now_ms > exp_ms:
            return False, "grant_expired"
        if now_ms < iss_ms:
            return False, "grant_not_yet_valid"

        if HAS_CRYPTOGRAPHY:
            body = {k: v for k, v in g.items() if k != "proof"}
            pub_b64 = pinned_keys.get(g["delegator"], "")
            if not pub_b64 or g["proof"]["signer_ed25519_pubkey_b64"] != pub_b64:
                return False, "signer_pubkey_untrusted"
            pub = ed25519.Ed25519PublicKey.from_public_bytes(base64.b64decode(pub_b64))
            pub.verify(base64.b64decode(g["proof"]["ed25519_sig_b64"]), jcs_canonicalize(body))

    if chain[-1]["audience"] != expected_audience:
        return False, "expected_audience_mismatch"
    if expected_txn_hash and chain[-1].get("txn_context_hash") != expected_txn_hash:
        return False, "expected_txn_context_hash_mismatch"
    return True, ""


def verify_delegation_vectors() -> None:
    doc = json.loads((VECTORS_DIR / "delegation_chain_adversarial.json").read_text(encoding="utf-8"))
    assert doc["schema"] == "omarchy.test-vectors.delegation-chain-adversarial/v1"
    assert doc["max_delegation_depth"] == 10

    pinned = doc["pinned_keys_ed25519_b64"]
    now_ms = doc["verify_now_ms"]
    aud = doc["expected_audience"]
    txn = doc["expected_txn_context_hash"]

    ok, err = check_delegation_chain(doc["valid_3_hop_chain"], pinned, now_ms, aud, txn)
    assert ok, f"valid_3_hop_chain failed: {err}"

    for adv in doc["adversarial_cases"]:
        ok_adv, code = check_delegation_chain(adv["chain"], pinned, now_ms, aud, txn)
        assert not ok_adv, f"adversarial case unexpectedly passed: {adv['name']}"
        assert code == adv["expected_error_code"], (
            f"adversarial case {adv['name']} failed with {code}, expected {adv['expected_error_code']}"
        )


def verify_privacy_status_rpc_vectors() -> None:
    doc = json.loads((VECTORS_DIR / "privacy_status_rpc.json").read_text(encoding="utf-8"))
    assert doc["schema"] == "omarchy.test-vectors.privacy-status-rpc/v1"
    tr = doc["transport"]
    assert tr["env_var"] == "OMARCHY_MESH_SOCK"
    assert tr["dir_mode"] == "0700"
    assert tr["socket_mode"] == "0600"

    lock_sem = doc["privacy_shield_lock_semantics"]
    assert lock_sem["flock_mode"] == "LOCK_EX | LOCK_NB"
    assert lock_sem["lock_dir_mode"] == "0700"
    sample = lock_sem["sample_lock_payload"]
    for req_field in lock_sem["lock_payload_schema"]["required_fields"]:
        assert req_field in sample, f"missing lock field {req_field}"
    assert sample["tier"] in lock_sem["lock_payload_schema"]["valid_tiers"]
    assert re.match(lock_sem["lock_file_pattern"], f"{sample['shield_id']}.lock")

    rpcs = doc["rpc_vectors"]
    assert len(rpcs) >= 5
    for item in rpcs:
        req = item["request"]
        resp = item["response"]
        assert req["jsonrpc"] == "2.0"
        assert req["method"] == "privacy.status"
        assert resp["jsonrpc"] == "2.0"
        assert resp["id"] == req["id"]
        assert ("result" in resp) ^ ("error" in resp)
        if "result" in resp:
            res = resp["result"]
            assert res["schema"] == "omarchy.privacy-status/v1"
            assert isinstance(res["reason"], str) and res["reason"]
            assert isinstance(res["redacted"], bool)
            if res["redacted"]:
                assert set(res.keys()) == {"schema", "shield_active", "egress_blocked", "reason", "redacted"}
                assert "context_id" not in res
                assert "lock_dir" not in res
                assert "active_locks" not in res


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(s: str) -> bytes:
    pad = "=" * ((4 - len(s) % 4) % 4)
    return base64.urlsafe_b64decode(s + pad)


def validate_a2a_v1_card_shape(card: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    if card.get("schema") != "a2a.agent-card/v1":
        errors.append("invalid_schema")
    # Legacy A2A v0.3 fields MUST NOT be present
    for legacy_key in ("url", "protocolVersion"):
        if legacy_key in card:
            errors.append(f"legacy_field_{legacy_key}")
    caps = card.get("capabilities")
    if not isinstance(caps, dict):
        errors.append("missing_capabilities")
    else:
        if "stateTransitionHistory" in caps:
            errors.append("legacy_capability_stateTransitionHistory")
        for cap_key in ("streaming", "pushNotifications", "extendedAgentCard"):
            if not isinstance(caps.get(cap_key), bool):
                errors.append(f"invalid_capability_{cap_key}")

    ifaces = card.get("supportedInterfaces")
    if not isinstance(ifaces, list) or not ifaces:
        errors.append("missing_supportedInterfaces")
    else:
        for iface in ifaces:
            if not isinstance(iface, dict):
                errors.append("invalid_interface_entry")
                continue
            url = iface.get("url", "")
            binding = iface.get("protocolBinding", "")
            pver = iface.get("protocolVersion", "")
            if not isinstance(url, str) or not url:
                errors.append("invalid_interface_url")
            if binding not in ("OMARCHY-UNIX", "JSONRPC", "HTTP+JSON", "GRPC"):
                errors.append("invalid_interface_binding")
            if url.startswith("unix://") and binding != "OMARCHY-UNIX":
                errors.append("unix_interface_binding_mismatch")
            if pver != "1.0":
                errors.append("invalid_interface_protocolVersion")

    for mode_key in ("defaultInputModes", "defaultOutputModes"):
        modes = card.get(mode_key)
        if not isinstance(modes, list) or not modes or not all(isinstance(m, str) and m for m in modes):
            errors.append(f"invalid_{mode_key}")

    skills = card.get("skills")
    if not isinstance(skills, list) or not skills:
        errors.append("missing_skills")
    else:
        for skill in skills:
            if not isinstance(skill, dict):
                errors.append("invalid_skill_entry")
                continue
            for req_s in ("id", "name", "description"):
                if not isinstance(skill.get(req_s), str) or not skill[req_s].strip():
                    errors.append(f"missing_skill_{req_s}")
            tags = skill.get("tags")
            if not isinstance(tags, list) or not tags or not all(isinstance(t, str) and t.strip() for t in tags):
                errors.append("missing_skill_tags")
            examples = skill.get("examples")
            if not isinstance(examples, list) or not examples or not all(isinstance(e, str) and e.strip() for e in examples):
                errors.append("missing_skill_examples")
    return errors


def verify_a2a_agent_card_v1_vectors() -> None:
    doc = json.loads((VECTORS_DIR / "a2a_agent_card_v1.json").read_text(encoding="utf-8"))
    assert doc["schema"] == "omarchy.test-vectors.a2a-agent-card-v1/v1"

    card = doc["agent_card"]
    shape_errors = validate_a2a_v1_card_shape(card)
    assert not shape_errors, f"A2A v1.0 card shape errors: {shape_errors}"

    unsigned = {k: v for k, v in card.items() if k != "signatures"}
    canon = jcs_canonicalize(unsigned)
    assert sha256_hex(canon) == doc["canonical_unsigned_sha256"]
    payload_b64url = b64url_encode(canon)

    ml_pub_bytes = doc["ml_dsa_65_pubkey_pem"].encode("utf-8")
    expected_ml_fp = sha256_hex(ml_pub_bytes)
    assert expected_ml_fp == doc["ml_dsa_65_pubkey_fingerprint_sha256"]

    sigs = card.get("signatures", [])
    assert isinstance(sigs, list) and len(sigs) >= 2
    seen_algs: set[str] = set()
    ed_pub_raw = base64.b64decode(doc["ed25519_pubkey_b64"])

    for entry in sigs:
        prot_b64 = entry["protected"]
        sig_b64 = entry["signature"]
        prot_obj = parse_strict_json(b64url_decode(prot_b64).decode("utf-8"))
        assert prot_obj.get("jcs") is True
        assert prot_obj.get("typ") == "a2a-agent-card+json"
        alg = prot_obj["alg"]
        seen_algs.add(alg)
        signing_input = f"{prot_b64}.{payload_b64url}".encode("ascii")
        sig_bytes = b64url_decode(sig_b64)

        if alg == "EdDSA":
            assert len(sig_bytes) == 64
            if HAS_CRYPTOGRAPHY:
                ed_seed = bytes.fromhex(doc["ed25519_seed_hex"])
                assert ed25519.Ed25519PrivateKey.from_private_bytes(ed_seed).public_key().public_bytes_raw() == ed_pub_raw
                ed25519.Ed25519PublicKey.from_public_bytes(ed_pub_raw).verify(sig_bytes, signing_input)
        elif alg == "ML-DSA-65":
            assert len(sig_bytes) == 3309
            assert prot_obj.get("pubkey_fingerprint_sha256") == expected_ml_fp
            if shutil.which("openssl"):
                with tempfile.TemporaryDirectory() as td:
                    tdp = Path(td)
                    pub_f = tdp / "pub.pem"
                    in_f = tdp / "in.bin"
                    sig_f = tdp / "sig.bin"
                    pub_f.write_bytes(ml_pub_bytes)
                    in_f.write_bytes(signing_input)
                    sig_f.write_bytes(sig_bytes)
                    res = subprocess.run(
                        ["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", str(pub_f), "-rawin", "-in", str(in_f), "-sigfile", str(sig_f)],
                        capture_output=True,
                    )
                    assert res.returncode == 0, f"ML-DSA-65 JWS verify failed: {res.stderr.decode('utf-8', 'replace')}"

    assert {"EdDSA", "ML-DSA-65"}.issubset(seen_algs), f"missing dual JWS algorithms: {seen_algs}"

    # Verify adversarial cases actually fail
    for adv in doc["adversarial_cases"]:
        adv_card = adv["agent_card"]
        if adv["expected_violation"] == "legacy_v03_fields_present":
            adv_errs = validate_a2a_v1_card_shape(adv_card)
            assert adv_errs, f"legacy v0.3 adversarial card unexpectedly passed: {adv['name']}"
        elif adv["expected_violation"] == "jws_signature_invalid" and HAS_CRYPTOGRAPHY:
            adv_unsigned = {k: v for k, v in adv_card.items() if k != "signatures"}
            adv_payload = b64url_encode(jcs_canonicalize(adv_unsigned))
            ed_entry = [s for s in adv_card["signatures"] if s["header"]["alg"] == "EdDSA"][0]
            adv_input = f"{ed_entry['protected']}.{adv_payload}".encode("ascii")
            rejected = False
            try:
                ed25519.Ed25519PublicKey.from_public_bytes(ed_pub_raw).verify(
                    b64url_decode(ed_entry["signature"]), adv_input
                )
            except Exception:
                rejected = True
            assert rejected, f"tampered card unexpectedly passed EdDSA verification: {adv['name']}"


def verify_vault_wire_v1_vectors() -> None:
    doc = json.loads((VECTORS_DIR / "vault_wire_v1.json").read_text("utf-8"))
    assert doc.get("schema") == "omarchy.vault-wire-vectors/v1"
    dek32 = bytes.fromhex(doc["dek32_hex"])
    assert len(dek32) == 32
    bundle_id = doc["bundle_id"]
    domain_id = doc["domain_id"]
    manifest_bytes = doc["manifest_json"].encode("utf-8")
    manifest_sha = sha256_hex(manifest_bytes)
    assert manifest_sha == doc["manifest_sha256"]

    chunk0_aad = json.dumps(
        {
            "bundle_id": bundle_id,
            "chunk_idx": 0,
            "domain_id": domain_id,
            "is_final": False,
            "manifest_sha256": manifest_sha,
            "total_chunks": doc["total_chunks"],
            "v": 1,
        },
        separators=(",", ":"),
        sort_keys=True,
    )
    assert chunk0_aad == doc["chunk0_aad"]

    salt = f"{bundle_id}:{manifest_sha}".encode("utf-8")
    k0 = hkdf_sha256(dek32, salt, b"omarchy.vault-chunk/v1" + (0).to_bytes(8, "little"), 32)
    n0 = hkdf_sha256(dek32, salt, b"omarchy.vault-nonce/v1" + (0).to_bytes(8, "little"), 12)
    assert k0.hex() == doc["chunk0_key_hex"]
    assert n0.hex() == doc["chunk0_nonce_hex"]

    l0 = bytes.fromhex(doc["chunk0_leaf_sha256"])
    l1 = bytes.fromhex(doc["chunk1_leaf_sha256"])
    merkle_root = hashlib.sha256(b"\x01" + l0 + l1).hexdigest()
    assert merkle_root == doc["ciphertext_merkle_sha256"]

    ptr = doc["pointer"]
    assert ptr["schema"] == "omarchy.vault-pointer/v1"
    assert ptr["ciphertext_merkle_sha256"] == merkle_root
    wrapped_raw = base64.b64decode(doc["wrapped_dek_b64"])
    assert len(wrapped_raw) == 1180


def verify_media_companion_v1_vectors() -> None:
    doc = json.loads((VECTORS_DIR / "media_companion_v1.json").read_text("utf-8"))
    assert doc.get("schema") == "omarchy.media-companion-vectors/v1"

    jcs_pairs = [
        ("media_sidecar", "media_sidecar_jcs", "media_sidecar_sha256"),
        ("linked_playlist", "linked_playlist_jcs", "linked_playlist_sha256"),
        ("linked_playlist_ping", "linked_playlist_ping_jcs", "linked_playlist_ping_sha256"),
        ("playlist_sync_settings", "playlist_sync_settings_jcs", "playlist_sync_settings_sha256"),
        ("transfer_progress", "transfer_progress_jcs", "transfer_progress_sha256"),
        ("screening_marker", "screening_marker_jcs", "screening_marker_sha256"),
    ]
    for obj_key, jcs_key, sha_key in jcs_pairs:
        canon_bytes = jcs_canonicalize(doc[obj_key])
        assert canon_bytes.decode("utf-8") == doc[jcs_key], f"JCS mismatch on {obj_key}"
        assert sha256_hex(canon_bytes) == doc[sha_key], f"SHA-256 mismatch on {obj_key}"

    wrap_vec = doc["epoch_item_dek_wrap"]
    epoch_dek = bytes.fromhex(wrap_vec["epoch_dek32_hex"])
    item_dek = bytes.fromhex(wrap_vec["item_dek32_hex"])
    nonce12 = bytes.fromhex(wrap_vec["nonce12_hex"])
    wrapped_raw = base64.b64decode(wrap_vec["wrapped_b64"])
    assert len(wrapped_raw) == 60
    assert wrapped_raw[:12] == nonce12
    if HAS_CRYPTOGRAPHY:
        aad_bytes = wrap_vec["aad_json"].encode("utf-8")
        wrap_key = hkdf_sha256(epoch_dek, b"omarchy.linked-playlist-item-dek/v1", aad_bytes, 32)
        unwrapped = AESGCM(wrap_key).decrypt(wrapped_raw[:12], wrapped_raw[12:], aad_bytes)
        assert unwrapped == item_dek

    # Verify owner wrapped_epoch_dek_b64 is real 1180B X-Wing ciphertext (no dummy 0x07 filler)
    owner_wrap = base64.b64decode(doc["linked_playlist"]["members"][0]["wrapped_epoch_dek_b64"])
    assert len(owner_wrap) == 1180
    assert owner_wrap != b"\x07" * 1180

    # Verify adversarial fixtures fail shape bounds
    adv = doc["adversarial"]
    assert "extra_field" in adv["unknown_key"]
    assert "X-Amz-Signature" in adv["presigned_grant_url"]["grant_url"]
    assert adv["invalid_range_end_ms"]["range_end_ms"] <= adv["invalid_range_end_ms"]["timecode_ms"]
    live_ids = {it["item_id"] for it in adv["tombstoned_live_item"]["items"]}
    tomb_ids = {tb["item_id"] for tb in adv["tombstoned_live_item"]["tombstones"]}
    assert live_ids & tomb_ids


def verify_playlist_handoff_v1_vectors() -> None:
    doc = json.loads((VECTORS_DIR / "agent_collab_handoff_v1.json").read_text(encoding="utf-8"))
    assert doc.get("_license") == "MIT"
    assert doc.get("schema_bundle") == "omarchy.agent-collab-handoff-vectors/v1"

    limits = doc["limits"]
    assert limits["playlist_handoff_max_bytes"] == 65536
    assert limits["playlist_handoff_max_items"] == 100
    assert limits["playlist_handoff_max_markers_per_item"] == 20
    assert limits["intent_brief_max_chars"] == 2048

    enums = doc["closed_enums"]
    ho = doc["valid_playlist_handoff_v1"]
    assert ho["schema_version"] == "omarchy.playlist-handoff/v1"
    assert ho["target_app"] in enums["target_app"]
    assert ho["specialist_intent"] in enums["specialist_intent"]
    assert len(ho["intent_brief"]) <= limits["intent_brief_max_chars"]
    assert len(json.dumps(ho, separators=(",", ":")).encode("utf-8")) <= limits["playlist_handoff_max_bytes"]
    assert sha256_hex(jcs_canonicalize(ho)) == "45f0075e58d845d175f3e6f8fb1d5519a7685dab11b3c00823327490ada22ade"
    pl = ho["playlist"]
    assert pl["item_count"] == len(pl["items"]) <= limits["playlist_handoff_max_items"]
    for item in pl["items"]:
        assert re.fullmatch(r"[0-9a-f]{64}", item["asset_sha256"])
        assert item["media_type"] in enums["media_type"]
        assert item["screening_verdict"] in enums["screening_verdict"]
        markers = item.get("screening_markers", [])
        assert len(markers) <= limits["playlist_handoff_max_markers_per_item"]
        for mk in markers:
            assert mk["verdict"] in enums["screening_verdict"]
            if "range_end_ms" in mk and mk["range_end_ms"] is not None:
                assert mk["range_end_ms"] > mk["position_ms"]


def verify_approval_request_v1_vectors() -> None:
    doc = json.loads((VECTORS_DIR / "approval_request_v1.json").read_text(encoding="utf-8"))
    assert doc.get("_license") == "MIT"
    assert doc.get("schema") == "omarchy.test-vectors.approval-request-v1/v1"

    req = doc["valid_approval_request_v1"]
    assert req["schema"] == "omarchy.approval-request/v1"
    assert req["gate_tier"] in ("session_batch_grant", "exception_gate")
    assert "nonce" not in req
    req_canon = jcs_canonicalize(req)
    assert req_canon.decode("utf-8") == doc["valid_approval_request_jcs"]
    assert sha256_hex(req_canon) == doc["valid_approval_request_sha256"]

    hb = doc["valid_approval_handback_v1"]
    assert hb["schema"] == "omarchy.approval-handback/v1"
    assert hb["decision"] == "approved"
    assert len(hb["grant_chain"]) == 1
    hb_canon = jcs_canonicalize(hb)
    assert hb_canon.decode("utf-8") == doc["valid_approval_handback_jcs"]
    assert sha256_hex(hb_canon) == doc["valid_approval_handback_sha256"]

    if HAS_CRYPTOGRAPHY:
        pub_raw = base64.b64decode(doc["issuer_ed25519_pubkey_b64"])
        seed = bytes.fromhex(doc["issuer_ed25519_seed_hex"])
        assert ed25519.Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes_raw() == pub_raw
        g = hb["grant_chain"][0]
        g_body = {k: v for k, v in g.items() if k != "proof"}
        assert g["proof"]["signer_ed25519_pubkey_b64"] == doc["issuer_ed25519_pubkey_b64"]
        ed25519.Ed25519PublicKey.from_public_bytes(pub_raw).verify(
            base64.b64decode(g["proof"]["ed25519_sig_b64"]),
            jcs_canonicalize(g_body),
        )

    assert len(doc["adversarial_cases"]) >= 4


def verify_browser_scope_v1_vectors() -> None:
    doc = json.loads((VECTORS_DIR / "browser_scope_v1.json").read_text(encoding="utf-8"))
    assert doc.get("_license") == "MIT"
    assert doc.get("schema") == "omarchy.test-vectors.browser-scope-v1/v1"
    assert re.fullmatch(r"[a-p]{32}", doc["pinned_extension_id"])
    floor = set(doc["hard_deny_floor"])
    assert {"publish", "post_all", "reply_send", "dm_send", "delete", "account_settings", "oauth_consent", "payment"}.issubset(floor)
    assert len(doc["forbidden_wallet_extension_ids"]) >= 2

    for item in doc["valid_scopes"]:
        sc = item["scope"]
        assert sc["schema"] == "browser.scope/v1"
        assert re.fullmatch(r"bg_[0-9a-f]{16,48}", sc["grant_id"])
        assert sc["origins"] and all("mail.google.com" not in o and not o.startswith("file://") for o in sc["origins"])
        assert not (set(sc["allowed_actions"]) & floor)
        assert 1 <= sc["max_ops"] <= 500
        assert 60_000 <= sc["ttl_ms"] <= 14_400_000

    assert len(doc["invalid_scopes"]) >= 5
    assert len(doc["classifier_cases"]) >= 12
    assert len(doc["handoff_cases"]) >= 4


def main() -> int:
    verify_xwing_vectors()
    verify_jcs_vectors()
    verify_sealed_box_vectors()
    verify_delegation_vectors()
    verify_privacy_status_rpc_vectors()
    verify_a2a_agent_card_v1_vectors()
    verify_vault_wire_v1_vectors()
    verify_media_companion_v1_vectors()
    verify_playlist_handoff_v1_vectors()
    verify_approval_request_v1_vectors()
    verify_browser_scope_v1_vectors()
    print(
        f"PASS: all 11 spec/vectors verified (cryptography cross-check={'ON' if HAS_CRYPTOGRAPHY else 'OFF'})"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
