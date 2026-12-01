"""Sigstore TUF resolver, Rekor v2 client, and offline C2SP/Merkle verifier."""
from __future__ import annotations

import base64
import hashlib
import json
import urllib.error
import urllib.request
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519

SIGSTORE_TUF_ROOT = "https://tuf-repo-cdn.sigstore.dev"


def _fetch_json(url: str, timeout: int = 20) -> dict[str, Any]:
    req = urllib.request.Request(url, headers={"User-Agent": "agent-custody-bench-witness/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _parse_iso_utc(value: str | None) -> datetime | None:
    if not value:
        return None
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _is_valid_now(valid_for: dict[str, Any] | None, now: datetime) -> bool:
    if not valid_for:
        return True
    start = _parse_iso_utc(valid_for.get("start"))
    end = _parse_iso_utc(valid_for.get("end"))
    if start and now < start:
        return False
    if end and now > end:
        return False
    return True


def fetch_sigstore_tuf_state(tuf_base: str = SIGSTORE_TUF_ROOT) -> dict[str, Any]:
    ts = _fetch_json(f"{tuf_base}/timestamp.json")
    snap_ver = ts["signed"]["meta"]["snapshot.json"]["version"]
    snap = _fetch_json(f"{tuf_base}/{snap_ver}.snapshot.json")
    tgt_ver = snap["signed"]["meta"]["targets.json"]["version"]
    targets = _fetch_json(f"{tuf_base}/{tgt_ver}.targets.json")["signed"]["targets"]

    def _get_target(name: str) -> dict[str, Any]:
        meta = targets[name]
        digest = meta["hashes"].get("sha256") or next(iter(meta["hashes"].values()))
        return _fetch_json(f"{tuf_base}/targets/{digest}.{name}")

    now = datetime.now(timezone.utc)
    active_v2_url: str | None = None
    selected_config: str | None = None
    for cfg_name in ("signing_config.v0.2.json", "signing_config_rekor_v2.v0.2.json"):
        if cfg_name not in targets:
            continue
        sc = _get_target(cfg_name)
        for entry in sc.get("rekorTlogUrls", []):
            if int(entry.get("majorApiVersion", 0)) == 2 and _is_valid_now(entry.get("validFor"), now):
                active_v2_url = str(entry["url"]).rstrip("/")
                selected_config = cfg_name
                break
        if active_v2_url:
            break

    if not active_v2_url:
        raise RuntimeError("No active Rekor v2 shard found in Sigstore TUF SigningConfig")

    return {
        "tuf_base": tuf_base,
        "snapshot_version": snap_ver,
        "targets_version": tgt_ver,
        "signing_config_target": selected_config,
        "rekor_v2_url": active_v2_url,
        "trusted_root": _get_target("trusted_root.json"),
    }


def submit_ephemeral_p256_to_rekor_v2(
    *, payload_bytes: bytes, rekor_url: str, timeout: int = 25
) -> tuple[dict[str, Any], dict[str, Any]]:
    priv = ec.generate_private_key(ec.SECP256R1())
    sig_der = priv.sign(payload_bytes, ec.ECDSA(hashes.SHA256()))
    spki_der = priv.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    del priv

    digest_bytes = hashlib.sha256(payload_bytes).digest()
    req_body = {
        "hashedRekordRequestV002": {
            "digest": base64.b64encode(digest_bytes).decode("ascii"),
            "signature": {
                "content": base64.b64encode(sig_der).decode("ascii"),
                "verifier": {
                    "publicKey": {"rawBytes": base64.b64encode(spki_der).decode("ascii")},
                    "keyDetails": "PKIX_ECDSA_P256_SHA_256",
                },
            },
        }
    }

    url = f"{rekor_url.rstrip('/')}/api/v2/log/entries"
    req = urllib.request.Request(
        url,
        data=json.dumps(req_body).encode("utf-8"),
        method="POST",
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": "agent-custody-bench-witness/1.0",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            tle = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"Rekor v2 HTTP {exc.code} at {url}: {body}") from exc

    sig_meta = {
        "schema": "agent-custody-bench.ephemeral-p256-sig.v1",
        "key_details": "PKIX_ECDSA_P256_SHA_256",
        "payload_sha256": digest_bytes.hex(),
        "signature_der_b64": base64.b64encode(sig_der).decode("ascii"),
        "public_key_spki_der_b64": base64.b64encode(spki_der).decode("ascii"),
    }
    return tle, sig_meta


def verify_rfc6962_inclusion_proof(
    *, leaf_bytes: bytes, log_index: int, tree_size: int, proof_hashes: list[bytes], expected_root: bytes
) -> None:
    if log_index < 0 or tree_size <= 0 or log_index >= tree_size:
        raise ValueError("MERKLE_INDEX_OUT_OF_RANGE")
    fn, sn = log_index, tree_size - 1
    r = hashlib.sha256(b"\x00" + leaf_bytes).digest()
    for h in proof_hashes:
        if sn == 0:
            raise ValueError("MERKLE_PROOF_EXTRA_HASHES")
        if (fn & 1) == 1 or fn == sn:
            r = hashlib.sha256(b"\x01" + h + r).digest()
            while (fn & 1) == 0 and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            r = hashlib.sha256(b"\x01" + r + h).digest()
        fn >>= 1
        sn >>= 1
    if sn != 0:
        raise ValueError("MERKLE_PROOF_INCOMPLETE")
    if r != expected_root:
        raise ValueError(f"MERKLE_ROOT_MISMATCH:computed={r.hex()}:expected={expected_root.hex()}")


def parse_and_verify_c2sp_checkpoint(envelope: str, trusted_tlog: dict[str, Any]) -> dict[str, Any]:
    if "\n\n" not in envelope:
        raise ValueError("CHECKPOINT_ENVELOPE_MISSING_SEPARATOR")
    body, sig_section = envelope.split("\n\n", 1)
    note_bytes = (body + "\n").encode("utf-8")
    body_lines = body.split("\n")
    if len(body_lines) < 3:
        raise ValueError("CHECKPOINT_BODY_TOO_SHORT")

    origin, tree_size, root_hash = body_lines[0], int(body_lines[1]), base64.b64decode(body_lines[2])
    if len(root_hash) != 32:
        raise ValueError("CHECKPOINT_ROOT_HASH_LEN")

    pk_meta = trusted_tlog["publicKey"]
    key_details = pk_meta["keyDetails"]
    spki_der = base64.b64decode(pk_meta["rawBytes"])
    pub_key = serialization.load_der_public_key(spki_der)
    expected_host = urlparse(trusted_tlog["baseUrl"]).hostname or ""
    if expected_host and origin != expected_host and not origin.startswith(expected_host):
        raise ValueError(f"CHECKPOINT_ORIGIN_MISMATCH:{origin}")

    verified_sig_name: str | None = None
    for raw_line in sig_section.splitlines():
        line = raw_line.strip()
        if not line.startswith("\u2014 ") or " " not in line[2:]:
            continue
        signer_name, sig_b64 = line[2:].rsplit(" ", 1)
        sig_blob = base64.b64decode(sig_b64)
        if len(sig_blob) <= 4:
            continue
        key_id_4, raw_sig = sig_blob[:4], sig_blob[4:]

        if key_details == "PKIX_ED25519" and isinstance(pub_key, ed25519.Ed25519PublicKey):
            raw_ed = pub_key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
            if key_id_4 != hashlib.sha256(signer_name.encode() + b"\x0a\x01" + raw_ed).digest()[:4]:
                continue
            pub_key.verify(raw_sig, note_bytes)
            verified_sig_name = signer_name
            break
        if key_details == "PKIX_ECDSA_P256_SHA_256" and isinstance(pub_key, ec.EllipticCurvePublicKey):
            if key_id_4 != hashlib.sha256(spki_der).digest()[:4]:
                continue
            pub_key.verify(raw_sig, note_bytes, ec.ECDSA(hashes.SHA256()))
            verified_sig_name = signer_name
            break

    if verified_sig_name is None:
        raise ValueError("CHECKPOINT_NO_VALID_TRUSTED_SIGNATURE")
    return {
        "origin": origin,
        "signer_name": verified_sig_name,
        "tree_size": tree_size,
        "root_hash": root_hash,
        "root_hash_hex": root_hash.hex(),
    }


def verify_rekor_v2_inclusion_for_bytes(
    *, tle: dict[str, Any], trusted_root: dict[str, Any], expected_payload_bytes: bytes, sig_meta: dict[str, Any]
) -> dict[str, Any]:
    spki_der = base64.b64decode(sig_meta["public_key_spki_der_b64"])
    sig_der = base64.b64decode(sig_meta["signature_der_b64"])
    pub_key = serialization.load_der_public_key(spki_der)
    if not isinstance(pub_key, ec.EllipticCurvePublicKey):
        raise ValueError("WITNESS_KEY_NOT_EC")
    pub_key.verify(sig_der, expected_payload_bytes, ec.ECDSA(hashes.SHA256()))

    want_digest = hashlib.sha256(expected_payload_bytes).digest()
    if sig_meta.get("payload_sha256") != want_digest.hex():
        raise ValueError("WITNESS_META_DIGEST_MISMATCH")

    log_id_b64 = tle["logId"]["keyId"]
    matched_tlog = next(
        (t for t in trusted_root.get("tlogs", []) if t.get("logId", {}).get("keyId") == log_id_b64), None
    )
    if matched_tlog is None:
        raise ValueError(f"REKOR_LOG_ID_NOT_IN_TRUSTED_ROOT:{log_id_b64}")

    canonicalized_body_bytes = base64.b64decode(tle["canonicalizedBody"])
    entry_doc = json.loads(canonicalized_body_bytes.decode("utf-8"))
    if entry_doc.get("kind") != "hashedrekord" or entry_doc.get("apiVersion") != "0.0.2":
        raise ValueError("REKOR_UNEXPECTED_ENTRY_KIND")

    spec = entry_doc["spec"]["hashedRekordV002"]
    if spec["data"].get("algorithm") != "SHA2_256" or base64.b64decode(spec["data"]["digest"]) != want_digest:
        raise ValueError("REKOR_ENTRY_DIGEST_MISMATCH")
    if base64.b64decode(spec["signature"]["content"]) != sig_der:
        raise ValueError("REKOR_ENTRY_SIGNATURE_MISMATCH")
    if base64.b64decode(spec["signature"]["verifier"]["publicKey"]["rawBytes"]) != spki_der:
        raise ValueError("REKOR_ENTRY_PUBKEY_MISMATCH")

    proof = tle["inclusionProof"]
    checkpoint = parse_and_verify_c2sp_checkpoint(proof["checkpoint"]["envelope"], matched_tlog)
    log_index = int(tle["logIndex"])
    verify_rfc6962_inclusion_proof(
        leaf_bytes=canonicalized_body_bytes,
        log_index=log_index,
        tree_size=checkpoint["tree_size"],
        proof_hashes=[base64.b64decode(h) for h in proof.get("hashes", [])],
        expected_root=checkpoint["root_hash"],
    )
    if "treeSize" in proof and int(proof["treeSize"]) != checkpoint["tree_size"]:
        raise ValueError("REKOR_PROOF_TREESIZE_CHECKPOINT_MISMATCH")
    if "rootHash" in proof and base64.b64decode(proof["rootHash"]) != checkpoint["root_hash"]:
        raise ValueError("REKOR_PROOF_ROOTHASH_CHECKPOINT_MISMATCH")

    return {
        "verified": True,
        "rekor_base_url": matched_tlog["baseUrl"],
        "log_index": log_index,
        "tree_size": checkpoint["tree_size"],
        "checkpoint_origin": checkpoint["origin"],
        "root_hash_hex": checkpoint["root_hash_hex"],
    }
