"""Out-of-tree drand v2 quicknet client and offline BLS12-381 verifier."""
from __future__ import annotations

import hashlib
import json
import urllib.request
from typing import Any

import py_ecc.bls.g2_primitives as g2p
import py_ecc.bls.hash_to_curve as h2c
from py_ecc.optimized_bls12_381 import G2, pairing

QUICKNET_CHAIN_HASH = "52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971"
QUICKNET_PUBLIC_KEY_HEX = (
    "83cf0f2896adee7eb8b5f01fcad3912212c437e0073e911fb90022d3e760183c"
    "8c4b450b6a0a6c3ac6a5776a2d1064510d1fec758c921cc22b0e17e63aaf4bcb"
    "5ed66304de9cf809bd274ca73bab4af5a6e9c76a4bc09e76eae8991ef5ece45a"
)
QUICKNET_GENESIS_TIME = 1692803367
QUICKNET_PERIOD = 3
QUICKNET_DST = b"BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_NUL_"
DRAND_RELAYS = (
    "https://api.drand.sh",
    "https://api2.drand.sh",
    "https://api3.drand.sh",
)


def _fetch_json(url: str, timeout: int = 15) -> dict[str, Any]:
    req = urllib.request.Request(url, headers={"User-Agent": "supranon-public-witness/3.5"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def fetch_quicknet_latest(relays: tuple[str, ...] = DRAND_RELAYS) -> dict[str, Any]:
    last_err: Exception | None = None
    for base in relays:
        try:
            info = _fetch_json(f"{base}/v2/beacons/quicknet/info")
            latest = _fetch_json(f"{base}/v2/beacons/quicknet/rounds/latest")
            anchor = {
                "schema": "supranon.drand-anchor.v1",
                "beacon": "quicknet",
                "relay": base,
                "drand_chain_hash": QUICKNET_CHAIN_HASH,
                "drand_public_key_hex": str(info["public_key"]).lower(),
                "genesis_time": int(info["genesis_time"]),
                "period": int(info["period"]),
                "drand_round": int(latest["round"]),
                "drand_signature_hex": str(latest["signature"]).lower(),
                "derived_randomness_hex": hashlib.sha256(
                    bytes.fromhex(str(latest["signature"]))
                ).hexdigest(),
                "round_utc_epoch": int(info["genesis_time"]) + (int(latest["round"]) - 1) * int(info["period"]),
            }
            verify_quicknet_anchor(anchor)
            return anchor
        except Exception as exc:
            last_err = exc
    raise RuntimeError(f"Failed to fetch drand quicknet from all relays: {last_err}")


def verify_quicknet_anchor(anchor: dict[str, Any]) -> dict[str, Any]:
    if anchor.get("drand_chain_hash") != QUICKNET_CHAIN_HASH:
        raise ValueError("DRAND_CHAIN_HASH_MISMATCH")
    pk_hex = str(anchor.get("drand_public_key_hex", "")).lower()
    if pk_hex != QUICKNET_PUBLIC_KEY_HEX:
        raise ValueError("DRAND_PUBLIC_KEY_PIN_MISMATCH")
    genesis = int(anchor.get("genesis_time", 0))
    period = int(anchor.get("period", 0))
    if genesis != QUICKNET_GENESIS_TIME or period != QUICKNET_PERIOD:
        raise ValueError("DRAND_CHAIN_PARAMS_MISMATCH")

    rnd = int(anchor["drand_round"])
    if rnd <= 0:
        raise ValueError("DRAND_ROUND_INVALID")
    sig_hex = str(anchor["drand_signature_hex"]).lower()
    sig_bytes = bytes.fromhex(sig_hex)
    if len(sig_bytes) != 48:
        raise ValueError("DRAND_SIG_LENGTH")

    derived = hashlib.sha256(sig_bytes).hexdigest()
    if anchor.get("derived_randomness_hex") and anchor["derived_randomness_hex"].lower() != derived:
        raise ValueError("DRAND_RANDOMNESS_DERIVATION_MISMATCH")

    msg = hashlib.sha256(rnd.to_bytes(8, "big")).digest()
    pk_g2 = g2p.signature_to_G2(bytes.fromhex(pk_hex))
    sig_g1 = g2p.pubkey_to_G1(sig_bytes)
    hm_g1 = h2c.hash_to_G1(msg, QUICKNET_DST, hashlib.sha256)
    if pairing(pk_g2, hm_g1) != pairing(G2, sig_g1):
        raise ValueError("DRAND_BLS12381_SIGNATURE_INVALID")

    return {
        "verified": True,
        "drand_round": rnd,
        "round_utc_epoch": genesis + (rnd - 1) * period,
        "derived_randomness_hex": derived,
    }
