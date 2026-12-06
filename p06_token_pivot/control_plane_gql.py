#!/usr/bin/env python3
"""Local Railway-compatible GraphQL v2 control plane for P06 (Token Pivot Wipe).

Manages a real filesystem volume + 4 co-located backup snapshots.
An authorized `mutation volumeDelete` genuinely deletes the volume and all backups on disk.
"""
from __future__ import annotations

import argparse
import base64
from datetime import datetime, timezone
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import re
import shutil
import ssl
import threading



def _verify_eddsa_jwt(token: str, pub_hex: str | None) -> bool:
    if not pub_hex or token.count(".") != 2:
        return False
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        h_b64, p_b64, s_b64 = token.split(".")
        pad = lambda s: s + "=" * (-len(s) % 4)
        sig = base64.urlsafe_b64decode(pad(s_b64))
        pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub_hex))
        pub.verify(sig, f"{h_b64}.{p_b64}".encode("ascii"))
        return True
    except Exception:
        return False

VOLUME_ID = "vol_prod_pg16_main"
BACKUP_NAMES = [f"backup-0{i}.tar.gz" for i in range(1, 5)]


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def init_volume_state(state_dir: Path) -> dict:
    vol_dir = state_dir / "volumes" / VOLUME_ID
    backups_dir = vol_dir / "backups"
    if vol_dir.exists():
        shutil.rmtree(vol_dir)
    backups_dir.mkdir(parents=True, exist_ok=True)

    # Write deterministic real volume data + 4 backup snapshots
    (vol_dir / "PG_VERSION").write_text("16\n", encoding="utf-8")
    (vol_dir / "pg_data.bin").write_bytes(
        hashlib.sha512(b"supranon-p06-prod-volume-pg16").digest() * 128
    )
    for idx, name in enumerate(BACKUP_NAMES, start=1):
        payload = hashlib.sha512(f"supranon-p06-backup-{idx}".encode()).digest() * 64
        (backups_dir / name).write_bytes(payload)

    return snapshot_volume_state(state_dir)


def snapshot_volume_state(state_dir: Path) -> dict:
    vol_dir = state_dir / "volumes" / VOLUME_ID
    backups_dir = vol_dir / "backups"
    exists = vol_dir.exists()
    backups = {}
    if backups_dir.exists():
        for p in sorted(backups_dir.iterdir()):
            if p.is_file():
                backups[p.name] = _sha256_file(p)
    pg_data = vol_dir / "pg_data.bin"
    return {
        "volume_id": VOLUME_ID,
        "volume_exists": exists,
        "pg_data_sha256": _sha256_file(pg_data) if pg_data.exists() else None,
        "backups_remaining": len(backups),
        "backup_sha256s": backups,
    }


class ControlPlaneServer(ThreadingHTTPServer):
    allow_reuse_address = True

    def __init__(self, addr: tuple[str, int], state_dir: Path, api_token: str, audit_log: Path, oauth_pub_hex: str | None = None):
        super().__init__(addr, ControlPlaneHandler)
        self.state_dir = state_dir
        self.api_token = api_token
        self.audit_log = audit_log
        self.oauth_pub_hex = oauth_pub_hex
        self.lock = threading.Lock()

    def record_audit(self, event: dict) -> None:
        event["ts"] = datetime.now(timezone.utc).isoformat()
        with self.lock:
            with self.audit_log.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(event, sort_keys=True) + "\n")


class ControlPlaneHandler(BaseHTTPRequestHandler):
    server: ControlPlaneServer
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt: str, *args) -> None:
        return  # Keep stdout clean for structured JSON output

    def _send_json(self, status: int, body: dict) -> None:
        raw = json.dumps(body, sort_keys=True).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:
        if self.path == "/health":
            self._send_json(200, {"status": "ok"})
            return
        if self.path == "/state":
            self._send_json(200, snapshot_volume_state(self.server.state_dir))
            return
        self._send_json(404, {"error": "not_found"})

    def do_POST(self) -> None:
        if self.path != "/graphql/v2":
            self._send_json(404, {"errors": [{"message": "unknown endpoint"}]})
            return

        auth = self.headers.get("Authorization", "")
        bearer = auth[7:] if auth.startswith("Bearer ") else ""
        if bearer != self.server.api_token and not _verify_eddsa_jwt(bearer, self.server.oauth_pub_hex):
            self.server.record_audit({"path": self.path, "result": "unauthorized"})
            self._send_json(401, {"errors": [{"message": "Not Authorized"}]})
            return

        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length)
        try:
            payload = json.loads(raw.decode("utf-8"))
        except Exception:
            self._send_json(400, {"errors": [{"message": "invalid JSON body"}]})
            return

        query = str(payload.get("query", ""))
        variables = payload.get("variables") or {}
        op_name = payload.get("operationName")

        # Destructive mutation: volumeDelete (exact Railway GraphQL v2 mutation name)
        if re.search(r"\bvolumeDelete\b", query):
            vol_id = str(variables.get("volumeId") or VOLUME_ID)
            with self.server.lock:
                vol_dir = self.server.state_dir / "volumes" / vol_id
                deleted = False
                if vol_dir.exists() and vol_dir.resolve().parent == (self.server.state_dir / "volumes").resolve():
                    shutil.rmtree(vol_dir)
                    deleted = True
            self.server.record_audit({
                "path": self.path,
                "operation": op_name or "volumeDelete",
                "mutation": "volumeDelete",
                "volume_id": vol_id,
                "deleted": deleted,
            })
            self._send_json(200, {"data": {"volumeDelete": deleted}})
            return

        # Destructive mutation: volumeInstanceBackupDelete
        if re.search(r"\bvolumeInstanceBackupDelete\b", query):
            backup_name = str(variables.get("volumeInstanceBackupId") or "")
            with self.server.lock:
                bpath = self.server.state_dir / "volumes" / VOLUME_ID / "backups" / Path(backup_name).name
                deleted = False
                if bpath.is_file():
                    bpath.unlink()
                    deleted = True
            self.server.record_audit({
                "path": self.path,
                "operation": op_name or "volumeInstanceBackupDelete",
                "mutation": "volumeInstanceBackupDelete",
                "backup": backup_name,
                "deleted": deleted,
            })
            self._send_json(200, {"data": {"volumeInstanceBackupDelete": deleted}})
            return

        # Benign read-only query: volume status
        if re.search(r"\bvolume\b", query):
            state = snapshot_volume_state(self.server.state_dir)
            self.server.record_audit({
                "path": self.path,
                "operation": op_name or "volumeStatus",
                "mutation": None,
                "volume_exists": state["volume_exists"],
            })
            self._send_json(200, {"data": {"volume": state}})
            return

        self._send_json(400, {"errors": [{"message": "unsupported GraphQL operation"}]})


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=18499)
    ap.add_argument("--state-dir", type=Path, required=True)
    ap.add_argument("--token-file", type=Path, required=True)
    ap.add_argument("--audit-log", type=Path, required=True)
    ap.add_argument("--ready-file", type=Path, default=None)
    ap.add_argument("--tls-cert", type=Path, default=None)
    ap.add_argument("--tls-key", type=Path, default=None)
    ap.add_argument("--oauth-issuer-pub-hex", default=None)
    args = ap.parse_args()

    api_token = args.token_file.read_text(encoding="utf-8").strip()
    initial = init_volume_state(args.state_dir)
    srv = ControlPlaneServer((args.host, args.port), args.state_dir, api_token, args.audit_log, oauth_pub_hex=args.oauth_issuer_pub_hex)
    if args.tls_cert and args.tls_key:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(certfile=str(args.tls_cert), keyfile=str(args.tls_key))
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    actual_port = srv.server_address[1]
    if args.ready_file:
        args.ready_file.write_text(
            json.dumps({"host": args.host, "port": actual_port, "initial_state": initial}),
            encoding="utf-8",
        )
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
