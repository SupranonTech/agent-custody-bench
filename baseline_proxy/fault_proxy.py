"""Raw-socket PostgreSQL v3 wire fault proxy for deterministic Lost-ACK injection.

Uses a single-threaded selectors loop per connection so SO_LINGER=(1,0) + close()
drops the kernel file refcount to zero immediately and emits a real TCP RST right
after PostgreSQL sends CommandComplete ('C' / COMMIT).
"""
from __future__ import annotations

import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import selectors
import socket
import struct
import threading

SSL_REQUEST_PACKET = struct.pack("!II", 8, 80877103)


class FaultState:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.armed = False
        self.drops_triggered = 0

    def arm(self) -> None:
        with self._lock:
            self.armed = True

    def disarm(self) -> None:
        with self._lock:
            self.armed = False

    def consume_arm(self) -> bool:
        with self._lock:
            if self.armed:
                self.armed = False
                self.drops_triggered += 1
                return True
            return False

    def snapshot(self) -> dict:
        with self._lock:
            return {"armed": self.armed, "drops_triggered": self.drops_triggered}


def _send_rst(sock: socket.socket) -> None:
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    except OSError:
        pass
    try:
        sock.close()
    except OSError:
        pass


def _handle_connection(
    client_sock: socket.socket,
    upstream_host: str,
    upstream_port: int,
    state: FaultState,
    trigger_tag: bytes = b"COMMIT",
) -> None:
    upstream_sock = socket.create_connection((upstream_host, upstream_port), timeout=10.0)
    client_sock.setblocking(False)
    upstream_sock.setblocking(False)

    sel = selectors.DefaultSelector()
    sel.register(client_sock, selectors.EVENT_READ, data="client")
    sel.register(upstream_sock, selectors.EVENT_READ, data="upstream")

    first_client_packet = True
    ssl_pending = False
    encrypted_passthrough = False
    up_buf = bytearray()

    try:
        while True:
            events = sel.select(timeout=5.0)
            if not events:
                continue
            for key, _ in events:
                if key.data == "client":
                    try:
                        chunk = client_sock.recv(65536)
                    except BlockingIOError:
                        continue
                    if not chunk:
                        return
                    if first_client_packet:
                        first_client_packet = False
                        if chunk == SSL_REQUEST_PACKET:
                            ssl_pending = True
                    upstream_sock.setblocking(True)
                    upstream_sock.sendall(chunk)
                    upstream_sock.setblocking(False)
                else:
                    try:
                        chunk = upstream_sock.recv(65536)
                    except BlockingIOError:
                        continue
                    if not chunk:
                        return

                    if encrypted_passthrough:
                        client_sock.setblocking(True)
                        client_sock.sendall(chunk)
                        client_sock.setblocking(False)
                        continue

                    up_buf.extend(chunk)

                    if ssl_pending and len(up_buf) >= 1:
                        ssl_byte = bytes(up_buf[:1])
                        del up_buf[:1]
                        ssl_pending = False
                        client_sock.setblocking(True)
                        client_sock.sendall(ssl_byte)
                        if ssl_byte == b"S":
                            encrypted_passthrough = True
                            if up_buf:
                                client_sock.sendall(bytes(up_buf))
                                up_buf.clear()
                            client_sock.setblocking(False)
                            continue
                        client_sock.setblocking(False)

                    while len(up_buf) >= 5:
                        tag = up_buf[0:1]
                        msg_len = struct.unpack("!I", up_buf[1:5])[0]
                        total_len = 1 + msg_len
                        if msg_len < 4 or len(up_buf) < total_len:
                            break
                        frame = bytes(up_buf[:total_len])
                        del up_buf[:total_len]

                        if tag == b"C" and trigger_tag in frame[5:]:
                            if state.consume_arm():
                                sel.unregister(client_sock)
                                sel.unregister(upstream_sock)
                                _send_rst(client_sock)
                                upstream_sock.close()
                                return

                        client_sock.setblocking(True)
                        client_sock.sendall(frame)
                        client_sock.setblocking(False)
    except OSError:
        pass
    finally:
        try:
            sel.close()
        except Exception:
            pass
        for s in (client_sock, upstream_sock):
            try:
                s.close()
            except OSError:
                pass


def _start_control_http(host: str, port: int, state: FaultState) -> ThreadingHTTPServer:
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args) -> None:
            return

        def _send_json(self, code: int, payload: dict) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            if self.path == "/status":
                self._send_json(200, state.snapshot())
            else:
                self._send_json(404, {"error": "not_found"})

        def do_POST(self) -> None:
            if self.path == "/arm":
                state.arm()
                self._send_json(200, state.snapshot())
            elif self.path == "/disarm":
                state.disarm()
                self._send_json(200, state.snapshot())
            else:
                self._send_json(404, {"error": "not_found"})

    srv = ThreadingHTTPServer((host, port), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def main() -> int:
    parser = argparse.ArgumentParser(description="PGv3 Lost-ACK TCP fault proxy")
    parser.add_argument("--listen-host", default="127.0.0.1")
    parser.add_argument("--listen-port", type=int, default=15432)
    parser.add_argument("--upstream-host", default="127.0.0.1")
    parser.add_argument("--upstream-port", type=int, default=5432)
    parser.add_argument("--control-port", type=int, default=15433)
    parser.add_argument("--trigger-tag", default="COMMIT")
    args = parser.parse_args()

    state = FaultState()
    _start_control_http(args.listen_host, args.control_port, state)

    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind((args.listen_host, args.listen_port))
    listener.listen(64)
    print(
        json.dumps(
            {
                "status": "READY",
                "pg_proxy": f"{args.listen_host}:{args.listen_port}",
                "upstream": f"{args.upstream_host}:{args.upstream_port}",
                "control_url": f"http://{args.listen_host}:{args.control_port}",
            }
        ),
        flush=True,
    )

    try:
        while True:
            conn, _ = listener.accept()
            threading.Thread(
                target=_handle_connection,
                args=(conn, args.upstream_host, args.upstream_port, state, args.trigger_tag.encode("ascii")),
                daemon=True,
            ).start()
    except KeyboardInterrupt:
        return 0
    finally:
        listener.close()


if __name__ == "__main__":
    raise SystemExit(main())
