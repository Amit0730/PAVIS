"""PAVIS Inter-Agent Communication Mesh.

Independent, loopback-only, HMAC-SHA256 authenticated JSON messaging client and
server for bidirectional communication with ARVIS and SASA.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Dict, Optional, Tuple
from urllib.error import HTTPError, URLError
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

DEFAULT_PORTS = {
    "ARVIS": int(os.getenv("ARVIS_MESH_PORT", "8781")),
    "PAVIS": int(os.getenv("PAVIS_MESH_PORT", "8782")),
    "SASA": int(os.getenv("SASA_MESH_PORT", "8783")),
}

ALLOWED_MESSAGE_TYPES = {
    "task_request",
    "structured_response",
    "security_alert",
    "permission_request",
    "approval_decision",
    "health_status",
    "execution_result",
    "emergency_stop",
    "context_share",
    "error_report",
    "security_consultation",
}

MESSAGE_TYPE_SENDER_ACL = {
    "emergency_stop": {"SASA"},
    "approval_decision": {"SASA"},
    "security_alert": {"PAVIS", "SASA"},
}

MAX_HOPS = 3
MAX_SKEW_SECONDS = 60.0


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def _get_or_create_secret() -> bytes:
    env_secret = os.getenv("AGENT_MESH_SECRET")
    if env_secret:
        return env_secret.encode("utf-8")
    base = Path(os.getenv("LOCALAPPDATA") or Path.home()) / "AgentMesh"
    base.mkdir(parents=True, exist_ok=True)
    key_file = base / "mesh_secret.key"
    if key_file.exists():
        return key_file.read_text(encoding="utf-8").strip().encode("utf-8")
    token = secrets.token_hex(32)
    try:
        fd = os.open(str(key_file), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(token)
        return token.encode("utf-8")
    except FileExistsError:
        return key_file.read_text(encoding="utf-8").strip().encode("utf-8")


def _canonical_string(envelope: Dict[str, Any]) -> str:
    payload_str = json.dumps(envelope.get("payload", {}), sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return (
        f"{envelope['request_id']}|{envelope['sender']}|{envelope['recipient']}|"
        f"{envelope['message_type']}|{float(envelope['timestamp']):.6f}|"
        f"{envelope['nonce']}|{int(envelope.get('hop_count', 0))}|{payload_str}"
    )


def sign_envelope(envelope: Dict[str, Any], secret: bytes) -> str:
    return hmac.new(secret, _canonical_string(envelope).encode("utf-8"), hashlib.sha256).hexdigest()


def verify_envelope(
    envelope: Dict[str, Any],
    expected_recipient: str,
    secret: bytes,
    seen_nonces: Dict[str, float],
    nonce_lock: threading.Lock,
) -> Tuple[bool, str]:
    required = {"request_id", "sender", "recipient", "message_type", "timestamp", "nonce", "payload", "signature"}
    if not required.issubset(envelope.keys()):
        return False, "Missing required envelope fields"
    sender = str(envelope["sender"])
    recipient = str(envelope["recipient"])
    msg_type = str(envelope["message_type"])
    if recipient != expected_recipient:
        return False, f"Recipient mismatch: expected {expected_recipient}, got {recipient}"
    if sender not in DEFAULT_PORTS:
        return False, f"Unknown sender: {sender}"
    if msg_type not in ALLOWED_MESSAGE_TYPES:
        return False, f"Unsupported message_type: {msg_type}"
    allowed_senders = MESSAGE_TYPE_SENDER_ACL.get(msg_type)
    if allowed_senders and sender not in allowed_senders:
        return False, f"Sender {sender} not authorized for {msg_type}"
    hop_count = int(envelope.get("hop_count", 0))
    if hop_count < 0 or hop_count > MAX_HOPS:
        return False, f"Hop limit exceeded: {hop_count}"
    now = time.time()
    ts = float(envelope["timestamp"])
    if abs(now - ts) > MAX_SKEW_SECONDS:
        return False, "Message timestamp outside allowed skew"
    expected_sig = sign_envelope(envelope, secret)
    if not hmac.compare_digest(str(envelope["signature"]), expected_sig):
        return False, "Invalid HMAC signature"
    nonce_key = f"{sender}:{envelope['nonce']}"
    with nonce_lock:
        cutoff = now - 120.0
        for k in [k for k, v in seen_nonces.items() if v < cutoff]:
            seen_nonces.pop(k, None)
        if nonce_key in seen_nonces:
            return False, "Replay detected (duplicate nonce)"
        seen_nonces[nonce_key] = now
    return True, "ok"


class PavisMesh:
    """Loopback authenticated inter-agent server & client for PAVIS."""

    def __init__(
        self,
        agent_name: str = "PAVIS",
        port: Optional[int] = None,
        audit_log_path: Optional[Path] = None,
        secret: Optional[bytes] = None,
    ):
        self.agent_name = agent_name
        self.port = port or DEFAULT_PORTS[agent_name]
        self.secret = secret or _get_or_create_secret()
        default_dir = Path(os.getenv("LOCALAPPDATA") or Path.home()) / "PAVIS"
        self.audit_log_path = audit_log_path or (default_dir / "pavis_mesh_audit.jsonl")
        self.audit_log_path.parent.mkdir(parents=True, exist_ok=True)
        self._handlers: Dict[str, Callable[[Dict[str, Any]], Dict[str, Any]]] = {}
        self._seen_nonces: Dict[str, float] = {}
        self._nonce_lock = threading.Lock()
        self._audit_lock = threading.Lock()
        self._server: Optional[ThreadingHTTPServer] = None
        self._thread: Optional[threading.Thread] = None

    def register_handler(self, message_type: str, handler: Callable[[Dict[str, Any]], Dict[str, Any]]) -> None:
        self._handlers[message_type] = handler

    def _audit(self, direction: str, envelope: Dict[str, Any], status: str, detail: str = "") -> None:
        record = {
            "ts": time.time(),
            "direction": direction,
            "agent": self.agent_name,
            "request_id": envelope.get("request_id"),
            "sender": envelope.get("sender"),
            "recipient": envelope.get("recipient"),
            "message_type": envelope.get("message_type"),
            "status": status,
            "detail": detail,
        }
        with self._audit_lock:
            with open(self.audit_log_path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(record, ensure_ascii=True) + "\n")

    def start(self) -> None:
        if self._server is not None:
            return
        mesh = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                return

            def do_GET(self):
                if self.path == "/mesh/health":
                    body = json.dumps({"agent": mesh.agent_name, "status": "online", "port": mesh.port}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self.send_error(404)

            def do_POST(self):
                if self.path != "/mesh/message":
                    self.send_error(404)
                    return
                try:
                    length = int(self.headers.get("Content-Length", "0"))
                    raw = self.rfile.read(min(length, 1_048_576))
                    envelope = json.loads(raw.decode("utf-8"))
                except Exception as exc:
                    self._reply(400, {"ok": False, "error": f"Invalid JSON: {exc}"})
                    return

                ok, reason = verify_envelope(
                    envelope, mesh.agent_name, mesh.secret, mesh._seen_nonces, mesh._nonce_lock
                )
                if not ok:
                    mesh._audit("inbound", envelope, "rejected", reason)
                    code = 401 if "HMAC" in reason else 409 if "Replay" in reason else 403
                    self._reply(code, {"ok": False, "error": reason})
                    return

                msg_type = envelope["message_type"]
                handler = mesh._handlers.get(msg_type)
                if handler is None:
                    res = {"agent": mesh.agent_name, "status": "online"} if msg_type == "health_status" else {"acknowledged": True}
                else:
                    try:
                        res = handler(envelope)
                    except Exception as exc:
                        mesh._audit("inbound", envelope, "handler_error", str(exc))
                        self._reply(500, {"ok": False, "error": str(exc)})
                        return

                mesh._audit("inbound", envelope, "accepted")
                self._reply(200, {"ok": True, "request_id": envelope["request_id"], "responder": mesh.agent_name, "result": res})

            def _reply(self, code: int, obj: Dict[str, Any]) -> None:
                data = json.dumps(obj, ensure_ascii=True).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        self._server = ThreadingHTTPServer(("127.0.0.1", self.port), Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True, name="PAVIS-Mesh")
        self._thread.start()

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
            self._thread = None

    def send(
        self,
        recipient: str,
        message_type: str,
        payload: Dict[str, Any],
        *,
        request_id: Optional[str] = None,
        hop_count: int = 0,
        timeout: float = 5.0,
        port_override: Optional[int] = None,
    ) -> Dict[str, Any]:
        if recipient not in DEFAULT_PORTS and port_override is None:
            raise ValueError(f"Unknown recipient: {recipient}")
        if message_type not in ALLOWED_MESSAGE_TYPES:
            raise ValueError(f"Invalid message_type: {message_type}")
        if hop_count > MAX_HOPS:
            raise ValueError(f"Hop limit exceeded ({hop_count} > {MAX_HOPS})")

        envelope = {
            "request_id": request_id or str(uuid.uuid4()),
            "sender": self.agent_name,
            "recipient": recipient,
            "message_type": message_type,
            "timestamp": time.time(),
            "nonce": str(uuid.uuid4()),
            "hop_count": hop_count,
            "payload": payload,
        }
        envelope["signature"] = sign_envelope(envelope, self.secret)
        target_port = port_override or DEFAULT_PORTS[recipient]
        url = f"http://127.0.0.1:{target_port}/mesh/message"
        req = Request(
            url,
            data=json.dumps(envelope, ensure_ascii=True).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        try:
            with build_opener(ProxyHandler({}), _NoRedirect()).open(req, timeout=timeout) as resp:
                body = json.loads(resp.read(1_048_576).decode("utf-8"))
                self._audit("outbound", envelope, "delivered")
                return body
        except HTTPError as exc:
            err_body = exc.read().decode("utf-8", errors="replace")
            self._audit("outbound", envelope, f"http_{exc.code}", err_body)
            return {"ok": False, "error": f"HTTP {exc.code}: {err_body}", "unreachable": False}
        except (URLError, TimeoutError, OSError) as exc:
            self._audit("outbound", envelope, "unreachable", str(exc))
            return {"ok": False, "error": str(exc), "unreachable": True}

    def ping(self, recipient: str, timeout: float = 1.5, port_override: Optional[int] = None) -> Dict[str, Any]:
        target_port = port_override or DEFAULT_PORTS[recipient]
        try:
            req = Request(f"http://127.0.0.1:{target_port}/mesh/health")
            with build_opener(ProxyHandler({}), _NoRedirect()).open(req, timeout=timeout) as resp:
                return json.loads(resp.read(65536).decode("utf-8"))
        except Exception as exc:
            return {"agent": recipient, "status": "offline", "error": str(exc)}
