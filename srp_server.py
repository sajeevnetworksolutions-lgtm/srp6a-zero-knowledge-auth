"""
Zero-Knowledge Password Authentication Protocol (SRP-6a)
Module 3: Server Verifier Node, Breach-Immune Database, Rate Limiter & Session Engine
"""

import hmac
import hashlib
import logging
import secrets
import sqlite3
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Deque, Dict, List, Optional, Set, Tuple
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import srp_params as params

logger = logging.getLogger("srp6a.server")


class RateLimitExceededError(PermissionError):
    """Raised when an identity exceeds the maximum failed authentication attempts."""


class InvalidSessionError(PermissionError):
    """Raised when a session token is missing, forged, revoked, or expired."""


class SRPDatabase:
    """
    Verifier-Only User Database.
    Stores only (username, salt, verifier v = g^x mod N).
    Zero plaintext passwords and zero raw password hashes are stored.
    Uses parameterized SQL and rejects duplicate username registrations.
    """

    def __init__(self, db_path: str = "srp_server.db"):
        self.db_path = db_path
        self._lock = threading.RLock()
        self.conn = sqlite3.connect(self.db_path, check_same_thread=False)
        # Per-instance secret used solely for deterministic fake challenges on unknown usernames
        self._dummy_secret = secrets.token_bytes(32)
        self._init_db()

    def _init_db(self) -> None:
        with self._lock:
            with self.conn:
                cursor = self.conn.cursor()
                cursor.execute(
                    """
                    CREATE TABLE IF NOT EXISTS users (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        username TEXT UNIQUE NOT NULL,
                        salt_hex TEXT NOT NULL,
                        verifier_hex TEXT NOT NULL,
                        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                    )
                    """
                )

    def register_user(self, username: str, salt: bytes, verifier: int) -> bool:
        """
        Register a new user storing only salt and mathematical verifier v = g^x mod N.
        Rejects invalid inputs and duplicate usernames (prevents account overwrite).
        """
        params.validate_username(username)
        params.validate_salt(salt)
        if not params.is_valid_public_key(verifier) or verifier <= 1:
            raise ValueError("Invalid verifier: must satisfy 1 < verifier < N.")

        salt_hex = bytes(salt).hex()
        verifier_hex = hex(verifier)[2:]
        try:
            with self._lock:
                with self.conn:
                    cursor = self.conn.cursor()
                    cursor.execute(
                        """
                        INSERT INTO users (username, salt_hex, verifier_hex)
                        VALUES (?, ?, ?)
                        """,
                        (username, salt_hex, verifier_hex),
                    )
            logger.info("User registration recorded.")
            return True
        except sqlite3.IntegrityError:
            # Duplicate username rejected rather than overwriting existing verifier
            logger.warning("Duplicate user registration rejected.")
            return False
        except sqlite3.Error:
            return False

    def get_user(self, username: str) -> Optional[Dict[str, Any]]:
        """Retrieve stored cryptographic tuple (salt, verifier) for a username."""
        if not isinstance(username, str) or not username:
            return None
        with self._lock:
            cursor = self.conn.cursor()
            cursor.execute(
                "SELECT username, salt_hex, verifier_hex, created_at FROM users WHERE username = ?",
                (username,),
            )
            row = cursor.fetchone()
        if row:
            return {
                "username": row[0],
                "salt": bytes.fromhex(row[1]),
                "verifier": int(row[2], 16),
                "created_at": row[3],
            }
        return None

    def generate_dummy_user_record(self, username: str) -> Tuple[bytes, int]:
        """
        Generate deterministic dummy (salt, verifier) for an unknown username so
        authentication challenges do not leak whether a user exists.
        """
        dummy_salt = hmac.new(
            self._dummy_secret, f"salt:{username}".encode("utf-8"), hashlib.sha256
        ).digest()[:16]
        dummy_x_bytes = hmac.new(
            self._dummy_secret, f"exp:{username}".encode("utf-8"), hashlib.sha256
        ).digest()
        dummy_x = params.bytes_to_int(dummy_x_bytes) | 1
        dummy_v = params.compute_verifier(dummy_x)
        return dummy_salt, dummy_v

    def dump_database(self) -> List[Dict[str, Any]]:
        """Simulate a complete database dump stolen by an attacker."""
        with self._lock:
            cursor = self.conn.cursor()
            cursor.execute("SELECT id, username, salt_hex, verifier_hex, created_at FROM users")
            rows = cursor.fetchall()
        return [
            {
                "id": r[0],
                "username": r[1],
                "salt_hex": r[2],
                "verifier_hex": r[3],
                "created_at": r[4],
            }
            for r in rows
        ]

    def clear_database(self) -> None:
        """Reset the database table for testing."""
        with self._lock:
            with self.conn:
                cursor = self.conn.cursor()
                cursor.execute("DELETE FROM users")

    def close(self) -> None:
        """Close the database connection cleanly."""
        with self._lock:
            self.conn.close()


class RateLimiter:
    """Sliding-window authentication rate limiter to mitigate online brute-force attempts."""

    def __init__(self, max_attempts: int = 5, window_seconds: float = 60.0):
        self.max_attempts = max_attempts
        self.window_seconds = window_seconds
        self._lock = threading.RLock()
        self._failures: Dict[str, Deque[float]] = {}

    def _prune(self, key: str, now: float) -> Deque[float]:
        dq = self._failures.setdefault(key, deque())
        cutoff = now - self.window_seconds
        while dq and dq[0] <= cutoff:
            dq.popleft()
        return dq

    def check_allowed(self, username: str) -> None:
        """Raise RateLimitExceededError if failed attempts exceed max_attempts in window."""
        now = time.monotonic()
        with self._lock:
            dq = self._prune(username, now)
            if len(dq) >= self.max_attempts:
                logger.warning("Authentication rate limit triggered.")
                raise RateLimitExceededError(
                    "Too many failed authentication attempts. Please try again later."
                )

    def record_failure(self, username: str) -> int:
        """Record a failed authentication attempt and return remaining attempts."""
        now = time.monotonic()
        with self._lock:
            dq = self._prune(username, now)
            dq.append(now)
            return max(0, self.max_attempts - len(dq))

    def record_success(self, username: str) -> None:
        """Clear failure history after successful authentication."""
        with self._lock:
            self._failures.pop(username, None)

    def reset(self) -> None:
        """Clear all recorded rate-limit state."""
        with self._lock:
            self._failures.clear()

    def get_status(self, username: Optional[str] = None) -> Dict[str, Any]:
        """Return sanitized read-only rate-limiter status for UI monitoring."""
        now = time.monotonic()
        with self._lock:
            if username is not None:
                dq = self._prune(username, now)
                used = len(dq)
                return {
                    "username": username,
                    "failed_attempts": used,
                    "max_attempts": self.max_attempts,
                    "remaining_attempts": max(0, self.max_attempts - used),
                    "locked": used >= self.max_attempts,
                    "window_seconds": self.window_seconds,
                }
            active = {}
            for uname in list(self._failures.keys()):
                dq = self._prune(uname, now)
                if dq:
                    active[uname] = len(dq)
                else:
                    self._failures.pop(uname, None)
            return {
                "max_attempts": self.max_attempts,
                "window_seconds": self.window_seconds,
                "tracked_identities": active,
                "locked_count": sum(1 for c in active.values() if c >= self.max_attempts),
            }


@dataclass
class SessionRecord:
    """Server-side authenticated session record."""

    username: str
    aes_key: bytes
    created_at: float
    expires_at: float
    revoked: bool = False
    used_nonces: Set[bytes] = field(default_factory=set)
    seen_peer_nonces: Set[bytes] = field(default_factory=set)


class SessionManager:
    """
    Manages unpredictable session tokens, expiration (TTL), logout revocation,
    and protected AES-GCM-256 route enforcement.
    Stores SHA-256 digests of session tokens rather than raw tokens.
    """

    def __init__(self, default_ttl_seconds: float = 1800.0):
        self.default_ttl_seconds = default_ttl_seconds
        self._lock = threading.RLock()
        self._sessions: Dict[str, SessionRecord] = {}

    @staticmethod
    def _hash_token(token: str) -> str:
        return hashlib.sha256(token.encode("utf-8")).hexdigest()

    def create_session(
        self, username: str, aes_key: bytes, ttl_seconds: Optional[float] = None
    ) -> str:
        """Issue a cryptographically random 256-bit session token with explicit TTL."""
        ttl = self.default_ttl_seconds if ttl_seconds is None else ttl_seconds
        if ttl <= 0:
            raise ValueError("Session TTL must be positive.")
        token = secrets.token_urlsafe(32)
        token_hash = self._hash_token(token)
        now = time.time()
        record = SessionRecord(
            username=username,
            aes_key=aes_key,
            created_at=now,
            expires_at=now + ttl,
        )
        with self._lock:
            self._sessions[token_hash] = record
        return token

    def validate_session(self, token: Optional[str]) -> SessionRecord:
        """Validate token existence, revocation state, and expiration."""
        if not isinstance(token, str) or len(token) < 16:
            raise InvalidSessionError("Authentication required: invalid session token.")
        token_hash = self._hash_token(token)
        now = time.time()
        with self._lock:
            record = self._sessions.get(token_hash)
            if record is None or record.revoked:
                raise InvalidSessionError("Authentication required: session is invalid or revoked.")
            if now > record.expires_at:
                record.revoked = True
                record.aes_key = b""
                self._sessions.pop(token_hash, None)
                raise InvalidSessionError("Authentication required: session has expired.")
            return record

    def revoke_session(self, token: Optional[str]) -> bool:
        """Logout / revoke an active session token and scrub key material."""
        if not isinstance(token, str) or not token:
            return False
        token_hash = self._hash_token(token)
        with self._lock:
            record = self._sessions.pop(token_hash, None)
            if record is not None:
                record.revoked = True
                record.aes_key = b""
                record.used_nonces.clear()
                record.seen_peer_nonces.clear()
                return True
        return False

    def get_active_sessions_summary(self) -> List[Dict[str, Any]]:
        """Return sanitized active session metadata (never exposes tokens or keys)."""
        now = time.time()
        summaries: List[Dict[str, Any]] = []
        with self._lock:
            expired_keys = [
                h for h, r in self._sessions.items() if r.revoked or now > r.expires_at
            ]
            for h in expired_keys:
                rec = self._sessions.pop(h, None)
                if rec:
                    rec.revoked = True
                    rec.aes_key = b""
            for h, r in self._sessions.items():
                summaries.append(
                    {
                        "session_id": h[:12] + "...",
                        "username": r.username,
                        "created_at": r.created_at,
                        "expires_at": r.expires_at,
                        "ttl_remaining_s": max(0, int(r.expires_at - now)),
                        "messages_sent": len(r.used_nonces),
                        "messages_received": len(r.seen_peer_nonces),
                    }
                )
        return summaries

    def decrypt_protected_message(
        self, token: Optional[str], nonce_hex: str, ciphertext_hex: str, aad: Optional[bytes] = None
    ) -> str:
        """Protected server route: decrypts an authenticated client message only for valid sessions."""
        record = self.validate_session(token)
        nonce = bytes.fromhex(nonce_hex)
        if len(nonce) != 12:
            raise ValueError("Invalid AES-GCM nonce length: expected 12 bytes (96 bits).")
        with self._lock:
            if nonce in record.seen_peer_nonces:
                raise ValueError("Nonce reuse / replay detected: nonce already used in this session.")
            ciphertext = bytes.fromhex(ciphertext_hex)
            effective_aad = record.username.encode("utf-8") if aad is None else aad
            aesgcm = AESGCM(record.aes_key)
            decrypted = aesgcm.decrypt(nonce, ciphertext, effective_aad)
            record.seen_peer_nonces.add(nonce)
            return decrypted.decode("utf-8")

    def encrypt_protected_message(
        self, token: Optional[str], plaintext: str, aad: Optional[bytes] = None
    ) -> Dict[str, str]:
        """Protected server route: encrypts a server response only for valid sessions."""
        record = self.validate_session(token)
        with self._lock:
            while True:
                nonce = secrets.token_bytes(12)
                if nonce not in record.used_nonces:
                    record.used_nonces.add(nonce)
                    break
            effective_aad = record.username.encode("utf-8") if aad is None else aad
            aesgcm = AESGCM(record.aes_key)
            ciphertext = aesgcm.encrypt(nonce, plaintext.encode("utf-8"), effective_aad)
            return {"nonce_hex": nonce.hex(), "ciphertext_hex": ciphertext.hex()}


class SRPServerSession:
    """
    SRP-6a Server State Machine.
    Handles ephemeral key generation, SRP-6a verification,
    mutual evidence generation, rate limiting, and session lifecycle.
    """

    def __init__(
        self,
        db: SRPDatabase,
        rate_limiter: Optional[RateLimiter] = None,
        session_manager: Optional[SessionManager] = None,
        session_ttl: float = 1800.0,
    ):
        self.db = db
        self.rate_limiter = rate_limiter
        self.session_manager = session_manager
        self.session_ttl = session_ttl

        self.username: str = ""
        self.salt: bytes = b""
        self.v: int = 0
        self.A: int = 0
        self.b: int = 0
        self.B: int = 0
        self.u: int = 0
        self.S: int = 0
        self.K: bytes = b""
        self._aes_key: bytes = b""
        self.session_token: Optional[str] = None
        self.authenticated: bool = False

        self._user_exists: bool = False
        self._state: str = "NEW"
        self._used_nonces: Set[bytes] = set()
        self._seen_peer_nonces: Set[bytes] = set()
        self._expires_at: float = 0.0

    def handle_client_init(self, username: str, A: int) -> Tuple[bytes, int]:
        """
        Step 1 of Server Authentication:
        Receives (username, A) from client.
        Enforces rate limit and validates 0 < A < N and A mod N != 0.
        Uses constant-shape dummy challenges for unknown usernames to prevent enumeration.
        Returns (salt, B) to client.
        """
        if self._state != "NEW":
            raise RuntimeError("Server session handshake already initiated.")

        params.validate_username(username)

        if self.rate_limiter is not None:
            self.rate_limiter.check_allowed(username)

        # Small-subgroup and invalid-group-element defense: 0 < A < N and A mod N != 0
        if not params.is_valid_public_key(A):
            self._state = "FAILED"
            raise ValueError("Security violation: Client ephemeral A is invalid (must satisfy 0 < A < N).")

        self.username = username
        self.A = A

        user_data = self.db.get_user(username)
        if user_data:
            self._user_exists = True
            self.salt = user_data["salt"]
            self.v = user_data["verifier"]
        else:
            # Anti-enumeration: issue deterministic dummy challenge instead of revealing unknown user
            self._user_exists = False
            self.salt, self.v = self.db.generate_dummy_user_record(username)

        # Generate 256-bit ephemeral server exponent b and public key B = (k*v + g^b) mod N
        while True:
            self.b = secrets.randbits(256) | (1 << 255)
            g_b = pow(params.g, self.b, params.N)
            self.B = ((params.k * self.v) + g_b) % params.N
            if params.is_valid_public_key(self.B):
                break

        # Compute scrambling parameter u = H(PAD(A) | PAD(B))
        self.u = params.compute_u(self.A, self.B)
        if self.u == 0:
            self._abort_handshake()
            raise ValueError("Security violation: Scrambling parameter u is 0.")

        # Shared secret S_server = (A * v^u)^b mod N
        v_u = pow(self.v, self.u, params.N)
        base = (self.A * v_u) % params.N
        if base == 0:
            self._abort_handshake()
            raise ValueError("Security violation: Degenerate base (A * v^u == 0 mod N).")

        self.S = pow(base, self.b, params.N)
        if self.S <= 1:
            self._abort_handshake()
            raise ValueError("Security violation: Degenerate shared secret S.")

        # Session key K = H(PAD(S)) and HKDF-derived AES-GCM-256 key
        self.K = params.sha256_hash(self.S)
        self._aes_key = params.derive_aes_key(self.K, self.salt)

        self._state = "CHALLENGE_ISSUED"
        return self.salt, self.B

    def verify_client_evidence(self, M1: bytes) -> Tuple[bool, bytes, Optional[str]]:
        """
        Step 2 of Server Authentication:
        Receives client evidence M1 and verifies it in constant time.
        Returns generic failure without leaking whether username or password failed.
        Scrubs temporary secrets (b, v, S) after completion.
        """
        if self._state != "CHALLENGE_ISSUED":
            raise RuntimeError("Invalid handshake state: challenge must be issued once before verification.")

        if not isinstance(M1, (bytes, bytearray)) or len(M1) != 32:
            if self.rate_limiter is not None:
                self.rate_limiter.record_failure(self.username)
            self._abort_handshake()
            return False, b"", None

        expected_m1 = params.compute_m1(self.username, self.salt, self.A, self.B, self.K)
        digest_ok = secrets.compare_digest(bytes(M1), expected_m1)

        if digest_ok and self._user_exists:
            self.authenticated = True
            self._state = "VERIFIED"
            M2 = params.compute_m2(self.A, bytes(M1), self.K)
            if self.session_manager is not None:
                self.session_token = self.session_manager.create_session(
                    self.username, self._aes_key, ttl_seconds=self.session_ttl
                )
            else:
                self.session_token = secrets.token_urlsafe(32)
            self._expires_at = time.time() + self.session_ttl
            if self.rate_limiter is not None:
                self.rate_limiter.record_success(self.username)
            self.cleanup_ephemeral_state()
            logger.info("SRP-6a mutual authentication succeeded.")
            return True, M2, self.session_token
        else:
            if self.rate_limiter is not None:
                self.rate_limiter.record_failure(self.username)
            self._abort_handshake()
            logger.warning("SRP-6a authentication rejected.")
            return False, b"", None

    def cleanup_ephemeral_state(self) -> None:
        """Delete temporary handshake secrets (b, v, S) from memory after handshake."""
        self.b = 0
        self.v = 0
        self.S = 0

    def _abort_handshake(self) -> None:
        """Scrub all secrets and transition to FAILED state."""
        self.authenticated = False
        self._state = "FAILED"
        self.b = 0
        self.v = 0
        self.S = 0
        self.K = b""
        self._aes_key = b""
        self.session_token = None

    def _ensure_active_session(self) -> None:
        """Verify session is authenticated, not revoked, and not expired."""
        if not self.authenticated or not self._aes_key:
            raise InvalidSessionError("Authentication required: no active session.")
        if self.session_manager is not None:
            self.session_manager.validate_session(self.session_token)
        elif time.time() > self._expires_at:
            self.logout()
            raise InvalidSessionError("Authentication required: session has expired.")

    def logout(self) -> None:
        """Revoke active session and scrub all cryptographic keys."""
        if self.session_manager is not None and self.session_token:
            self.session_manager.revoke_session(self.session_token)
        self.authenticated = False
        self._state = "LOGGED_OUT"
        self.b = 0
        self.v = 0
        self.S = 0
        self.K = b""
        self._aes_key = b""
        self.session_token = None
        self._used_nonces.clear()
        self._seen_peer_nonces.clear()

    def encrypt_session_message(self, plaintext: str, aad: Optional[bytes] = None) -> Dict[str, str]:
        """Encrypt message with HKDF-derived AES-GCM-256 key and a unique 96-bit nonce."""
        self._ensure_active_session()
        if not isinstance(plaintext, str):
            raise TypeError("Plaintext must be a string.")
        if self.session_manager is not None and self.session_token:
            return self.session_manager.encrypt_protected_message(self.session_token, plaintext, aad=aad)

        aesgcm = AESGCM(self._aes_key)
        while True:
            nonce = secrets.token_bytes(12)
            if nonce not in self._used_nonces:
                self._used_nonces.add(nonce)
                break
        effective_aad = self.username.encode("utf-8") if aad is None else aad
        ciphertext = aesgcm.encrypt(nonce, plaintext.encode("utf-8"), effective_aad)
        return {
            "nonce_hex": nonce.hex(),
            "ciphertext_hex": ciphertext.hex(),
        }

    def decrypt_session_message(
        self, nonce_hex: str, ciphertext_hex: str, aad: Optional[bytes] = None
    ) -> str:
        """Decrypt message using HKDF-derived AES-GCM-256 key with nonce-reuse rejection."""
        self._ensure_active_session()
        if self.session_manager is not None and self.session_token:
            return self.session_manager.decrypt_protected_message(
                self.session_token, nonce_hex, ciphertext_hex, aad=aad
            )

        nonce = bytes.fromhex(nonce_hex)
        if len(nonce) != 12:
            raise ValueError("Invalid AES-GCM nonce length: expected 12 bytes (96 bits).")
        if nonce in self._seen_peer_nonces:
            raise ValueError("Nonce reuse / replay detected: nonce already used in this session.")

        ciphertext = bytes.fromhex(ciphertext_hex)
        effective_aad = self.username.encode("utf-8") if aad is None else aad
        aesgcm = AESGCM(self._aes_key)
        decrypted = aesgcm.decrypt(nonce, ciphertext, effective_aad)
        self._seen_peer_nonces.add(nonce)
        return decrypted.decode("utf-8")
