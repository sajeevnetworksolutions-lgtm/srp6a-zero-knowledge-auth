"""
Zero-Knowledge Password Authentication Protocol (SRP-6a)
Module 2: Client Prover Engine (RFC 5054 / RFC 2945 Compliant)
"""

import secrets
from typing import Tuple, Dict, Optional, Set
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import srp_params as params


class SRPClient:
    """
    Client Prover Engine.
    Computes private exponents and ephemeral key pairs without ever sending
    the plaintext password or its raw hash over the network.
    """

    def __init__(self, username: str, password: str):
        params.validate_username(username)
        params.validate_password(password)
        self.username: str = username
        self.password: str = password
        self.a: int = 0
        self.A: int = 0
        self.s: bytes = b""
        self.B: int = 0
        self.u: int = 0
        self.S: int = 0
        self.K: bytes = b""
        self._aes_key: bytes = b""
        self.M1: bytes = b""
        self.authenticated: bool = False
        self._state: str = "INIT"
        self._used_nonces: Set[bytes] = set()
        self._seen_peer_nonces: Set[bytes] = set()

    @staticmethod
    def generate_registration_bundle(
        username: str, password: str, salt_bytes: int = 16
    ) -> Tuple[str, bytes, int]:
        """
        Generate registration data to store on the server.
        Only (username, salt, verifier v) are returned.
        The password P and secret exponent x never leave the client.
        """
        params.validate_username(username)
        params.validate_password(password)
        if not isinstance(salt_bytes, int) or salt_bytes < params.MIN_SALT_BYTES:
            raise ValueError(f"salt_bytes must be >= {params.MIN_SALT_BYTES}.")
        salt = secrets.token_bytes(salt_bytes)
        x = params.compute_x(salt, password, username)
        v = params.compute_verifier(x)
        return username, salt, v

    def start_authentication(self) -> Tuple[str, int]:
        """
        Phase 1 of Handshake:
        Client selects random 256-bit ephemeral private scalar 'a' (RFC 5054 Section 2.5.1)
        and generates public key A = g^a mod N.
        Returns (username, A) to send to server.
        """
        if self._state != "INIT":
            raise RuntimeError("Authentication already started on this client instance.")

        while True:
            self.a = secrets.randbits(256) | (1 << 255)
            self.A = pow(params.g, self.a, params.N)
            if params.is_valid_public_key(self.A) and self.A != 1:
                break

        self._state = "CHALLENGE_STARTED"
        return self.username, self.A

    def process_challenge(self, salt: bytes, B: int) -> bytes:
        """
        Phase 2 of Handshake:
        Client receives (salt, B) from server.
        Calculates:
          u = H(PAD(A) | PAD(B))
          x = H(s | H(I | ':' | P))
          S_client = (B - k * g^x)^(a + u * x) mod N
          K_client = H(PAD(S_client))
          M1 = H(H(N) XOR H(g) | H(I) | s | PAD(A) | PAD(B) | K_client)
        Returns M1 proof to send to server.
        """
        if self._state != "CHALLENGE_STARTED":
            raise RuntimeError("start_authentication() must be called before process_challenge().")

        params.validate_salt(salt)
        if not params.is_valid_public_key(B):
            self._abort_handshake()
            raise ValueError("Security violation: Server ephemeral B is out of range (must satisfy 0 < B < N).")

        self.s = bytes(salt)
        self.B = B

        # Compute scrambling parameter u = H(PAD(A) | PAD(B))
        self.u = params.compute_u(self.A, self.B)
        if self.u == 0:
            self._abort_handshake()
            raise ValueError("Security violation: Scrambler parameter u is 0.")

        # Calculate private password exponent x
        x = params.compute_x(self.s, self.password, self.username)
        g_x = pow(params.g, x, params.N)

        # Base: (B - k * g^x) mod N
        base = (self.B - (params.k * g_x)) % params.N
        if base == 0:
            self._abort_handshake()
            raise ValueError("Security violation: Degenerate base (B - k*g^x == 0 mod N).")

        # Exponent: (a + u * x)
        exp = self.a + (self.u * x)

        # Shared Secret S_client
        self.S = pow(base, exp, params.N)
        if self.S <= 1:
            self._abort_handshake()
            raise ValueError("Security violation: Degenerate shared secret S.")

        # Session Key K = H(PAD(S)) and HKDF-derived AES-GCM-256 key
        self.K = params.sha256_hash(self.S)
        self._aes_key = params.derive_aes_key(self.K, self.s)

        # Evidence M1 proving password knowledge
        self.M1 = params.compute_m1(self.username, self.s, self.A, self.B, self.K)
        self._state = "PROOF_GENERATED"
        return self.M1

    def verify_server_evidence(self, M2: bytes) -> bool:
        """
        Phase 3 of Handshake:
        Mutual Authentication Verification.
        Verifies that server evidence M2 matches H(PAD(A) | M1 | K).
        Scrubs temporary secrets (a, S, password) immediately after verification.
        """
        if self._state != "PROOF_GENERATED":
            raise RuntimeError("process_challenge() must be called before verify_server_evidence().")

        if not isinstance(M2, (bytes, bytearray)) or len(M2) != 32:
            self._abort_handshake()
            raise PermissionError("Server evidence verification failed: malformed M2.")

        expected_m2 = params.compute_m2(self.A, self.M1, self.K)
        if secrets.compare_digest(bytes(M2), expected_m2):
            self.authenticated = True
            self._state = "AUTHENTICATED"
            self.cleanup_ephemeral_state()
            return True
        else:
            self._abort_handshake()
            raise PermissionError("Server evidence verification failed. Rogue server detected!")

    def cleanup_ephemeral_state(self) -> None:
        """Scrub sensitive temporary handshake secrets from memory after completion."""
        self.a = 0
        self.S = 0
        self.password = ""

    def _abort_handshake(self) -> None:
        """Scrub all secrets and transition to FAILED state on error."""
        self.authenticated = False
        self._state = "FAILED"
        self.a = 0
        self.S = 0
        self.K = b""
        self._aes_key = b""
        self.M1 = b""
        self.password = ""

    def logout(self) -> None:
        """Terminate client session and scrub all cryptographic key material."""
        self.authenticated = False
        self._state = "LOGGED_OUT"
        self.a = 0
        self.S = 0
        self.K = b""
        self._aes_key = b""
        self.M1 = b""
        self.password = ""
        self._used_nonces.clear()
        self._seen_peer_nonces.clear()

    def encrypt_session_message(self, plaintext: str, aad: Optional[bytes] = None) -> Dict[str, str]:
        """Encrypt message with HKDF-derived AES-GCM-256 key and a unique 96-bit nonce."""
        if not self.authenticated or not self._aes_key:
            raise RuntimeError("Cannot encrypt without an active authenticated session.")
        if not isinstance(plaintext, str):
            raise TypeError("Plaintext must be a string.")

        aesgcm = AESGCM(self._aes_key)
        # Ensure unique 96-bit nonce within the session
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
        """
        Decrypt message using HKDF-derived AES-GCM-256 key.
        Enforces 96-bit nonce length and rejects any reused/replayed nonce.
        """
        if not self.authenticated or not self._aes_key:
            raise RuntimeError("Cannot decrypt without an active authenticated session.")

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
