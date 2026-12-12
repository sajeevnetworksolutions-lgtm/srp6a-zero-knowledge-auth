"""
Zero-Knowledge Password Authentication Protocol (SRP-6a)
Module 1: Safe Prime Parameters and Cryptographic Helpers (RFC 5054 / RFC 2945 / SHA-256)
"""

import hashlib
import re
from typing import Callable, Optional
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

# RFC 5054 Appendix A.3: 2048-bit Safe Prime Modulus (N = 2q + 1)
# Group Generator g = 2
RFC_5054_2048_HEX = (
    "AC6BDB41324A9A9BF166DE5E1389582FAF72B6651987EE07FC319294"
    "3DB56050A37329CBB4A099ED8193E0757767A13DD52312AB4B03310D"
    "CD7F48A9DA04FD50E8083969EDB767B0CF6095179A163AB3661A05FB"
    "D5FAAAE82918A9962F0B93B855F97993EC975EEAA80D740ADBF4FF74"
    "7359D041D5C33EA71D281E446B14773BCA97B43A23FB801676BD207A"
    "436C6481F1D2B9078717461A5B9D32E688F87748544523B524B0D57D"
    "5EA77A2775D2ECFA032CFBDBF52FB3786160279004E57AE6AF874E73"
    "03CE53299CCC041C7BC308D82A5698F3A8D0C38271AE35F8E9DBFBB6"
    "94B5C803D89F7AE435DE236D525F54759B65E372FCD68EF20FA7111F"
    "9E4AFF73"
)

# 2048-bit BigInt Safe Prime Modulus
N = int(RFC_5054_2048_HEX, 16)

# Primitive Generator
g = 2

# Number of bytes in modulus N (2048 bits = 256 bytes)
N_LEN = (N.bit_length() + 7) // 8

# Minimum acceptable salt length in bytes (128 bits)
MIN_SALT_BYTES = 16

# Username validation pattern (disallows ':' delimiter and control characters)
USERNAME_PATTERN = re.compile(r"^[A-Za-z0-9_.\-@]{1,64}$")


class SRPGroup:
    """Parameterized SRP-6a finite-field group and hash configuration (for RFC vector verification)."""

    def __init__(self, modulus: int, generator: int, hash_factory: Callable = hashlib.sha256):
        if not isinstance(modulus, int) or modulus <= 2:
            raise ValueError("Group modulus N must be an integer > 2.")
        if not isinstance(generator, int) or generator < 2 or generator >= modulus:
            raise ValueError("Group generator g must satisfy 2 <= g < N.")
        self.N = modulus
        self.g = generator
        self.N_LEN = (modulus.bit_length() + 7) // 8
        self.hash_factory = hash_factory
        self.k = self.compute_k()

    def int_to_bytes(self, val: int, length: Optional[int] = None) -> bytes:
        target_len = self.N_LEN if length is None else length
        if not isinstance(val, int) or val < 0:
            raise ValueError("Integer value must be non-negative.")
        if val.bit_length() > target_len * 8:
            raise ValueError(f"Integer exceeds target byte length ({target_len} bytes).")
        return val.to_bytes(target_len, byteorder="big")

    def bytes_to_int(self, data: bytes) -> int:
        if not isinstance(data, (bytes, bytearray)):
            raise TypeError("Data must be bytes.")
        return int.from_bytes(data, byteorder="big")

    def hash_bytes(self, *args) -> bytes:
        hasher = self.hash_factory()
        for arg in args:
            if isinstance(arg, int):
                hasher.update(self.int_to_bytes(arg))
            elif isinstance(arg, str):
                hasher.update(arg.encode("utf-8"))
            elif isinstance(arg, (bytes, bytearray)):
                hasher.update(arg)
            else:
                raise TypeError(f"Unsupported data type for hashing: {type(arg)}")
        return hasher.digest()

    def hash_int(self, *args) -> int:
        return self.bytes_to_int(self.hash_bytes(*args))

    def compute_k(self) -> int:
        """RFC 5054 Section 2.5: k = H(N | PAD(g))."""
        return self.hash_int(self.N, self.g)

    def compute_x(self, salt: bytes, password: str, username: Optional[str] = None) -> int:
        """RFC 5054 Section 2.6: x = H(s | H(I | ':' | P))."""
        validate_salt(salt)
        validate_password(password)
        if username is not None:
            validate_username(username)
            inner = self.hash_bytes(f"{username}:{password}")
            return self.hash_int(salt, inner)
        return self.hash_int(salt, password)

    def compute_verifier(self, x: int) -> int:
        if not isinstance(x, int) or x <= 0:
            raise ValueError("Private exponent x must be a positive integer.")
        v = pow(self.g, x, self.N)
        if not self.is_valid_public_key(v) or v == 1:
            raise ValueError("Degenerate verifier generated.")
        return v

    def is_valid_public_key(self, val: int) -> bool:
        """Validate 0 < val < N and val mod N != 0 (RFC 5054 safety requirement)."""
        return isinstance(val, int) and not isinstance(val, bool) and (0 < val < self.N) and (val % self.N != 0)

    def compute_u(self, A: int, B: int) -> int:
        if not self.is_valid_public_key(A) or not self.is_valid_public_key(B):
            raise ValueError("Public keys A and B must satisfy 0 < key < N.")
        return self.hash_int(A, B)


def validate_username(username: str) -> None:
    """Validate username format to prevent delimiter injection and malformed identities."""
    if not isinstance(username, str) or not USERNAME_PATTERN.match(username):
        raise ValueError(
            "Invalid username: must be 1-64 characters using only letters, digits, '_', '.', '-', or '@'."
        )


def validate_password(password: str) -> None:
    """Validate password is a non-empty string without null bytes."""
    if not isinstance(password, str) or len(password) == 0 or "\x00" in password:
        raise ValueError("Invalid password: must be a non-empty string without null bytes.")


def validate_salt(salt: bytes) -> None:
    """Validate salt is bytes with at least 128 bits (16 bytes) of length."""
    if not isinstance(salt, (bytes, bytearray)) or len(salt) < MIN_SALT_BYTES:
        raise ValueError(f"Invalid salt: must be at least {MIN_SALT_BYTES} bytes.")


def is_valid_public_key(val: int, modulus: int = N) -> bool:
    """Validate ephemeral public value satisfies 0 < val < N and val mod N != 0."""
    return isinstance(val, int) and not isinstance(val, bool) and (0 < val < modulus) and (val % modulus != 0)


def int_to_bytes(val: int, length: int = N_LEN) -> bytes:
    """Convert an integer to a big-endian fixed-length byte string (RFC 5054 PAD)."""
    if not isinstance(val, int) or isinstance(val, bool) or val < 0:
        raise ValueError("Integer value must be a non-negative integer.")
    if val.bit_length() > length * 8:
        raise ValueError(f"Integer exceeds modulus byte length ({length} bytes).")
    return val.to_bytes(length, byteorder="big")


def bytes_to_int(data: bytes) -> int:
    """Convert big-endian byte sequence to integer."""
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError("Input must be bytes.")
    return int.from_bytes(data, byteorder="big")


def sha256_hash(*args) -> bytes:
    """
    Compute cryptographic SHA-256 hash of concatenated inputs.
    Integers are padded to N_LEN (256 bytes) per RFC 5054 PAD().
    """
    hasher = hashlib.sha256()
    for arg in args:
        if isinstance(arg, int) and not isinstance(arg, bool):
            hasher.update(int_to_bytes(arg))
        elif isinstance(arg, str):
            hasher.update(arg.encode("utf-8"))
        elif isinstance(arg, (bytes, bytearray)):
            hasher.update(arg)
        else:
            raise TypeError(f"Unsupported data type for hashing: {type(arg)}")
    return hasher.digest()


def sha256_int(*args) -> int:
    """Compute SHA-256 hash and return as integer."""
    return bytes_to_int(sha256_hash(*args))


# RFC 5054 SRP-6a Multiplier Parameter k = H(N | PAD(g))
k = sha256_int(N, g)

# Group parameter domain tag H(PAD(N)) XOR H(PAD(g)) for RFC 2945 M1 evidence
_H_N_XOR_H_G = bytes(a ^ b for a, b in zip(sha256_hash(N), sha256_hash(g)))


def compute_x(salt: bytes, password: str, username: Optional[str] = None) -> int:
    """
    Derive the private exponent x from salt and password:
    RFC 5054 Section 2.6: x = H(s | H(I | ':' | P)) when username is provided.
    """
    validate_salt(salt)
    validate_password(password)
    if username is not None:
        validate_username(username)
        inner = hashlib.sha256(f"{username}:{password}".encode("utf-8")).digest()
        x_bytes = hashlib.sha256(bytes(salt) + inner).digest()
    else:
        x_bytes = hashlib.sha256(bytes(salt) + password.encode("utf-8")).digest()
    return bytes_to_int(x_bytes)


def compute_verifier(x: int) -> int:
    """Compute the mathematical verifier v = g^x mod N."""
    if not isinstance(x, int) or isinstance(x, bool) or x <= 0:
        raise ValueError("Private exponent x must be a positive integer.")
    v = pow(g, x, N)
    if not is_valid_public_key(v) or v == 1:
        raise ValueError("Degenerate verifier generated.")
    return v


def compute_u(A: int, B: int) -> int:
    """
    Compute random scrambling parameter u = H(PAD(A) | PAD(B)).
    Rejects out-of-range or zero public values.
    """
    if not is_valid_public_key(A) or not is_valid_public_key(B):
        raise ValueError("Public keys A and B must satisfy 0 < key < N and key mod N != 0.")
    return sha256_int(A, B)


def compute_m1(username: str, salt: bytes, A: int, B: int, K: bytes) -> bytes:
    """
    Client Evidence M1 = H(H(N) XOR H(g) | H(I) | s | PAD(A) | PAD(B) | K)
    Follows RFC 2945 construction with fixed-width hashes to bind group parameters
    and identity unambiguously.
    """
    validate_username(username)
    validate_salt(salt)
    if not is_valid_public_key(A) or not is_valid_public_key(B):
        raise ValueError("Public keys A and B must satisfy 0 < key < N.")
    if not isinstance(K, (bytes, bytearray)) or len(K) != 32:
        raise ValueError("Session key K must be 32 bytes.")
    h_identity = sha256_hash(username)
    return sha256_hash(_H_N_XOR_H_G, h_identity, salt, A, B, K)


def compute_m2(A: int, M1: bytes, K: bytes) -> bytes:
    """
    Server Evidence M2 = H(PAD(A) | M1 | K)
    Proves to the client that the server possesses the correct verifier v.
    """
    if not is_valid_public_key(A):
        raise ValueError("Public key A must satisfy 0 < A < N.")
    if not isinstance(M1, (bytes, bytearray)) or len(M1) != 32:
        raise ValueError("Evidence M1 must be 32 bytes.")
    if not isinstance(K, (bytes, bytearray)) or len(K) != 32:
        raise ValueError("Session key K must be 32 bytes.")
    return sha256_hash(A, M1, K)


def derive_aes_key(session_key_k: bytes, salt: bytes, info: bytes = b"srp6a-aes-gcm-256") -> bytes:
    """
    Derive a domain-separated 256-bit AES-GCM encryption key from SRP session key K
    using HKDF-SHA256 (RFC 5869).
    """
    if not isinstance(session_key_k, (bytes, bytearray)) or len(session_key_k) != 32:
        raise ValueError("SRP session key K must be 32 bytes.")
    validate_salt(salt)
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=bytes(salt),
        info=info,
    )
    return hkdf.derive(bytes(session_key_k))
