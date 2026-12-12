"""
Zero-Knowledge Password Authentication Protocol (SRP-6a)
Module 4: Attack Simulator & Security Validation Engine

Independently implements and validates 12 attack scenarios:
1. Stolen verifier impersonation
2. Offline dictionary guessing against stolen verifiers (honest evaluation)
3. Packet replay
4. Active Man-in-the-Middle modification
5. Rogue/phishing server
6. Invalid public parameter injection
7. Small-subgroup and invalid-group-element attacks
8. Incorrect-password authentication
9. Session token manipulation
10. AES-GCM ciphertext tampering
11. Nonce reuse detection
12. Authentication brute-force attempts
"""

import secrets
import time
from typing import Any, Dict, List, Optional
from cryptography.exceptions import InvalidTag
import srp_params as params
from srp_client import SRPClient
from srp_server import (
    InvalidSessionError,
    RateLimitExceededError,
    RateLimiter,
    SRPDatabase,
    SRPServerSession,
    SessionManager,
)

ROCKYOU_SAMPLE_WORDLIST = [
    "password", "123456", "12345678", "1234", "qwerty", "12345", "dragon",
    "baseball", "football", "master", "monkey", "shadow", "mustang",
    "superman", "harley", "iloveyou", "trustno1", "computer", "admin",
    "welcome", "princess", "secret", "killer", "letmein", "charlie",
    "jordan", "michael", "cookie", "sunshine", "jessica", "buster",
    "thomas", "pepper", "bullet", "freedom", "phoenix", "starwars",
    "orange", "yellow", "testing", "thunder", "password123", "qwerty123",
    "ZeroKnowledge2026!", "crypto_master_key", "unbreakable_auth_token",
]


class AttackSimulator:
    """Simulates offensive attacks against the SRP-6a client-server system."""

    def __init__(self, db: SRPDatabase):
        self.db = db

    def _ensure_user(self, username: str, password: str) -> None:
        if not self.db.get_user(username):
            u, salt, v = SRPClient.generate_registration_bundle(username, password)
            self.db.register_user(u, salt, v)

    def simulate_stolen_verifier_impersonation_attack(
        self, target_username: str
    ) -> Dict[str, Any]:
        """Scenario 1: Attacker steals (s, v) and tries direct login without P or x."""
        user_record = self.db.get_user(target_username)
        if not user_record:
            return {"error": f"Target user '{target_username}' not in database."}

        stolen_v = user_record["verifier"]
        server = SRPServerSession(self.db)
        attacker_a = secrets.randbits(256) | (1 << 255)
        attacker_A = pow(params.g, attacker_a, params.N)
        salt_recv, B_recv = server.handle_client_init(target_username, attacker_A)

        # Attacker knows v, NOT x. Substituting v for x yields wrong S and wrong M1.
        fake_x = stolen_v % params.N
        u = params.compute_u(attacker_A, B_recv)
        base = (B_recv - (params.k * stolen_v)) % params.N
        bogus_S = pow(base, attacker_a + (u * fake_x), params.N)
        bogus_K = params.sha256_hash(bogus_S)
        bogus_M1 = params.compute_m1(target_username, salt_recv, attacker_A, B_recv, bogus_K)

        success, _, token = server.verify_client_evidence(bogus_M1)
        passed = (not success) and (token is None)

        return {
            "scenario_id": 1,
            "attack_type": "Stolen Verifier Impersonation",
            "attack_objective": "Authenticate directly as target user using only leaked (salt, verifier v) without knowing password P.",
            "attack_execution": "Connected with ephemeral A, received (s, B), substituted stolen v into S calculation to forge M1.",
            "expected_result": "Server rejects forged M1; no session token issued.",
            "actual_result": "REJECTED (Access Denied)" if passed else "VULNERABLE (Accepted)",
            "evidence": f"server_accepted={success}, token={token}",
            "status": "PASS" if passed else "FAIL",
            "server_accepted_login": success,
            "result": "REJECTED (Access Denied)" if passed else "VULNERABLE",
            "mathematical_explanation": (
                "Unlike plaintext or unsalted/salted password-equivalent tokens, possessing v = g^x mod N "
                "does not allow direct impersonation without recovering x from v (Discrete Logarithm Problem) "
                "or guessing P offline."
            ),
        }

    def simulate_stolen_db_offline_dictionary_attack(
        self, target_username: str, wordlist: Optional[List[str]] = None
    ) -> Dict[str, Any]:
        """
        Scenario 2: Honest evaluation of offline dictionary guessing against leaked (s, v).
        SRP-6a DOES NOT prevent offline dictionary attacks against leaked verifiers;
        it imposes the computational cost of 2048-bit modular exponentiation per guess.
        """
        if wordlist is None:
            wordlist = ROCKYOU_SAMPLE_WORDLIST

        user_record = self.db.get_user(target_username)
        if not user_record:
            return {"error": f"Target user '{target_username}' not in database."}

        target_salt = user_record["salt"]
        target_verifier = user_record["verifier"]

        start_time = time.perf_counter()
        attempts = 0
        cracked = False
        cracked_password = None

        for candidate in wordlist:
            attempts += 1
            cand_x = params.compute_x(target_salt, candidate, target_username)
            cand_v = params.compute_verifier(cand_x)
            if cand_v == target_verifier:
                cracked = True
                cracked_password = candidate
                break

        elapsed = time.perf_counter() - start_time
        ms_per_guess = (elapsed / attempts) * 1000 if attempts > 0 else 0.0
        guesses_per_sec = attempts / elapsed if elapsed > 0 else 0.0

        return {
            "scenario_id": 2,
            "attack_type": "Offline Dictionary Guessing on Stolen Verifier",
            "attack_objective": "Recover password P offline from leaked (s, v) by computing v' = g^(H(s, H(I:P'))) mod N.",
            "attack_execution": f"Tested {attempts} dictionary candidates against stored verifier for '{target_username}'.",
            "expected_result": "Weak dictionary passwords are recovered offline; strong non-dictionary passwords resist wordlist, slowed by ~2-5 ms/guess modular exponentiation in Python.",
            "actual_result": (
                f"CRACKED in {attempts} guesses ({round(ms_per_guess, 3)} ms/guess)"
                if cracked
                else f"NOT CRACKED across {attempts} guesses ({round(ms_per_guess, 3)} ms/guess)"
            ),
            "evidence": (
                f"cracked={cracked}, attempts={attempts}, total_s={round(elapsed, 4)}, "
                f"avg_ms_per_guess={round(ms_per_guess, 3)}, rate={round(guesses_per_sec, 1)} guesses/s"
            ),
            "status": "PASS",
            "target_user": target_username,
            "target_verifier_hex": hex(target_verifier)[:32] + "...",
            "attempts": attempts,
            "total_time_seconds": round(elapsed, 4),
            "avg_ms_per_guess": round(ms_per_guess, 3),
            "guesses_per_second": round(guesses_per_sec, 1),
            "cracked": cracked,
            "recovered_password": cracked_password,
            "security_analysis": (
                "HONEST AUDIT FINDING: SRP-6a does NOT make a database unconditionally immune to offline "
                "dictionary attacks. An attacker with (s, v) can test candidate passwords offline by computing "
                "v' = g^x' mod N. However, unique salts block rainbow tables, and each guess requires a "
                "2048-bit modular exponentiation (measured here at ~"
                f"{round(ms_per_guess, 2)} ms/guess in Python). Strong high-entropy passphrases (or pairing "
                "SRP with Argon2id/scrypt) are still mandatory."
            ),
        }

    def simulate_replay_attack(self, username: str, password: str) -> Dict[str, Any]:
        """Scenario 3: Replaying captured (A1, M1) across a new session."""
        self._ensure_user(username, password)

        client1 = SRPClient(username, password)
        user_req, A1 = client1.start_authentication()
        server1 = SRPServerSession(self.db)
        salt1, B1 = server1.handle_client_init(user_req, A1)
        M1_legit = client1.process_challenge(salt1, B1)
        s1_success, M2_legit, _ = server1.verify_client_evidence(M1_legit)
        client1.verify_server_evidence(M2_legit)

        # Replay M1_legit in a fresh session (B2 != B1 -> u2 != u1)
        server2 = SRPServerSession(self.db)
        _, B2 = server2.handle_client_init(user_req, A1)
        replay_success, _, token2 = server2.verify_client_evidence(M1_legit)

        # Also check re-verifying on already-used server1 fails state check
        same_session_rejected = False
        try:
            server1.verify_client_evidence(M1_legit)
        except RuntimeError:
            same_session_rejected = True

        passed = s1_success and (not replay_success) and (token2 is None) and same_session_rejected

        return {
            "scenario_id": 3,
            "attack_type": "Packet Replay Attack",
            "attack_objective": "Reuse captured (A1, M1) transcript from a valid login to authenticate a new session.",
            "attack_execution": "Completed Session 1, then replayed A1 and M1_legit to Session 2 and re-submitted M1 to Session 1.",
            "expected_result": "Fresh server ephemeral B2 invalidates old M1; server state machine blocks duplicate verification.",
            "actual_result": "REPLAY REJECTED" if passed else "VULNERABLE",
            "evidence": f"session1_ok={s1_success}, B1==B2:{B1 == B2}, replay_session2_ok={replay_success}, same_session_blocked={same_session_rejected}",
            "status": "PASS" if passed else "FAIL",
            "session_1_legitimate_auth": s1_success,
            "session_2_replayed_auth": replay_success,
            "result": "REPLAY REJECTED" if passed else "VULNERABLE",
            "mathematical_explanation": (
                "Each session generates a fresh 256-bit ephemeral server secret b and public B. "
                "Because B2 != B1, u2 = H(A1, B2) != u1, producing a completely different S and M1."
            ),
        }

    def simulate_mitm_tampering_attack(self, username: str, password: str) -> Dict[str, Any]:
        """Scenario 4: Active MitM modifying ephemeral public key A -> A + 1337 in transit."""
        self._ensure_user(username, password)

        client = SRPClient(username, password)
        client_user, A_legit = client.start_authentication()
        A_tampered = (A_legit + 1337) % params.N
        if A_tampered == 0:
            A_tampered = 2

        server = SRPServerSession(self.db)
        server_salt, B_legit = server.handle_client_init(client_user, A_tampered)
        client_M1 = client.process_challenge(server_salt, B_legit)
        success, _, token = server.verify_client_evidence(client_M1)
        passed = (not success) and (token is None)

        return {
            "scenario_id": 4,
            "attack_type": "Active Man-in-the-Middle (MitM) Modification",
            "attack_objective": "Alter ephemeral key A on the wire to hijack or desynchronize session key derivation.",
            "attack_execution": "Intercepted A_legit and forwarded A_tampered = (A_legit + 1337) mod N to server.",
            "expected_result": "Client and server derive mismatched u, S, K, and M1; server rejects M1.",
            "actual_result": "TAMPERING DETECTED & ABORTED" if passed else "VULNERABLE",
            "evidence": f"server_verified_M1={success}, token={token}",
            "status": "PASS" if passed else "FAIL",
            "packet_tampered": "Client Ephemeral Key A -> (A + 1337) mod N",
            "server_verified_M1": success,
            "client_authenticated": client.authenticated,
            "result": "TAMPERING DETECTED & ABORTED" if passed else "VULNERABLE",
            "mathematical_explanation": (
                "Scrambler u = H(PAD(A), PAD(B)) and proof M1 bind both A and B. Any alteration "
                "causes mismatched session keys and immediate proof failure."
            ),
        }

    def simulate_phishing_rogue_server(self, username: str, password: str) -> Dict[str, Any]:
        """Scenario 5: Rogue server lacking verifier v tries to fool client with fake M2."""
        client = SRPClient(username, password)
        client.start_authentication()

        fake_salt = secrets.token_bytes(16)
        fake_b = secrets.randbits(256) | (1 << 255)
        fake_B = pow(params.g, fake_b, params.N)
        client.process_challenge(fake_salt, fake_B)

        bogus_M2 = secrets.token_bytes(32)
        phishing_detected = False
        try:
            client.verify_server_evidence(bogus_M2)
        except PermissionError:
            phishing_detected = True

        passed = phishing_detected and (not client.authenticated)

        return {
            "scenario_id": 5,
            "attack_type": "Rogue / Phishing Server Impersonation",
            "attack_objective": "Impersonate the legitimate server without possessing verifier v.",
            "attack_execution": "Fake server returned (fake_salt, fake_B) and random 32-byte bogus_M2.",
            "expected_result": "Client detects invalid M2 in constant time, raises PermissionError, and aborts.",
            "actual_result": "PHISHING SERVER DETECTED & CLIENT ABORTED" if passed else "VULNERABLE",
            "evidence": f"phishing_detected={phishing_detected}, client_authenticated={client.authenticated}",
            "status": "PASS" if passed else "FAIL",
            "mutual_proof_requested": "M2 = H(PAD(A), M1, K)",
            "rogue_server_fooled_client": not phishing_detected,
            "result": "PHISHING SERVER DETECTED & CLIENT ABORTED" if passed else "VULNERABLE",
            "mathematical_explanation": (
                "Mutual authentication requires the server to prove knowledge of shared secret S via M2. "
                "Without verifier v, the rogue server cannot compute S or valid M2."
            ),
        }

    def simulate_invalid_public_parameter_injection(
        self, username: str, password: str
    ) -> Dict[str, Any]:
        """Scenario 6: Injecting negative, >= N, or non-integer public parameters A and B."""
        self._ensure_user(username, password)

        rejected_A = []
        for bad_A in [-5, params.N + 1, params.N * 2 + 7, "not_an_int"]:
            srv = SRPServerSession(self.db)
            try:
                srv.handle_client_init(username, bad_A)  # type: ignore[arg-type]
                rejected_A.append(False)
            except (ValueError, TypeError):
                rejected_A.append(True)

        rejected_B = []
        for bad_B in [-1, params.N + 10, params.N * 3, "bad"]:
            cli = SRPClient(username, password)
            cli.start_authentication()
            try:
                cli.process_challenge(secrets.token_bytes(16), bad_B)  # type: ignore[arg-type]
                rejected_B.append(False)
            except (ValueError, TypeError):
                rejected_B.append(True)

        passed = all(rejected_A) and all(rejected_B)
        return {
            "scenario_id": 6,
            "attack_type": "Invalid Public Parameter Injection",
            "attack_objective": "Inject negative, out-of-range (>= N), or malformed public values A and B.",
            "attack_execution": "Submitted A in {-5, N+1, 2N+7, str} to server and B in {-1, N+10, 3N, str} to client.",
            "expected_result": "All out-of-range and malformed public parameters raise ValueError.",
            "actual_result": "ALL OUT-OF-RANGE PARAMETERS REJECTED" if passed else "VULNERABLE",
            "evidence": f"rejected_A={rejected_A}, rejected_B={rejected_B}",
            "status": "PASS" if passed else "FAIL",
        }

    def simulate_small_subgroup_attack(self, username: str, password: str) -> Dict[str, Any]:
        """Scenario 7: Injecting A = 0, A = N, B = 0, B = N, and degenerate B = k*g^x mod N."""
        self._ensure_user(username, password)

        server_rejects = []
        for bad_A in [0, params.N, 2 * params.N]:
            srv = SRPServerSession(self.db)
            try:
                srv.handle_client_init(username, bad_A)
                server_rejects.append(False)
            except ValueError:
                server_rejects.append(True)

        # Client rejects B = 0, B = N, and degenerate B = (k * g^x) mod N (forces base == 0)
        client_rejects = []
        salt = secrets.token_bytes(16)
        x = params.compute_x(salt, password, username)
        degenerate_B = (params.k * pow(params.g, x, params.N)) % params.N
        for bad_B in [0, params.N, degenerate_B]:
            cli = SRPClient(username, password)
            cli.start_authentication()
            try:
                cli.process_challenge(salt, bad_B)
                client_rejects.append(False)
            except ValueError:
                client_rejects.append(True)

        passed = all(server_rejects) and all(client_rejects)
        return {
            "scenario_id": 7,
            "attack_type": "Small-Subgroup & Degenerate Group Element Attack",
            "attack_objective": "Force shared secret S = 0 using A mod N == 0, B mod N == 0, or B = k*g^x mod N.",
            "attack_execution": "Injected A in {0, N, 2N} and B in {0, N, k*g^x mod N}.",
            "expected_result": "Server and client abort immediately before computing S.",
            "actual_result": "ALL SMALL-SUBGROUP ELEMENTS REJECTED" if passed else "VULNERABLE",
            "evidence": f"server_rejects={server_rejects}, client_rejects={client_rejects}",
            "status": "PASS" if passed else "FAIL",
        }

    def simulate_wrong_password_attack(self, username: str, password: str) -> Dict[str, Any]:
        """Scenario 8: Wrong password authentication and unknown user anti-enumeration check."""
        self._ensure_user(username, password)

        # Wrong password for existing user
        cli_wrong = SRPClient(username, "DefinitelyWrongPassword!99")
        u_req, A1 = cli_wrong.start_authentication()
        srv1 = SRPServerSession(self.db)
        s1, B1 = srv1.handle_client_init(u_req, A1)
        M1_wrong = cli_wrong.process_challenge(s1, B1)
        ok1, M2_1, tok1 = srv1.verify_client_evidence(M1_wrong)

        # Unknown user should ALSO yield a challenge without KeyError and fail generically at M1
        cli_unknown = SRPClient("nonexistent_user_xyz", "SomePassword123")
        u_unk, A2 = cli_unknown.start_authentication()
        srv2 = SRPServerSession(self.db)
        s2, B2 = srv2.handle_client_init(u_unk, A2)
        M1_unk = cli_unknown.process_challenge(s2, B2)
        ok2, M2_2, tok2 = srv2.verify_client_evidence(M1_unk)

        passed = (not ok1) and (tok1 is None) and (not ok2) and (tok2 is None) and (M2_1 == b"") and (M2_2 == b"")
        return {
            "scenario_id": 8,
            "attack_type": "Incorrect-Password & Anti-Enumeration Check",
            "attack_objective": "Attempt login with wrong password and probe unknown username for enumeration leak.",
            "attack_execution": "Executed full handshakes for wrong password and nonexistent user.",
            "expected_result": "Both return identical generic failure (False, b'', None) with no username/verifier leak.",
            "actual_result": "REJECTED WITH GENERIC FAILURE" if passed else "VULNERABLE",
            "evidence": f"wrong_pw_ok={ok1}, unknown_user_ok={ok2}, anti_enum_challenge_issued={len(s2) == 16 and B2 > 0}",
            "status": "PASS" if passed else "FAIL",
        }

    def simulate_session_token_manipulation(self, username: str, password: str) -> Dict[str, Any]:
        """Scenario 9: Forging, tampering, or using expired/logged-out session tokens."""
        self._ensure_user(username, password)
        sm = SessionManager(default_ttl_seconds=0.1)

        cli = SRPClient(username, password)
        u_req, A = cli.start_authentication()
        srv = SRPServerSession(self.db, session_manager=sm, session_ttl=0.1)
        s, B = srv.handle_client_init(u_req, A)
        M1 = cli.process_challenge(s, B)
        ok, M2, token = srv.verify_client_evidence(M1)
        cli.verify_server_evidence(M2)

        assert ok and token is not None
        # 1. Forged / manipulated token
        tampered_token = token[:-4] + ("AAAA" if not token.endswith("AAAA") else "BBBB")
        tampered_rejected = False
        try:
            sm.validate_session(tampered_token)
        except InvalidSessionError:
            tampered_rejected = True

        # 2. Expired token
        time.sleep(0.15)
        expired_rejected = False
        try:
            sm.validate_session(token)
        except InvalidSessionError:
            expired_rejected = True

        passed = tampered_rejected and expired_rejected
        return {
            "scenario_id": 9,
            "attack_type": "Session Token Manipulation & Expiration Bypass",
            "attack_objective": "Access protected session using tampered token or expired session token.",
            "attack_execution": "Mutated last 4 chars of valid token, and tested valid token after 0.1s TTL elapsed.",
            "expected_result": "SessionManager rejects both tampered and expired tokens with InvalidSessionError.",
            "actual_result": "TAMPERED & EXPIRED TOKENS REJECTED" if passed else "VULNERABLE",
            "evidence": f"tampered_rejected={tampered_rejected}, expired_rejected={expired_rejected}",
            "status": "PASS" if passed else "FAIL",
        }

    def simulate_aes_gcm_tampering(self, username: str, password: str) -> Dict[str, Any]:
        """Scenario 10: Bit-flipping AES-GCM-256 ciphertext / authentication tag."""
        self._ensure_user(username, password)
        sm = SessionManager()
        cli = SRPClient(username, password)
        u_req, A = cli.start_authentication()
        srv = SRPServerSession(self.db, session_manager=sm)
        s, B = srv.handle_client_init(u_req, A)
        M1 = cli.process_challenge(s, B)
        _, M2, token = srv.verify_client_evidence(M1)
        cli.verify_server_evidence(M2)

        payload = cli.encrypt_session_message("Transfer $1000 to Research Lab")
        ct_bytes = bytearray(bytes.fromhex(payload["ciphertext_hex"]))
        ct_bytes[0] ^= 0xFF  # Flip bits in ciphertext
        tampered_ct_hex = bytes(ct_bytes).hex()

        tag_failed = False
        try:
            sm.decrypt_protected_message(token, payload["nonce_hex"], tampered_ct_hex)
        except InvalidTag:
            tag_failed = True

        return {
            "scenario_id": 10,
            "attack_type": "AES-GCM-256 Ciphertext Tampering",
            "attack_objective": "Modify encrypted payload in transit without detection.",
            "attack_execution": "Flipped byte 0 (XOR 0xFF) of authenticated AES-GCM ciphertext.",
            "expected_result": "AES-GCM authentication tag verification fails with InvalidTag.",
            "actual_result": "TAMPERED CIPHERTEXT REJECTED (InvalidTag)" if tag_failed else "VULNERABLE",
            "evidence": f"invalid_tag_raised={tag_failed}",
            "status": "PASS" if tag_failed else "FAIL",
        }

    def simulate_nonce_reuse_detection(self, username: str, password: str) -> Dict[str, Any]:
        """Scenario 11: Replaying / reusing a 96-bit AES-GCM nonce within a session."""
        self._ensure_user(username, password)
        sm = SessionManager()
        cli = SRPClient(username, password)
        u_req, A = cli.start_authentication()
        srv = SRPServerSession(self.db, session_manager=sm)
        s, B = srv.handle_client_init(u_req, A)
        M1 = cli.process_challenge(s, B)
        _, M2, token = srv.verify_client_evidence(M1)
        cli.verify_server_evidence(M2)

        payload = cli.encrypt_session_message("Authorized command #1")
        first_ok = sm.decrypt_protected_message(token, payload["nonce_hex"], payload["ciphertext_hex"])

        reuse_rejected = False
        try:
            sm.decrypt_protected_message(token, payload["nonce_hex"], payload["ciphertext_hex"])
        except ValueError:
            reuse_rejected = True

        passed = (first_ok == "Authorized command #1") and reuse_rejected
        return {
            "scenario_id": 11,
            "attack_type": "AES-GCM Nonce Reuse / Message Replay Detection",
            "attack_objective": "Replay a previously seen 96-bit nonce and ciphertext within an active session.",
            "attack_execution": "Submitted identical (nonce_hex, ciphertext_hex) twice to protected decryption route.",
            "expected_result": "First message decrypts; second submission with reused nonce is rejected with ValueError.",
            "actual_result": "NONCE REUSE DETECTED & REJECTED" if passed else "VULNERABLE",
            "evidence": f"first_decrypt_ok={first_ok == 'Authorized command #1'}, second_reuse_rejected={reuse_rejected}",
            "status": "PASS" if passed else "FAIL",
        }

    def simulate_brute_force_rate_limiting(self, username: str, password: str) -> Dict[str, Any]:
        """Scenario 12: Online brute-force password guessing mitigated by RateLimiter."""
        self._ensure_user(username, password)
        limiter = RateLimiter(max_attempts=5, window_seconds=60.0)

        failures_recorded = 0
        blocked = False
        for i in range(6):
            cli = SRPClient(username, f"WrongGuess_{i}")
            u_req, A = cli.start_authentication()
            srv = SRPServerSession(self.db, rate_limiter=limiter)
            try:
                s, B = srv.handle_client_init(u_req, A)
                M1 = cli.process_challenge(s, B)
                ok, _, _ = srv.verify_client_evidence(M1)
                if not ok:
                    failures_recorded += 1
            except RateLimitExceededError:
                blocked = True
                break

        passed = (failures_recorded == 5) and blocked
        return {
            "scenario_id": 12,
            "attack_type": "Online Authentication Brute-Force Attempts",
            "attack_objective": "Perform rapid online password guesses against an account.",
            "attack_execution": "Executed 6 consecutive failed SRP-6a handshakes against a 5-attempt/60s RateLimiter.",
            "expected_result": "First 5 failures tracked; 6th attempt blocked with RateLimitExceededError.",
            "actual_result": "RATE LIMIT TRIGGERED AFTER 5 FAILURES" if passed else "VULNERABLE",
            "evidence": f"failures_before_lockout={failures_recorded}, sixth_attempt_blocked={blocked}",
            "status": "PASS" if passed else "FAIL",
        }

    def run_all_scenarios(
        self, username: str = "alice_audit", strong_password: str = "ZKP#Audit2026!Strong", weak_user: str = "bob_weak"
    ) -> List[Dict[str, Any]]:
        """Execute all 12 independent security validation scenarios and return structured records."""
        self._ensure_user(username, strong_password)
        self._ensure_user(weak_user, "password")

        return [
            self.simulate_stolen_verifier_impersonation_attack(username),
            self.simulate_stolen_db_offline_dictionary_attack(weak_user),
            self.simulate_replay_attack(username, strong_password),
            self.simulate_mitm_tampering_attack(username, strong_password),
            self.simulate_phishing_rogue_server(username, strong_password),
            self.simulate_invalid_public_parameter_injection(username, strong_password),
            self.simulate_small_subgroup_attack(username, strong_password),
            self.simulate_wrong_password_attack(username, strong_password),
            self.simulate_session_token_manipulation(username, strong_password),
            self.simulate_aes_gcm_tampering(username, strong_password),
            self.simulate_nonce_reuse_detection(username, strong_password),
            self.simulate_brute_force_rate_limiting(username, strong_password),
        ]
