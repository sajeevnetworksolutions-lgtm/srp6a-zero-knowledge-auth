"""
Comprehensive Automated Test Suite for SRP-6a Authentication System
Covers cryptographic vectors, RFC 5054 group verification, protocol state machine,
database integrity, session lifecycle, rate limiting, AEAD security, concurrency,
attack simulations, and Streamlit application integration.
"""

import concurrent.futures
import hashlib
import os
import random
import tempfile
import time
import unittest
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
from attack_simulator import AttackSimulator
from benchmark import AuthBenchmark


class TestSRP6aComprehensive(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp_dir = tempfile.TemporaryDirectory()
        cls.db_path = os.path.join(cls.tmp_dir.name, "test_srp.db")
        cls.db = SRPDatabase(cls.db_path)

    @classmethod
    def tearDownClass(cls):
        cls.db.close()
        cls.tmp_dir.cleanup()

    def setUp(self):
        self.db.clear_database()
        self.username = "alice_crypto"
        self.password = "SuperSecretZeroKnowledge2026!"

    def _complete_handshake(self, username=None, password=None, sm=None, rl=None, ttl=1800.0):
        u_name = username or self.username
        pw = password or self.password
        client = SRPClient(u_name, pw)
        u_req, A = client.start_authentication()
        server = SRPServerSession(self.db, rate_limiter=rl, session_manager=sm, session_ttl=ttl)
        salt, B = server.handle_client_init(u_req, A)
        M1 = client.process_challenge(salt, B)
        s_client = client.S
        s_server = server.S
        k_client = client.K
        k_server = server.K
        ok, M2, token = server.verify_client_evidence(M1)
        if not ok:
            return client, server, False, None, s_client, s_server, k_client, k_server
        client.verify_server_evidence(M2)
        return client, server, True, token, s_client, s_server, k_client, k_server

    # 1. RFC 5054 Safe Prime & Appendix B Official Test Vector Validation
    def test_rfc5054_2048bit_safe_prime_and_appendix_b_vector(self):
        # Verify N is 2048-bit and N = 2q + 1 where N and q pass Miller-Rabin
        def is_probable_prime(n, rounds=16):
            if n < 2:
                return False
            for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29):
                if n % p == 0:
                    return n == p
            r, d = 0, n - 1
            while d % 2 == 0:
                r += 1
                d //= 2
            rng = random.Random(2026)
            for _ in range(rounds):
                a = rng.randrange(2, n - 1)
                x = pow(a, d, n)
                if x == 1 or x == n - 1:
                    continue
                for _ in range(r - 1):
                    x = pow(x, 2, n)
                    if x == n - 1:
                        break
                else:
                    return False
            return True

        q = (params.N - 1) // 2
        self.assertEqual(params.N.bit_length(), 2048)
        self.assertTrue(is_probable_prime(params.N))
        self.assertTrue(is_probable_prime(q))
        self.assertNotEqual(pow(params.g, 2, params.N), 1)
        self.assertEqual(pow(params.g, q, params.N), params.N - 1)

        # Official RFC 5054 Appendix B Test Vector (1024-bit group + SHA-1)
        n_1024_hex = (
            "EEAF0AB9ADB38DD69C33F80AFA8FC5E86072618775FF3C0B9EA2314C"
            "9C256576D674DF7496EA81D3383B4813D692C6E0E0D5D8E250B98BE4"
            "8E495C1D6089DAD15DC7D7B46154D6B6CE8EF4AD69B15D4982559B29"
            "7BCF1885C529F566660E57EC68EDBC3C05726CC02FD4CBF4976EAA9A"
            "FD5138FE8376435B9FC61D2FC0EB06E3"
        )
        grp = params.SRPGroup(int(n_1024_hex, 16), 2, hashlib.sha1)
        expected_k = int("7556AA045AEF2CDD07ABAF0F665C3E818913186F", 16)
        self.assertEqual(grp.k, expected_k)

        salt_vec = bytes.fromhex("BEB25379D1A8581EB5A727673A2441EE")
        x_vec = grp.compute_x(salt_vec, "password123", "alice")
        self.assertEqual(x_vec, int("94B7555AABE9127CC58CCF4993DB6CF84D16C124", 16))

        v_vec = grp.compute_verifier(x_vec)
        expected_v = int(
            "7E273DE8696FFC4F4E337D05B4B375BEB0DDE1569E8FA00A9886D812"
            "9BADA1F1822223CA1A605B530E379BA4729FDC59F105B4787E5186F5"
            "C671085A1447B52A48CF1970B4FB6F8400BBF4CEBFBB168152E08AB5"
            "EA53D15C1AFF87B2B9DA6E04E058AD51CC72BFC9033B564E26480D78"
            "E955A5E29E7AB245DB2BE315E2099AFB",
            16,
        )
        self.assertEqual(v_vec, expected_v)

        a_vec = int("60975527035CF2AD1989806F0407210BC81EDC04E2762A56AFD529DDDA2D4393", 16)
        b_vec = int("E487CB59D31AC550471E81F00F6928E01DDA08E974A004F49E61F5D105284D20", 16)
        A_vec = pow(grp.g, a_vec, grp.N)
        B_vec = (grp.k * v_vec + pow(grp.g, b_vec, grp.N)) % grp.N
        self.assertEqual(
            A_vec,
            int(
                "61D5E490F6F1B79547B0704C436F523DD0E560F0C64115BB72557EC4"
                "4352E8903211C04692272D8B2D1A5358A2CF1B6E0BFCF99F921530EC"
                "8E39356179EAE45E42BA92AEACED825171E1E8B9AF6D9C03E1327F44"
                "BE087EF06530E69F66615261EEF54073CA11CF5858F0EDFDFE15EFEA"
                "B349EF5D76988A3672FAC47B0769447B",
                16,
            ),
        )
        self.assertEqual(
            B_vec,
            int(
                "BD0C61512C692C0CB6D041FA01BB152D4916A1E77AF46AE105393011"
                "BAF38964DC46A0670DD125B95A981652236F99D9B681CBF87837EC99"
                "6C6DA04453728610D0C6DDB58B318885D7D82C7F8DEB75CE7BD4FBAA"
                "37089E6F9C6059F388838E7A00030B331EB76840910440B1B27AAEAE"
                "EB4012B7D7665238A8E3FB004B117B58",
                16,
            ),
        )
        u_vec = grp.compute_u(A_vec, B_vec)
        self.assertEqual(u_vec, int("CE38B9593487DA98554ED47D70A7AE5F462EF019", 16))

        s_client_vec = pow((B_vec - grp.k * pow(grp.g, x_vec, grp.N)) % grp.N, a_vec + u_vec * x_vec, grp.N)
        s_server_vec = pow((A_vec * pow(v_vec, u_vec, grp.N)) % grp.N, b_vec, grp.N)
        expected_premaster = int(
            "B0DC82BABCF30674AE450C0287745E7990A3381F63B387AAF271A10D"
            "233861E359B48220F7C4693C9AE12B0A6F67809F0876E2D013800D6C"
            "41BB59B6D5979B5C00A172B4A2A5903A0BDCAF8A709585EB2AFAFA8F"
            "3499B200210DCC1F10EB33943CD67FC88A2F39A4BE5BEC4EC0A3212D"
            "C346D7E474B29EDE8A469FFECA686E5A",
            16,
        )
        self.assertEqual(s_client_vec, expected_premaster)
        self.assertEqual(s_server_vec, expected_premaster)

    # 2. Successful registration & authentication & session-key equality & ephemeral scrubbing
    def test_successful_registration_and_authentication(self):
        u, salt, v = SRPClient.generate_registration_bundle(self.username, self.password)
        self.assertTrue(self.db.register_user(u, salt, v))
        sm = SessionManager()
        client, server, ok, token, s_c, s_s, k_c, k_s = self._complete_handshake(sm=sm)
        self.assertTrue(ok)
        self.assertIsNotNone(token)
        self.assertEqual(s_c, s_s)
        self.assertEqual(k_c, k_s)
        self.assertTrue(client.authenticated)
        self.assertTrue(server.authenticated)
        # Verify temporary secrets scrubbed after handshake
        self.assertEqual(client.a, 0)
        self.assertEqual(client.S, 0)
        self.assertEqual(client.password, "")
        self.assertEqual(server.b, 0)
        self.assertEqual(server.v, 0)
        self.assertEqual(server.S, 0)

    # 3. Duplicate registration prevention
    def test_duplicate_registration_rejected(self):
        u1, s1, v1 = SRPClient.generate_registration_bundle(self.username, self.password)
        self.assertTrue(self.db.register_user(u1, s1, v1))

        # Attempt to overwrite with different password
        u2, s2, v2 = SRPClient.generate_registration_bundle(self.username, "AttackerOverwritePw!")
        self.assertFalse(self.db.register_user(u2, s2, v2))

        stored = self.db.get_user(self.username)
        self.assertEqual(stored["verifier"], v1)
        self.assertEqual(stored["salt"], s1)

    # 4. Invalid usernames & passwords
    def test_invalid_usernames_and_passwords_rejected(self):
        for bad_user in ["", "   ", "alice:bob", "bad user!", "x" * 65, "user\x00name"]:
            with self.assertRaises(ValueError):
                SRPClient.generate_registration_bundle(bad_user, self.password)
            with self.assertRaises(ValueError):
                SRPClient(bad_user, self.password)
        for bad_pw in ["", "pw\x00null"]:
            with self.assertRaises(ValueError):
                SRPClient.generate_registration_bundle("valid_user", bad_pw)

    # 5. Incorrect password & unknown username (anti-enumeration)
    def test_wrong_password_and_unknown_user_generic_failure(self):
        u, salt, v = SRPClient.generate_registration_bundle(self.username, self.password)
        self.db.register_user(u, salt, v)

        _, _, ok_wrong, tok_wrong, s_c, s_s, k_c, k_s = self._complete_handshake(
            username=self.username, password="WrongPassword123!"
        )
        self.assertFalse(ok_wrong)
        self.assertIsNone(tok_wrong)
        self.assertNotEqual(s_c, s_s)
        self.assertNotEqual(k_c, k_s)

        _, _, ok_unk, tok_unk, _, _, _, _ = self._complete_handshake(
            username="unknown_user_99", password="SomePassword123!"
        )
        self.assertFalse(ok_unk)
        self.assertIsNone(tok_unk)

    # 6. Invalid public values (zero, negative, >= N, degenerate B)
    def test_invalid_public_values_rejected(self):
        u, salt, v = SRPClient.generate_registration_bundle(self.username, self.password)
        self.db.register_user(u, salt, v)

        for bad_A in [0, -1, params.N, params.N + 5, "bad"]:
            srv = SRPServerSession(self.db)
            with self.assertRaises((ValueError, TypeError)):
                srv.handle_client_init(self.username, bad_A)  # type: ignore[arg-type]

        x = params.compute_x(salt, self.password, self.username)
        degenerate_B = (params.k * pow(params.g, x, params.N)) % params.N
        for bad_B in [0, -10, params.N, params.N + 2, degenerate_B]:
            cli = SRPClient(self.username, self.password)
            cli.start_authentication()
            with self.assertRaises(ValueError):
                cli.process_challenge(salt, bad_B)

    # 7. M1 & M2 tampering verification
    def test_m1_and_m2_verification(self):
        u, salt, v = SRPClient.generate_registration_bundle(self.username, self.password)
        self.db.register_user(u, salt, v)

        # Tampered M1
        cli1 = SRPClient(self.username, self.password)
        u_req, A1 = cli1.start_authentication()
        srv1 = SRPServerSession(self.db)
        s1, B1 = srv1.handle_client_init(u_req, A1)
        M1 = cli1.process_challenge(s1, B1)
        bad_M1 = bytes([M1[0] ^ 0xFF]) + M1[1:]
        ok, M2, tok = srv1.verify_client_evidence(bad_M1)
        self.assertFalse(ok)
        self.assertEqual(M2, b"")
        self.assertIsNone(tok)

        # Tampered M2
        cli2 = SRPClient(self.username, self.password)
        u_req2, A2 = cli2.start_authentication()
        srv2 = SRPServerSession(self.db)
        s2, B2 = srv2.handle_client_init(u_req2, A2)
        M1_2 = cli2.process_challenge(s2, B2)
        ok2, M2_2, _ = srv2.verify_client_evidence(M1_2)
        self.assertTrue(ok2)
        bad_M2 = bytes([M2_2[0] ^ 0xFF]) + M2_2[1:]
        with self.assertRaises(PermissionError):
            cli2.verify_server_evidence(bad_M2)
        self.assertFalse(cli2.authenticated)

    # 8. AES-GCM encryption/decryption, ciphertext tampering, AAD check, nonce reuse
    def test_aes_gcm_encryption_tampering_and_nonce_reuse(self):
        u, salt, v = SRPClient.generate_registration_bundle(self.username, self.password)
        self.db.register_user(u, salt, v)
        sm = SessionManager()
        client, server, ok, token, *_ = self._complete_handshake(sm=sm)
        self.assertTrue(ok)

        msg = "Authenticated & Confidential Payload 2026"
        payload = client.encrypt_session_message(msg)
        self.assertEqual(len(bytes.fromhex(payload["nonce_hex"])), 12)
        decrypted = sm.decrypt_protected_message(token, payload["nonce_hex"], payload["ciphertext_hex"])
        self.assertEqual(decrypted, msg)

        # Replay of same nonce rejected
        with self.assertRaises(ValueError):
            sm.decrypt_protected_message(token, payload["nonce_hex"], payload["ciphertext_hex"])

        # Ciphertext modification rejected with InvalidTag
        payload2 = client.encrypt_session_message(msg)
        ct_mut = bytearray(bytes.fromhex(payload2["ciphertext_hex"]))
        ct_mut[0] ^= 0x01
        with self.assertRaises(InvalidTag):
            sm.decrypt_protected_message(token, payload2["nonce_hex"], bytes(ct_mut).hex())

        # Wrong AAD rejected with InvalidTag
        payload3 = client.encrypt_session_message(msg, aad=b"context-A")
        with self.assertRaises(InvalidTag):
            sm.decrypt_protected_message(token, payload3["nonce_hex"], payload3["ciphertext_hex"], aad=b"context-B")

    # 9. Replay attempts, expired sessions, logout, and route enforcement
    def test_replay_expired_session_and_logout_enforcement(self):
        u, salt, v = SRPClient.generate_registration_bundle(self.username, self.password)
        self.db.register_user(u, salt, v)
        sm = SessionManager(default_ttl_seconds=0.1)

        client, server, ok, token, *_ = self._complete_handshake(sm=sm, ttl=0.1)
        self.assertTrue(ok)
        payload = client.encrypt_session_message("Short-lived payload")
        time.sleep(0.15)
        with self.assertRaises(InvalidSessionError):
            sm.decrypt_protected_message(token, payload["nonce_hex"], payload["ciphertext_hex"])

        # Logout revokes session immediately
        client2, server2, ok2, token2, *_ = self._complete_handshake(sm=sm, ttl=60.0)
        self.assertTrue(ok2)
        server2.logout()
        client2.logout()
        with self.assertRaises(InvalidSessionError):
            sm.validate_session(token2)
        with self.assertRaises(RuntimeError):
            client2.encrypt_session_message("Should fail after logout")
        with self.assertRaises(InvalidSessionError):
            sm.decrypt_protected_message("forged_invalid_token_123456", payload["nonce_hex"], payload["ciphertext_hex"])

    # 10. Rate limiting on brute-force attempts
    def test_rate_limiting_blocks_brute_force(self):
        u, salt, v = SRPClient.generate_registration_bundle(self.username, self.password)
        self.db.register_user(u, salt, v)
        limiter = RateLimiter(max_attempts=3, window_seconds=60.0)

        for _ in range(3):
            _, _, ok, *_ = self._complete_handshake(password="WrongPw!", rl=limiter)
            self.assertFalse(ok)

        with self.assertRaises(RateLimitExceededError):
            self._complete_handshake(password=self.password, rl=limiter)

    # 11. Database integrity (SQL injection safety & verifier-only storage)
    def test_database_integrity_and_sql_injection_safety(self):
        u, salt, v = SRPClient.generate_registration_bundle(self.username, self.password)
        self.db.register_user(u, salt, v)

        # Attempt SQL injection string in get_user
        self.assertIsNone(self.db.get_user("alice_crypto' OR '1'='1"))
        dump = self.db.dump_database()
        self.assertEqual(len(dump), 1)
        row_str = str(dump[0])
        self.assertNotIn(self.password, row_str)

    # 12. Concurrent registrations and authentications
    def test_concurrent_authentications(self):
        users = [(f"conc_user_{i}", f"Passw0rd#{i}_ZKP") for i in range(6)]
        for uname, pw in users:
            u, s, v = SRPClient.generate_registration_bundle(uname, pw)
            self.assertTrue(self.db.register_user(u, s, v))

        sm = SessionManager()

        def run_one(item):
            uname, pw = item
            cli, srv, ok, tok, s_c, s_s, _, _ = self._complete_handshake(username=uname, password=pw, sm=sm)
            msg = f"hello-{uname}"
            enc = cli.encrypt_session_message(msg)
            dec = sm.decrypt_protected_message(tok, enc["nonce_hex"], enc["ciphertext_hex"])
            return ok and (s_c == s_s) and (dec == msg)

        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
            outcomes = list(pool.map(run_one, users))
        self.assertTrue(all(outcomes))

    # 13. All 12 attack simulation scenarios pass
    def test_attack_simulator_12_scenarios(self):
        sim = AttackSimulator(self.db)
        results = sim.run_all_scenarios(
            username="alice_attack_test",
            strong_password="ZKP#Audit2026!Strong",
            weak_user="bob_weak_test",
        )
        self.assertEqual(len(results), 12)
        for r in results:
            self.assertEqual(r["status"], "PASS", f"Scenario failed: {r}")
        # Verify honest dictionary attack result: weak password cracked
        dict_res = results[1]
        self.assertTrue(dict_res["cracked"])
        self.assertEqual(dict_res["recovered_password"], "password")

    # 14. Benchmark & Streamlit App integration check
    def test_benchmark_and_app_integration(self):
        bm = AuthBenchmark(trials=5)
        res = bm.run_full_comparison()
        self.assertEqual(len(res), 5)
        srp = [r for r in res if r["scheme"].startswith("SRP-6a")][0]
        self.assertGreater(srp["avg_latency_ms"], 0.0)

        # Streamlit AppTest full UI workflow verification
        from streamlit.testing.v1 import AppTest

        at = AppTest.from_file("app.py", default_timeout=25)
        at.run()
        self.assertFalse(at.exception, f"Initial render raised exception: {at.exception}")
        self.assertIsNone(at.session_state["authenticated_user"])

        # 1. Sign in via SRP-6a UI form (default demo creds: alice_crypto / ZeroKnowledge2026!)
        at.button[0].click().run()
        self.assertFalse(at.exception, f"Login raised exception: {at.exception}")
        self.assertEqual(at.session_state["authenticated_user"], "alice_crypto")
        self.assertEqual(at.session_state["nav_section"], "Dashboard")

        # 2. Navigate to Secure Messaging, compose & encrypt a message, test replay & tamper
        at.sidebar.radio[0].set_value("Secure Messaging").run()
        self.assertFalse(at.exception, f"Secure Messaging render raised: {at.exception}")
        at.text_area[0].set_value("End-to-end SaaS UI encrypted test message")
        # Form submit button inside compose_msg_form
        at.button(key="FormSubmitter:compose_msg_form-🔒 Encrypt & Send Payload").click().run()
        self.assertFalse(at.exception, f"Message send raised: {at.exception}")
        self.assertEqual(len(at.session_state["messages"]), 1)
        self.assertEqual(at.session_state["messages"][0]["plaintext"], "End-to-end SaaS UI encrypted test message")

        at.button(key="msg_replay_test").click().run()
        self.assertEqual(at.session_state["messages"][0]["status"], "NONCE REUSE REJECTED")
        at.button(key="msg_tamper_test").click().run()
        self.assertEqual(at.session_state["messages"][0]["status"], "REJECTED (InvalidTag)")

        # 3. Navigate to Security Center, Research & Evaluation, and Admin Console
        for view in ["Security Center", "Research & Evaluation", "Admin / Research Console"]:
            at.sidebar.radio[0].set_value(view).run()
            self.assertFalse(at.exception, f"{view} raised exception: {at.exception}")

        # 4. Logout returns cleanly to Authentication Portal
        at.sidebar.button(key="sidebar_logout").click().run()
        self.assertFalse(at.exception, f"Logout raised exception: {at.exception}")
        self.assertIsNone(at.session_state["authenticated_user"])
        self.assertEqual(at.session_state["nav_section"], "Authentication Portal")

    def test_backend_read_only_status_helpers(self):
        rl = RateLimiter(max_attempts=5, window_seconds=60.0)
        rl.record_failure("test_u")
        st_user = rl.get_status("test_u")
        self.assertEqual(st_user["failed_attempts"], 1)
        self.assertEqual(st_user["remaining_attempts"], 4)
        self.assertFalse(st_user["locked"])

        u, salt, v = SRPClient.generate_registration_bundle("status_user", "StrongPass#2026!")
        self.db.register_user(u, salt, v)
        sm = SessionManager(default_ttl_seconds=60.0)
        _, _, ok, token, *_ = self._complete_handshake(username="status_user", password="StrongPass#2026!", sm=sm)
        self.assertTrue(ok)
        summaries = sm.get_active_sessions_summary()
        self.assertEqual(len(summaries), 1)
        self.assertEqual(summaries[0]["username"], "status_user")
        self.assertNotIn(token, str(summaries))

    def test_database_persistence_and_no_plaintext_storage(self):
        persist_path = os.path.join(self.tmp_dir.name, "persist_check.db")
        db1 = SRPDatabase(persist_path)
        u, salt, v = SRPClient.generate_registration_bundle("persist_user", "PersistPass#2026!")
        self.assertTrue(db1.register_user(u, salt, v))
        db1.close()

        db2 = SRPDatabase(persist_path)
        rec = db2.get_user("persist_user")
        self.assertIsNotNone(rec)
        self.assertEqual(rec["salt"], salt)
        self.assertEqual(rec["verifier"], v)
        self.assertNotIn("PersistPass#2026!", str(db2.dump_database()))
        db2.close()

    def test_large_empty_bidirectional_messages_and_nonce_uniqueness(self):
        u, salt, v = SRPClient.generate_registration_bundle(self.username, self.password)
        self.db.register_user(u, salt, v)
        sm = SessionManager()
        client, _, ok, token, *_ = self._complete_handshake(sm=sm)
        self.assertTrue(ok)

        # Empty string AEAD roundtrip
        p_empty = client.encrypt_session_message("")
        self.assertEqual(sm.decrypt_protected_message(token, p_empty["nonce_hex"], p_empty["ciphertext_hex"]), "")

        # Large 64 KB payload roundtrip (Server -> Client)
        large_msg = "AegisSRP-Payload-" * 4000
        p_large = sm.encrypt_protected_message(token, large_msg)
        self.assertEqual(client.decrypt_session_message(p_large["nonce_hex"], p_large["ciphertext_hex"]), large_msg)

        # 100 consecutive unique 96-bit nonces
        nonces = set()
        for i in range(100):
            p = client.encrypt_session_message(f"msg-{i}")
            nonces.add(p["nonce_hex"])
        self.assertEqual(len(nonces), 100)


if __name__ == "__main__":
    unittest.main(verbosity=2)
