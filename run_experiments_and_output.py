"""
Automated Experiment & Deliverable Runner for M.Tech Dissertation Project
Zero-Knowledge Password Authentication Protocol (SRP-6a)
Runs mathematical verification, 12 attack simulations, and 40-trial benchmark suite,
exporting reproducible JSON and CSV artifacts.
"""

import csv
import json
import srp_params as params
from srp_client import SRPClient
from srp_server import SRPDatabase, SRPServerSession, SessionManager
from attack_simulator import AttackSimulator
from benchmark import AuthBenchmark


def export_attacks_csv(results: list, filepath: str = "attack_simulation_results.csv") -> None:
    fieldnames = [
        "scenario_id",
        "attack_type",
        "attack_objective",
        "attack_execution",
        "expected_result",
        "actual_result",
        "evidence",
        "status",
    ]
    with open(filepath, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()
        for row in results:
            writer.writerow(row)


def run_full_dissertation_experiments() -> dict:
    print("=" * 90)
    print("M.Tech Dissertation Project: SRP-6a Client-Server Identity Verification")
    print("=" * 90)

    # 1. Parameter Specifications
    print("\n[PHASE 1] CRYPTOGRAPHIC GROUP SPECIFICATIONS (RFC 5054 & SHA-256)")
    print(f"Modulus N Bit Length:     {params.N.bit_length()} bits (RFC 5054 2048-bit Safe Prime)")
    print(f"Generator g:              {params.g}")
    print(f"Multiplier k = H(N, g):   {hex(params.k)[:20]}... ({params.k.bit_length()} bits)")
    print("Cryptographic Hash:       SHA-256 (256-bit Digest) + HKDF-SHA256 Session Key")

    # 2. Mathematical Equality & Protocol Lifecycle Check
    print("\n[PHASE 2] SRP-6a PROTOCOL LIFECYCLE & MATHEMATICAL EQUALITY VERIFICATION")
    db = SRPDatabase(":memory:")
    sm = SessionManager()

    username = "scholar_alice"
    password = "ZeroKnowledge2026!Dissertation"

    u, salt, v = SRPClient.generate_registration_bundle(username, password)
    reg_ok = db.register_user(u, salt, v)
    dup_rejected = not db.register_user(u, salt, v)
    print(f"Registered User:          {u} (ok={reg_ok}, duplicate_rejected={dup_rejected})")
    print(f"Salt (16 bytes):          {salt.hex()}")
    print(f"Stored Verifier v:        {hex(v)[:32]}... ({v.bit_length()} bits)")

    client = SRPClient(username, password)
    u_req, A = client.start_authentication()

    server = SRPServerSession(db, session_manager=sm)
    s_salt, B = server.handle_client_init(u_req, A)

    M1 = client.process_challenge(s_salt, B)

    # Verify S_client == S_server before final verification scrubs ephemeral secrets
    s_equal = client.S == server.S
    k_equal = client.K == server.K
    print(f"Shared Secret S_client:   {hex(client.S)[:32]}... ({client.S.bit_length()} bits)")
    print(f"Shared Secret S_server:   {hex(server.S)[:32]}... ({server.S.bit_length()} bits)")
    print(f"Secret Equality Verified: {s_equal} (S_client == S_server)")
    print(f"Session Key K Equality:   {k_equal}")

    auth_ok, M2, token = server.verify_client_evidence(M1)
    client_auth_ok = client.verify_server_evidence(M2)
    ephemeral_scrubbed = (client.a == 0 and client.S == 0 and server.b == 0 and server.S == 0)

    print(f"Mutual Evidence M1 Valid: {auth_ok}")
    print(f"Mutual Evidence M2 Valid: {client_auth_ok}")
    print(f"Ephemeral Secrets Scrubbed:{ephemeral_scrubbed}")

    test_msg = "Confidential Master Thesis Data Exchange"
    enc = client.encrypt_session_message(test_msg)
    dec = server.decrypt_session_message(enc["nonce_hex"], enc["ciphertext_hex"])
    print(f"AES-GCM-256 Roundtrip:    Success={dec == test_msg}")

    server.logout()
    client.logout()

    # 3. 12-Scenario Offensive Attack Suite
    print("\n[PHASE 3] 12-SCENARIO ATTACK SIMULATION & SECURITY VALIDATION")
    sim = AttackSimulator(db)
    attack_results = sim.run_all_scenarios(
        username="scholar_alice",
        strong_password=password,
        weak_user="weak_demo_user",
    )
    strong_dict = sim.simulate_stolen_db_offline_dictionary_attack("scholar_alice")
    export_attacks_csv(attack_results, "attack_simulation_results.csv")

    for r in attack_results:
        print(f"  [{r['scenario_id']:02d}] {r['attack_type']:<48} -> {r['status']} | {r['actual_result']}")
    print(
        f"  [02b] Strong-Password Dictionary Test: cracked={strong_dict['cracked']} "
        f"({strong_dict['attempts']} guesses, {strong_dict['avg_ms_per_guess']} ms/guess)"
    )

    # 4. 40-Trial Comparative Benchmark Suite
    print("\n[PHASE 4] COMPARATIVE PERFORMANCE BENCHMARKING (40 Trials, Local CPU)")
    bm = AuthBenchmark(trials=40)
    bench_results = bm.run_full_comparison()
    bm.export_csv(bench_results, "benchmark_results.csv")

    srp_row = [r for r in bench_results if r["scheme"].startswith("SRP-6a")][0]
    scrypt_row = [r for r in bench_results if "scrypt" in r["scheme"]][0]
    pbkdf2_row = [r for r in bench_results if "PBKDF2" in r["scheme"]][0]

    print("\n" + "=" * 105)
    print(f"{'Authentication Scheme':<42} | {'Mean (ms)':<10} | {'Median':<8} | {'Stdev':<8} | {'P95':<8} | {'Mutual Auth'}")
    print("-" * 105)
    for r in bench_results:
        print(
            f"{r['scheme']:<42} | {str(r['avg_latency_ms']):<10} | {str(r['median_latency_ms']):<8} | "
            f"{str(r['stdev_latency_ms']):<8} | {str(r['p95_latency_ms']):<8} | {r['mutual_auth']}"
        )
    print("=" * 105)
    print(
        f"SRP-6a Breakdown (40 trials): Registration={srp_row['registration_ms']} ms | "
        f"Client={srp_row['client_calc_ms']} ms | Server={srp_row['server_calc_ms']} ms | "
        f"AES-GCM Enc={srp_row['aes_gcm_encrypt_ms']} ms | AES-GCM Dec={srp_row['aes_gcm_decrypt_ms']} ms"
    )

    synopsis_comparison = {
        "synopsis_srp6a_claimed_ms": 11.8,
        "measured_srp6a_cpu_ms": srp_row["avg_latency_ms"],
        "measured_srp6a_registration_ms": srp_row["registration_ms"],
        "measured_srp6a_client_ms": srp_row["client_calc_ms"],
        "measured_srp6a_server_ms": srp_row["server_calc_ms"],
        "measured_scrypt_ms": scrypt_row["avg_latency_ms"],
        "measured_pbkdf2_ms": pbkdf2_row["avg_latency_ms"],
        "notes": (
            "Pure Python 3.11 2048-bit BigInt exponentiations (5 modular exponentiations across registration/auth: "
            "A=g^a, B=kv+g^b, g^x, S_c, S_s) yield ~"
            f"{srp_row['avg_latency_ms']} ms local CPU handshake latency rather than the 11.8 ms synopsis target "
            "(which reflects a C/OpenSSL/GMP native implementation or precomputed client-side A). "
            "Real-world network deployments additionally add 2 TCP/TLS round-trip times."
        ),
    }

    summary = {
        "project": "Zero-Knowledge Password Authentication Protocol (SRP-6a)",
        "parameters": {
            "group": "RFC 5054 Appendix A.3 2048-bit Safe Prime (N = 2q + 1)",
            "generator": 2,
            "hash": "SHA-256 (NIST FIPS 180-4)",
            "kdf": "HKDF-SHA256 (RFC 5869)",
            "session_cipher": "AES-GCM-256 (96-bit unique nonces + AAD)",
        },
        "protocol_verification": {
            "duplicate_registration_rejected": dup_rejected,
            "shared_secret_equality": s_equal,
            "session_key_equality": k_equal,
            "mutual_proof_success": auth_ok and client_auth_ok,
            "ephemeral_state_scrubbed": ephemeral_scrubbed,
            "aes_gcm_encrypted_channel_verified": dec == test_msg,
        },
        "attack_validation_scenarios": attack_results,
        "strong_password_dictionary_test": {
            "cracked": strong_dict["cracked"],
            "attempts": strong_dict["attempts"],
            "avg_ms_per_guess": strong_dict["avg_ms_per_guess"],
        },
        "benchmark_comparison": bench_results,
        "synopsis_vs_empirical_comparison": synopsis_comparison,
    }

    with open("results_summary.json", "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)

    print("\nArtifacts exported: results_summary.json, benchmark_results.csv, attack_simulation_results.csv")
    return summary


if __name__ == "__main__":
    run_full_dissertation_experiments()
