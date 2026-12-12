"""
Standalone Runner for all 12 Attack Simulation & Security Validation Scenarios.
"""

from attack_simulator import AttackSimulator
from srp_client import SRPClient
from srp_server import SRPDatabase


def main() -> None:
    db = SRPDatabase(":memory:")
    u1, s1, v1 = SRPClient.generate_registration_bundle("alice_strong", "ZKP#Audit2026!Strong")
    db.register_user(u1, s1, v1)
    u2, s2, v2 = SRPClient.generate_registration_bundle("bob_weak", "password")
    db.register_user(u2, s2, v2)

    sim = AttackSimulator(db)
    results = sim.run_all_scenarios(
        username="alice_strong",
        strong_password="ZKP#Audit2026!Strong",
        weak_user="bob_weak",
    )

    print("=" * 100)
    print("SRP-6a Security Validation & 12-Scenario Attack Simulation Suite")
    print("=" * 100)
    for r in results:
        print(
            f"[{r['scenario_id']:02d}] {r['attack_type']:<48} | Status: {r['status']:<4} | {r['actual_result']}"
        )
        print(f"     Evidence: {r['evidence']}")

    strong_dict = sim.simulate_stolen_db_offline_dictionary_attack("alice_strong")
    print("-" * 100)
    print(
        f"Strong-Password Dictionary Test: cracked={strong_dict['cracked']}, "
        f"attempts={strong_dict['attempts']}, avg_ms_per_guess={strong_dict['avg_ms_per_guess']} ms"
    )
    print("=" * 100)


if __name__ == "__main__":
    main()
