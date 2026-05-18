import time
from state_manager import StateManager

sm = StateManager()
malicious_ip = "192.168.1.99"

print("--- Testing Sentry Memory State Manager Engine ---")

# Simulate 3 malicious scanner requests (causing errors)
for _ in range(3):
    sm.update_state(malicious_ip, is_error=True)

# Simulate 2 standard page hits (no error)
for _ in range(2):
    sm.update_state(malicious_ip, is_error=False)

# Calculate outcome
score = sm.get_threat_score(malicious_ip)
print(f"[Verification Log] Current Threat Score for {malicious_ip}: {score}")
print("Target Baseline Expected: 8 (5 total requests + 3 errors weighted x2)")

if score == 8:
    print("\n[SUCCESS] Memory state-tracking and threat scoring algorithms verified.")
else:
    print("\n[FAILURE] Scoring math mismatch encountered.")
