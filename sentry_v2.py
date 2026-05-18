import threading
import time
import json
import os
from dotenv import load_dotenv

# Import our customized Phase 2 modules
from watcher import tail_log
from parser_engine import parse_line
from telemetry import SentryPulse
from state_manager import StateManager
from firewall_manager import SentryFirewall

# Load structural variables
load_dotenv()
LOG_TO_WATCH = os.getenv("LOG_PATH")
SENTRY_LOG = "sentry_events.log"

# Initialize our components (Threshold set to 15 points)
state = StateManager(threat_threshold=15)
firewall = SentryFirewall()

def write_to_sentry_log(data):
    """Appends structured security occurrences to the unified event stream."""
    with open(SENTRY_LOG, "a") as f:
        f.write(json.dumps(data) + "\n")

def run_log_monitor():
    """Thread 1: Tracks Apache traffic, weights errors, and deploys blocks."""
    print(f"[*] Intelligent Monitor Active: Analysing {LOG_TO_WATCH}")
    
    for line in tail_log(LOG_TO_WATCH):
        parsed = parse_line(line)
        if not parsed:
            continue
            
        ip = parsed["ip"]
        is_error = parsed["is_error"]
        
        # Update short term sliding window memory
        is_already_blocked = state.update_state(ip, is_error)
        
        if is_already_blocked:
            continue
            
        # Calculate the dynamic score
        current_score = state.get_threat_score(ip)
        
        # Log all errors or high-frequency traffic patterns
        if is_error or current_score > 5:
            event = {
                "type": "METRIC_UPDATE",
                "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
                "ip": ip,
                "score": current_score,
                "request": parsed["request"],
                "status": parsed["status"]
            }
            write_to_sentry_log(event)
            
        # --- THE ENFORCEMENT CHECKPOINT ---
        if current_score >= state.threshold:
            print(f"[!] THREAT LIMIT EXCEEDED: IP {ip} reached score {current_score}")
            
            # Lock out the IP in system memory
            state.mark_blocked(ip)
            
            # Fire the kernel level hardware block rule
            success = firewall.block_ip(ip)
            
            if success:
                alert = {
                    "type": "AUTO_BLOCK_ACTION",
                    "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
                    "blocked_ip": ip,
                    "final_trigger_score": current_score,
                    "reason": "Repeated malicious request thresholds breached."
                }
                write_to_sentry_log(alert)

def run_health_monitor():
    """Thread 2: Captures system hardware load snapshots every 10 seconds."""
    pulse = SentryPulse()
    while True:
        stats = pulse.get_stats()
        write_to_sentry_log(stats)
        time.sleep(10)

if __name__ == "__main__":
    print("--- THE SENTRY PROJECT: PHASE 2 AUTONOMOUS ENGINE ---")
    
    # Initialize background execution loops
    t1 = threading.Thread(target=run_log_monitor, daemon=True)
    t2 = threading.Thread(target=run_health_monitor, daemon=True)
    
    t1.start()
    t2.start()
    
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\n[#] Sentry autonomous loop pausing execution...")
