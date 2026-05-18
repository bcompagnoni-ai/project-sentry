import threading
import time
import json
import os
from dotenv import load_dotenv
from watcher import tail_log
from parser_engine import parse_line
from telemetry import SentryPulse

# Load environment configuration
load_dotenv()
LOG_TO_WATCH = os.getenv("LOG_PATH")
SENTRY_LOG = "sentry_events.log"

def write_to_sentry_log(data):
    """Appends structured JSON events to our local system log."""
    with open(SENTRY_LOG, "a") as f:
        f.write(json.dumps(data) + "\n")

def run_log_monitor():
    """Thread 1: Continually watches Apache access log and captures errors."""
    print(f"[*] Thread Active: Monitoring traffic on {LOG_TO_WATCH}")
    for line in tail_log(LOG_TO_WATCH):
        parsed = parse_line(line)
        # If the parsed line indicates an HTTP 4xx or 5xx status code
        if parsed and parsed.get('is_error'):
            event = {
                "type": "SECURITY_EVENT",
                "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
                "details": parsed
            }
            write_to_sentry_log(event)
            print(f"[!] Security Event Logged: Status {parsed['status']} from IP {parsed['ip']}")

def run_health_monitor():
    """Thread 2: Logs system telemetry metrics every 10 seconds."""
    print("[*] Thread Active: System Health Heartbeat")
    pulse = SentryPulse()
    while True:
        stats = pulse.get_stats()
        write_to_sentry_log(stats)
        # Keeps console output clean, but writes silently to the file
        time.sleep(10)

if __name__ == "__main__":
    print("--- THE SENTRY PROJECT: PHASE 1 INTEGRATION STARTING ---")
    
    # Initialize background daemon threads
    t1 = threading.Thread(target=run_log_monitor, daemon=True)
    t2 = threading.Thread(target=run_health_monitor, daemon=True)
    
    t1.start()
    t2.start()
    
    # Keep main thread alive to intercept termination signals
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\n[#] Sentry core shutting down gracefully...")
