import threading
import time
import json
import os
import joblib
import pandas as pd
from collections import defaultdict
from dotenv import load_dotenv

# Import our validated core operational assets
from watcher import tail_log
from parser_engine import parse_line
from telemetry import SentryPulse
from firewall_manager import SentryFirewall

# Load system attributes
load_dotenv()
LOG_TO_WATCH = os.getenv("LOG_PATH")
SENTRY_LOG = "sentry_events.log"
MODEL_FILE = "sentry_ai_model.pkl"

class SentryInferenceEngine:
    """Manages memory-efficient machine learning model inference."""
    def __init__(self):
        self.model = None
        if os.path.exists(MODEL_FILE):
            try:
                self.model = joblib.load(MODEL_FILE)
                print("[+] Sentry AI Brain successfully loaded into execution stack.")
            except Exception as e:
                print(f"[X] AI Initialization Error: Failed to load model. Details: {e}")
        else:
            print("[!] AI Warning: sentry_ai_model.pkl missing. Falling back to Heuristic-Only mode.")

    def is_anomalous_behavior(self, profile_features):
        """Passes formatted metrics vector into the forest model matrix."""
        if not self.model:
            return False
        try:
            # Match the exact feature naming used during model training
            df = pd.DataFrame([profile_features])
            prediction = self.model.predict(df)
            # Isolation forest evaluates -1 for anomaly, 1 for safe
            return True if prediction[0] == -1 else False
        except:
            return False

class ThreadLockedRollingMemory:
    def __init__(self, threat_threshold=15):
        """
        Maintains rolling short-term memory arrays for heuristic tracking
        and long-term context profiles for ML feature processing.
        """
        # Memory maps: { "ip": {"hits": [], "errors": [], "paths": set(), "is_blocked": bool} }
        self.ip_data = defaultdict(lambda: {"hits": [], "errors": [], "paths": set(), "is_blocked": False})
        self.lock = threading.Lock()
        self.threshold = threat_threshold

    def update_and_calculate(self, ip, request, is_error):
        """Registers traffic metadata and extracts active ML features."""
        now = time.time()
        
        with self.lock:
            data = self.ip_data[ip]
            if data["is_blocked"]:
                return None, True

            # Record occurrences
            data["hits"].append(now)
            data["paths"].add(request)
            if is_error:
                data["errors"].append(now)

            # --- ROLLING WINDOWS ---
            # 1. Prune basic traffic logs older than 60 seconds for high-speed rate tracking
            recent_hits = [t for t in data["hits"] if now - t < 60]
            recent_errors = [t for t in data["errors"] if now - t < 60]
            
            # 2. Keep up to 1 hour of contextual tracking points for accurate ML features
            data["hits"] = [t for t in data["hits"] if now - t < 3600]
            data["errors"] = [t for t in data["errors"] if now - t < 3600]

            # Calculate fast heuristic tracking values
            normal_recent = len(recent_hits) - len(recent_errors)
            heuristic_score = (normal_recent * 1) + (len(recent_errors) * 2)

            # Construct feature footprint matching training parameters
            total_historical_volume = len(data["hits"])
            total_historical_errors = len(data["errors"])
            
            sensitive_footprints = ["/.env", "/phpmyadmin", "/wp-admin", "/manager", "/setup"]
            sensitive_hits_count = sum(1 for path in data["paths"] if any(m in path.lower() for m in sensitive_footprints))

            ml_features = {
                "error_rate": total_historical_errors / total_historical_volume if total_historical_volume > 0 else 0,
                "path_diversity": len(data["paths"]),
                "sensitive_ratio": sensitive_hits_count / total_historical_volume if total_historical_volume > 0 else 0,
                "total_volume": total_historical_volume
            }

            return heuristic_score, ml_features, False

    def flag_as_blocked(self, ip):
        with self.lock:
            self.ip_data[ip]["is_blocked"] = True

# Global system allocations
state_manager = ThreadLockedRollingMemory(threat_threshold=15)
ai_engine = SentryInferenceEngine()
firewall = SentryFirewall()

def write_to_sentry_log(data):
    with open(SENTRY_LOG, "a") as f:
        f.write(json.dumps(data) + "\n")

def run_log_monitor():
    print(f"[*] Intelligent Hybrid Core Active: Analysing {LOG_TO_WATCH}")
    
    for line in tail_log(LOG_TO_WATCH):
        parsed = parse_line(line)
        if not parsed:
            continue
            
        ip = parsed["ip"]
        request = parsed["request"]
        is_error = parsed["is_error"]

        # Update metrics tracking and extract statistical maps
        metrics = state_manager.update_and_calculate(ip, request, is_error)
        if metrics is None or metrics[2]:  # If None or marked blocked, skip processing
            continue
            
        heuristic_score, ml_features, _ = metrics

        # Run model prediction if we have a viable profile sample size
        ai_flagged = False
        if ml_features and ml_features["total_volume"] >= 3:
            ai_flagged = ai_engine.is_anomalous_behavior(ml_features)

        # Calculate hybrid threat scale
        # If AI identifies the behavioral profile as an outlier, apply a severe score penalty
        final_threat_score = heuristic_score + (15 if ai_flagged else 0)

        # Log significant activities to the telemetry stream
        if is_error or final_threat_score > 5:
            event = {
                "type": "METRIC_UPDATE",
                "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
                "ip": ip,
                "heuristic_score": heuristic_score,
                "ai_flagged": ai_flagged,
                "final_score": final_threat_score,
                "request": request,
                "status": parsed["status"]
            }
            write_to_sentry_log(event)

        # --- COMBINED AUTO ENFORCEMENT CHECK ---
        if final_threat_score >= state_manager.threshold:
            print(f"[!] COMBINED THREAT CEILING BREACHED: IP {ip} reached score {final_threat_score} (AI Outlier: {ai_flagged})")
            
            state_manager.flag_as_blocked(ip)
            success = firewall.block_ip(ip)
            
            if success:
                alert = {
                    "type": "AI_BLOCK_ACTION",
                    "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
                    "blocked_ip": ip,
                    "ai_flagged": ai_flagged,
                    "final_score": final_threat_score,
                    "reason": "Hybrid rule matrix or anomaly detection parameters triggered block."
                }
                write_to_sentry_log(alert)

def run_health_monitor():
    pulse = SentryPulse()
    while True:
        stats = pulse.get_stats()
        write_to_sentry_log(stats)
        time.sleep(10)

if __name__ == "__main__":
    print("--- THE SENTRY PROJECT: PHASE 5 HYBRID AI OPERATIONAL ENGINE ---")
    
    t1 = threading.Thread(target=run_log_monitor, daemon=True)
    t2 = threading.Thread(target=run_health_monitor, daemon=True)
    
    t1.start()
    t2.start()
    
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\n[#] Graceful pause executed.")
