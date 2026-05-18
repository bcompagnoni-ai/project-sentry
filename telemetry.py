import psutil
import time
import json

class SentryPulse:
    """
    Captures the physical health of the IONOS VPS.
    """
    @staticmethod
    def get_stats():
        stats = {
            "type": "HEARTBEAT",
            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
            "cpu_usage_pct": psutil.cpu_percent(interval=1),
            "ram_usage_pct": psutil.virtual_memory().percent,
            "disk_usage_pct": psutil.disk_usage('/').percent,
            "status": "HEALTHY"
        }
        
        # Logic: Flag warning if system resources are under heavy load
        if stats["cpu_usage_pct"] > 85 or stats["ram_usage_pct"] > 90:
            stats["status"] = "WARNING"
            
        return stats

if __name__ == "__main__":
    pulse = SentryPulse()
    print("--- Sentry Heartbeat Active (Sampling every 5s) ---")
    try:
        while True:
            current_stats = pulse.get_stats()
            # Print as pretty JSON for testing
            print(json.dumps(current_stats, indent=4))
            time.sleep(5)
    except KeyboardInterrupt:
        print("\nTelemetry stopped.")
