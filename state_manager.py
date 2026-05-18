import time
from collections import defaultdict
import threading

class StateManager:
    def __init__(self, threat_threshold=15):
        """
        Manages the thread-safe rolling short-term memory of inbound traffic rates.
        """
        # Memory structure: { "ip": {"hits": [timestamps], "errors": [timestamps], "is_blocked": bool} }
        self.ip_data = defaultdict(lambda: {"hits": [], "errors": [], "is_blocked": False})
        self.lock = threading.Lock()
        self.threshold = threat_threshold

    def update_state(self, ip, is_error):
        """
        Registers an inbound event and prunes historical entries older than 60 seconds.
        Returns True if the IP is already marked blocked.
        """
        now = time.time()
        
        with self.lock:
            data = self.ip_data[ip]
            
            if data["is_blocked"]:
                return True
            
            # 1. Append the raw timestamps
            data["hits"].append(now)
            if is_error:
                data["errors"].append(now)
            
            # 2. --- ROLLING 60-SECOND SLIDING WINDOW CLEANUP ---
            # Prune elements older than 60 seconds from both arrays simultaneously
            data["hits"] = [t for t in data["hits"] if now - t < 60]
            data["errors"] = [t for t in data["errors"] if now - t < 60]
            
            return False

    def get_threat_score(self, ip):
        """
        Calculates a real-time sliding threat score.
        Normal Hits = 1 point. Errors = 2 points.
        """
        with self.lock:
            data = self.ip_data[ip]
            
            total_hits = len(data["hits"])
            error_count = len(data["errors"])
            
            # Isolate normal requests by subtracting error events from the total
            normal_hits = total_hits - error_count
            
            # Calculate final score based on active 60s windows
            score = (normal_hits * 1) + (error_count * 2)
            return score

    def mark_blocked(self, ip):
        """Flags an IP address as explicitly blocked inside memory."""
        with self.lock:
            self.ip_data[ip]["is_blocked"] = True
