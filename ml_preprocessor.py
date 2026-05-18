import json
import os
import pandas as pd
from collections import defaultdict

def extract_historical_features(log_file):
    """
    Mines raw Sentry event logs and transforms them into numerical 
    behavioral profiles for Machine Learning model processing.
    """
    if not os.path.exists(log_file):
        print(f"[X] Preprocessor Error: Target data file '{log_file}' not found.")
        return None

    # Map profile states cleanly
    ip_stats = defaultdict(lambda: {
        "total_hits": 0,
        "error_hits": 0,
        "unique_paths": set(),
        "sensitive_hits": 0
    })

    print(f"[*] Parsing historical records from {log_file}...")
    
    with open(log_file, "r") as f:
        for line in f:
            if not line.strip():
                continue
            try:
                entry = json.loads(line)
                
                # We only want to profile external traffic markers
                if entry.get("type") == "SECURITY_EVENT" or entry.get("type") == "METRIC_UPDATE":
                    details = entry.get("details") if "details" in entry else entry
                    ip = details.get("ip")
                    if not ip: 
                        continue
                    
                    ip_stats[ip]["total_hits"] += 1
                    if details.get("is_error") or str(details.get("status")).startswith(('4', '5')):
                        ip_stats[ip]["error_hits"] += 1
                    
                    request_path = details.get("request", "")
                    ip_stats[ip]["unique_paths"].add(request_path)
                    
                    # Track targeting against known sensitive server spaces
                    sensitive_footprints = ["/.env", "/phpmyadmin", "/wp-admin", "/manager", "/setup"]
                    if any(marker in request_path.lower() for marker in sensitive_footprints):
                        ip_stats[ip]["sensitive_hits"] += 1
            except Exception as e:
                continue

    # Serialize structured profiles into vectors
    processed_profiles = []
    for ip, stats in ip_stats.items():
        total = stats["total_hits"]
        if total == 0:
            continue
            
        processed_profiles.append({
            "ip": ip,
            "error_rate": stats["error_hits"] / total,
            "path_diversity": len(stats["unique_paths"]),
            "sensitive_ratio": stats["sensitive_hits"] / total,
            "total_volume": total
        })

    df = pd.DataFrame(processed_profiles)
    return df

if __name__ == "__main__":
    df = extract_historical_features("sentry_events.log")
    if df is not None and not df.empty:
        print("\n--- ML Feature Set Profile Samples ---")
        print(df.sort_values(by="sensitive_ratio", ascending=False).head(5))
        
        # Save dataset matrix locally
        df.to_csv("sentry_ml_features.csv", index=False)
        print("\n[✓] Structured dataset matrix locked to sentry_ml_features.csv")
    else:
        print("[X] Process aborted: Insufficient profiling metrics gathered.")
