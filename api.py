from fastapi import FastAPI, Security, HTTPException, status
from fastapi.security.api_key import APIKeyHeader
from fastapi.middleware.cors import CORSMiddleware
import json
import os
from dotenv import load_dotenv

load_dotenv()
EXPECTED_KEY = os.getenv("SENTRY_API_KEY", "my_secret_key_2026")
SENTRY_LOG = "sentry_events.log"

app = FastAPI(title="The Sentry Project Secured API v2")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["GET"],
    allow_headers=["*"],
)

api_key_header = APIKeyHeader(name="X-Sentry-Token", auto_error=False)

def verify_token(api_key: str = Security(api_key_header)):
    if api_key != EXPECTED_KEY:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Access Denied: Invalid Security Token."
        )
    return api_key

@app.get("/status")
def get_sentry_status(token: str = Security(verify_token)):
    """Returns aggregated summaries and the last 30 log events."""
    if not os.path.exists(SENTRY_LOG):
        return {"error": "Event database stream missing."}
    
    try:
        with open(SENTRY_LOG, "r") as f:
            lines = f.readlines()
            
        # Isolate the trailing 30 lines for the log component
        recent_lines = lines[-30:]
        events = [json.loads(line.strip()) for line in recent_lines if line.strip()]
        
        # --- PRE-AGGREGATION ENGINE FOR DASHBOARD ---
        total_events_processed = len(lines)
        security_events_count = 0
        latest_cpu = 0.0
        latest_ram = 0.0
        
        # Scan the active history to pull current summaries
        for line in reversed(lines[-100:]):  # Scan last 100 entries for metric state
            try:
                data = json.loads(line.strip())
                if data.get("type") in ["SECURITY_EVENT", "AUTO_BLOCK_ACTION"]:
                    security_events_count += 1
                elif data.get("type") == "HEARTBEAT" and latest_cpu == 0.0:
                    latest_cpu = data.get("cpu_usage_pct", 0.0)
                    latest_ram = data.get("ram_usage_pct", 0.0)
            except:
                continue

        return {
            "server_status": "ONLINE",
            "telemetry_summary": {
                "total_historical_events": total_events_processed,
                "recent_incident_load": security_events_count,
                "current_vps_cpu_pct": latest_cpu,
                "current_vps_ram_pct": latest_ram
            },
            "recent_events": events
        }
    except Exception as e:
        return {"error": f"Failed to parse event stream: {str(e)}"}

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
