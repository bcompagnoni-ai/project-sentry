import streamlit as st
import requests
import pandas as pd
import plotly.express as px
from datetime import datetime

# Page Configuration
st.set_page_config(
    page_title="The Sentry Project Observability Portal",
    page_icon="🛡️",
    layout="wide"
)

# Sidebar Configuration for API Secrets
st.sidebar.title("🔐 Access Control")
API_URL = st.sidebar.text_input("Sentry Gateway URL", value="http://YOUR_IONOS_IP:8000/status")
API_TOKEN = st.sidebar.text_input("Security Token", value="my_secret_key_2026", type="password")

st.title("🛡️ The Sentry Project — Phase 6 Portal")
st.subheader("Autonomous Threat Mitigation & System Observability Engine")
st.markdown("---")

@st.cache_data(ttl=5) # Cache data for 5 seconds to prevent rate-limiting your own API
def fetch_sentry_data(url, token):
    headers = {"X-Sentry-Token": token}
    try:
        response = requests.get(url, headers=headers, timeout=3)
        if response.status_code == 200:
            return response.json()
        elif response.status_code == 401:
            return {"error": "Unauthorized: Invalid Security Token."}
        else:
            return {"error": f"Server responded with code: {response.status_code}"}
    except requests.exceptions.RequestException as e:
        return {"error": f"Failed to connect to gateway: {str(e)}"}

# Fetch the raw data stream
if st.sidebar.button("Force Refresh Data") or 'data' not in st.session_state:
    data = fetch_sentry_data(API_URL, API_TOKEN)
else:
    data = fetch_sentry_data(API_URL, API_TOKEN)

# Handle API Connection Errors gracefully in the UI
if "error" in data:
    st.error(data["error"])
    st.info("💡 Please verify that your IONOS firewall allows Port 8000 traffic from your current IP and that your token is correct.")
else:
    # --- LEVEL 1: TELEMETRY METRIC CARDS ---
    summary = data.get("telemetry_summary", {})
    
    col1, col2, col3, col4 = st.columns(4)
    with col1:
        st.metric(label="Server Status", value=data.get("server_status", "UNKNOWN"), delta="ONLINE")
    with col2:
        st.metric(label="Total Log Events Handled", value=summary.get("total_historical_events", 0))
    with col3:
        st.metric(label="Active VPS CPU Usage", value=f"{summary.get('current_vps_cpu_pct', 0.0)}%")
    with col4:
        st.metric(label="Active VPS RAM Usage", value=f"{summary.get('current_vps_ram_pct', 0.0)}%")
        
    st.markdown("---")
    
    # --- LEVEL 2: DETAILED EVENT TRAIL ANALYSIS ---
    events = data.get("recent_events", [])
    
    if events:
        df = pd.DataFrame(events)
        
        # Split data into layout columns
        left_col, right_col = st.columns([1, 1])
        
        with left_col:
            st.subheader("📊 Event Type Distribution")
            # Draw a Plotly Pie Chart of incoming event types
            if 'type' in df.columns:
                type_counts = df['type'].value_counts().reset_index()
                type_counts.columns = ['Event Type', 'Count']
                fig = px.pie(type_counts, values='Count', names='Event Type', hole=0.4,
                             color_discrete_sequence=px.colors.sequential.RdBu)
                fig.update_layout(margin=dict(t=20, b=20, l=20, r=20), height=300)
                st.plotly_chart(fig, use_container_width=True)
            else:
                st.text("No event types found to map.")
            
        with right_col:
            st.subheader("🛡️ Recent Mitigations & Updates")
            # Filter specifically for security events or auto blocks
            if 'type' in df.columns:
                sec_events = df[df['type'].isin(['SECURITY_EVENT', 'METRIC_UPDATE', 'AI_BLOCK_ACTION', 'AUTO_BLOCK_ACTION'])]
                if not sec_events.empty:
                    # Support legacy structures and new hybrid key fields cleanly
                    display_cols = [c for c in ['timestamp', 'ip', 'final_score', 'score', 'request', 'status'] if c in sec_events.columns]
                    st.dataframe(
                        sec_events[display_cols].dropna(how='all'),
                        use_container_width=True,
                        hide_index=True
                    )
                else:
                    st.success("No active perimeter incidents caught in the trailing window.")
            else:
                st.info("Awaiting metric payload profiles...")
                
        # --- LEVEL 3: RAW DATA STREAM LOOK ---
        st.subheader("📋 Chronological Event Stream History")
        st.dataframe(df, use_container_width=True, hide_index=True)
        
    else:
        st.info("Connected to gateway, but the event log stream is currently empty.")
