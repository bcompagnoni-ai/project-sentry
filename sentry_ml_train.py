import pandas as pd
from sklearn.ensemble import IsolationForest
import joblib
import os

def train_sentry_ai(csv_file):
    if not os.path.exists(csv_file):
        print(f"[X] Training Error: Feature matrix dataset '{csv_file}' is missing.")
        return

    # 1. Load the dataset engineered in Step 1
    df = pd.read_csv(csv_file)
    if df.empty:
        print("[X] Training Error: Feature dataset is empty.")
        return

    # 2. Isolate numerical mathematical vectors for training
    features = ['error_rate', 'path_diversity', 'sensitive_ratio', 'total_volume']
    X = df[features]

    # 3. Initialize the Isolation Forest
    # contamination=0.05 targets the top 5% most anomalous behavioral patterns
    model = IsolationForest(n_estimators=100, contamination=0.05, random_state=42)
    
    print(f"[*] Extracting patterns. Training model across {len(df)} unique IP profiles...")
    
    # 4. Fit the data model to extract historical variance
    model.fit(X)

    # 5. Serialize the brain payload to disk
    model_output = 'sentry_ai_model.pkl'
    joblib.dump(model, model_output)
    print(f"[✓] Intelligence Model trained and compiled successfully as: {model_output}")

    # 6. Preview what the AI considers a stealth anomaly
    df['anomaly_score'] = model.predict(X) 
    # Isolation Forest outputs: -1 for an outlier/anomaly, 1 for normal data
    anomalies = df[df['anomaly_score'] == -1]
    
    print(f"\n[!] Sentry AI Profile Engine flagged {len(anomalies)} stealth threats from history.")
    if not anomalies.empty:
        print(anomalies.sort_values(by="total_volume", ascending=False).head(3))

if __name__ == "__main__":
    train_sentry_ai("sentry_ml_features.csv")
