"""
app.py
-------
Step 4 of the pipeline: serves the interactive dashboard at
http://127.0.0.1:5000, reading whatever labeled CSV predict.py
(or the original pipeline) produced.

Run:
    pip install -r requirements.txt
    python app.py
"""

from flask import Flask, jsonify, render_template
import pandas as pd
import os

app = Flask(__name__)

DATA_PATH = os.path.join(os.path.dirname(__file__), "logs", "web_attack_logs.csv")


def load_data():
    df = pd.read_csv(DATA_PATH)
    df["ts"] = pd.to_datetime(df["Timestamp"], format="%d/%b/%Y:%H:%M:%S %z")
    df["hour"] = df["ts"].dt.floor("h")
    return df


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/summary")
def api_summary():
    df = load_data()
    total = len(df)
    attacks = int((df["Prediction"] == "Attack").sum())
    normal = total - attacks
    unique_ips = int(df["IP"].nunique())
    attacker_ips = int(df.loc[df["Prediction"] == "Attack", "IP"].nunique())
    time_span = {
        "start": df["ts"].min().isoformat(),
        "end": df["ts"].max().isoformat(),
    }
    return jsonify({
        "total_requests": total,
        "attack_count": attacks,
        "normal_count": normal,
        "attack_rate": round(attacks / total * 100, 1) if total else 0,
        "unique_ips": unique_ips,
        "attacker_ips": attacker_ips,
        "time_span": time_span,
    })


@app.route("/api/attack-types")
def api_attack_types():
    df = load_data()
    counts = df["Attack Type"].value_counts().to_dict()
    return jsonify([{"type": k, "count": int(v)} for k, v in counts.items()])


@app.route("/api/timeline")
def api_timeline():
    df = load_data()
    grouped = (
        df.groupby(["hour", "Prediction"]).size().unstack(fill_value=0).reset_index()
    )
    grouped["hour"] = grouped["hour"].astype(str)
    for col in ["Attack", "Normal"]:
        if col not in grouped.columns:
            grouped[col] = 0
    return jsonify(grouped[["hour", "Attack", "Normal"]].to_dict(orient="records"))


@app.route("/api/top-ips")
def api_top_ips():
    df = load_data()
    attackers = df[df["Prediction"] == "Attack"]
    top = (
        attackers.groupby("IP")
        .agg(requests=("IP", "size"), types=("Attack Type", lambda x: ", ".join(sorted(set(x)))))
        .sort_values("requests", ascending=False)
        .head(10)
        .reset_index()
    )
    return jsonify(top.to_dict(orient="records"))


@app.route("/api/status-codes")
def api_status_codes():
    df = load_data()
    counts = df["Status"].value_counts().to_dict()
    return jsonify([{"status": str(k), "count": int(v)} for k, v in counts.items()])


@app.route("/api/logs")
def api_logs():
    """Returns ALL log rows (not truncated), newest first."""
    df = load_data().sort_values("ts", ascending=False)
    cols = ["Timestamp", "IP", "Method", "URL", "Status", "Size", "Prediction", "Attack Type"]
    return jsonify(df[cols].to_dict(orient="records"))


if __name__ == "__main__":
    app.run(debug=True, port=5000)
