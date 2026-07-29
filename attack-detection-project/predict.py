"""
predict.py
-----------
Step 3 of the pipeline: load the trained model and label a raw
access.log, producing the CSV the dashboard (app.py) reads.

Usage:
    python predict.py --input data/access.log --output data/web_attack_logs.csv
"""

import argparse
import pickle
import pandas as pd

from features import parse_access_log, engineer_features


def main():
    parser = argparse.ArgumentParser(description="Label a raw access.log with the trained model")
    parser.add_argument("--input", default="data/access.log", help="Path to raw Apache access.log")
    parser.add_argument("--output", default="data/web_attack_logs.csv", help="Path to write labeled CSV")
    parser.add_argument("--model", default="models/model.pkl", help="Path to trained model.pkl")
    args = parser.parse_args()

    print(f"[predict] Loading model: {args.model}")
    with open(args.model, "rb") as f:
        bundle = pickle.load(f)
    clf, feature_cols = bundle["model"], bundle["feature_cols"]

    print(f"[predict] Parsing raw log: {args.input}")
    df = parse_access_log(args.input)
    print(f"[predict] Parsed {len(df)} requests")

    result, _ = engineer_features(df)
    X = result[feature_cols]

    result["Attack Type"] = clf.predict(X)
    result["Prediction"] = result["Attack Type"].apply(lambda t: "Normal" if t == "Normal" else "Attack")

    out_cols = ["timestamp", "IP", "Method", "URL", "Status", "Size", "Prediction", "Attack Type"]
    out = result[out_cols].rename(columns={"timestamp": "Timestamp"})
    out.to_csv(args.output, index=False)

    counts = out["Attack Type"].value_counts().to_dict()
    print(f"[predict] Wrote {len(out)} labeled rows -> {args.output}")
    print(f"[predict] Breakdown: {counts}")


if __name__ == "__main__":
    main()
