"""
train_model.py
----------------
Step 2 of the pipeline: train a Random Forest classifier to detect
attack type (Normal / SQL Injection / Cross Site Scripting / Brute Force)
from request features.

Trains on data/web_attack_logs.csv, which must have the columns:
    Timestamp, IP, Method, URL, Status, Size, Prediction, Attack Type

Usage:
    python train_model.py --input data/web_attack_logs.csv
"""

import argparse
import json
import pickle
import pandas as pd
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix, ConfusionMatrixDisplay, accuracy_score

from features import engineer_features


def main():
    parser = argparse.ArgumentParser(description="Train the attack-type classifier")
    parser.add_argument("--input", default="data/web_attack_logs.csv", help="Labeled CSV to train on")
    parser.add_argument("--model-out", default="models/model.pkl")
    parser.add_argument("--report-out", default="models/confusion_matrix.png")
    args = parser.parse_args()

    print(f"[train] Loading labeled data: {args.input}")
    df = pd.read_csv(args.input)
    df["ts"] = pd.to_datetime(df["Timestamp"], format="%d/%b/%Y:%H:%M:%S %z")

    result, feature_cols = engineer_features(df)
    X = result[feature_cols]
    y = result["Attack Type"]

    print(f"[train] {len(X)} samples, {len(feature_cols)} features, classes: {sorted(y.unique())}")

    stratify = y if y.value_counts().min() >= 2 else None
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.25, random_state=42, stratify=stratify
    )

    clf = RandomForestClassifier(n_estimators=200, max_depth=12, random_state=42, class_weight="balanced")
    clf.fit(X_train, y_train)

    y_pred = clf.predict(X_test)
    acc = accuracy_score(y_test, y_pred)
    print(f"[train] Test accuracy: {acc:.4f}")
    print(classification_report(y_test, y_pred, zero_division=0))

    labels = sorted(y.unique())
    cm = confusion_matrix(y_test, y_pred, labels=labels)
    fig, ax = plt.subplots(figsize=(6, 5))
    ConfusionMatrixDisplay(confusion_matrix=cm, display_labels=labels).plot(ax=ax, cmap="Blues", xticks_rotation=30)
    plt.tight_layout()
    plt.savefig(args.report_out, dpi=150)
    print(f"[train] Saved confusion matrix -> {args.report_out}")

    with open(args.model_out, "wb") as f:
        pickle.dump({"model": clf, "feature_cols": feature_cols, "classes": labels}, f)
    print(f"[train] Saved trained model -> {args.model_out}")

    importances = sorted(zip(feature_cols, clf.feature_importances_), key=lambda x: -x[1])
    with open("models/feature_importance.json", "w") as f:
        json.dump([{"feature": k, "importance": round(float(v), 4)} for k, v in importances], f, indent=2)
    print("[train] Top features:")
    for k, v in importances[:5]:
        print(f"    {k}: {v:.4f}")


if __name__ == "__main__":
    main()
