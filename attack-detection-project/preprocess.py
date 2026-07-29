"""
preprocess.py
--------------
Step 1 of the pipeline: parse the raw Apache access.log and build a
feature-engineered dataset.

Usage:
    python preprocess.py --input data/access.log --output data/preprocessed_logs.csv
"""

import argparse
from features import parse_access_log, engineer_features


def main():
    parser = argparse.ArgumentParser(description="Parse access.log into engineered features")
    parser.add_argument("--input", default="data/access.log", help="Path to raw Apache access.log")
    parser.add_argument("--output", default="data/preprocessed_logs.csv", help="Path to write the CSV")
    args = parser.parse_args()

    print(f"[preprocess] Reading raw log: {args.input}")
    df = parse_access_log(args.input)
    print(f"[preprocess] Parsed {len(df)} valid log lines")

    if df.empty:
        print("[preprocess] No valid log lines found — check the log format.")
        return

    result, feature_cols = engineer_features(df)
    keep_cols = ["timestamp", "IP", "Method", "URL", "Status", "Size"] + feature_cols
    result[keep_cols].to_csv(args.output, index=False)
    print(f"[preprocess] Wrote {len(result)} rows x {len(feature_cols)} features -> {args.output}")


if __name__ == "__main__":
    main()
