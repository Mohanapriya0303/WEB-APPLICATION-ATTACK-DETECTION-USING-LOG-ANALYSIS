"""
features.py
------------
Shared log parsing + feature engineering used by preprocess.py,
train_model.py, and predict.py. Keeping this logic in one place
guarantees training and prediction see identical features.
"""

import re
import pandas as pd
import numpy as np
from urllib.parse import unquote

# --- Raw Apache "combined" access log line parser -------------------------

LOG_PATTERN = re.compile(
    r'(?P<ip>\S+) \S+ \S+ \[(?P<timestamp>[^\]]+)\] '
    r'"(?P<method>[A-Z]+) (?P<url>\S+) \S+" '
    r'(?P<status>\d+) (?P<size>\S+) '
    r'"(?P<referer>[^"]*)" "(?P<user_agent>[^"]*)"'
)


def parse_access_log(path):
    """Parse a raw Apache access.log file into a DataFrame of requests."""
    rows = []
    with open(path, "r", errors="ignore") as f:
        for line in f:
            m = LOG_PATTERN.search(line)
            if not m:
                continue
            d = m.groupdict()
            d["size"] = 0 if d["size"] == "-" else int(d["size"])
            d["status"] = int(d["status"])
            rows.append(d)
    df = pd.DataFrame(rows)
    if df.empty:
        return df
    df["ts"] = pd.to_datetime(df["timestamp"], format="%d/%b/%Y:%H:%M:%S %z")
    df = df.rename(columns={
        "ip": "IP", "method": "Method", "url": "URL",
        "status": "Status", "size": "Size",
    })
    return df


# --- Signature keyword lists ------------------------------------------------

SQLI_PATTERNS = [
    "union select", "union+select", "or 1=1", "or+1=1", "' or '", "' or 1",
    "--", "#", "information_schema", "sleep(", "benchmark(", "concat(",
    "%27", "%22", "drop table", "insert into", "update ", "select *",
]

XSS_PATTERNS = [
    "<script", "%3cscript", "onerror=", "onload=", "javascript:",
    "alert(", "%3c/script%3e", "<img", "<svg", "document.cookie",
]

TRAVERSAL_PATTERNS = ["../", "..%2f", "%2e%2e%2f", "etc/passwd", "boot.ini"]

LOGIN_PATH_HINTS = ["login", "auth", "brute", "signin"]


def _contains_any(text, patterns):
    return int(any(p in text for p in patterns))


def _count_any(text, chars):
    return sum(text.count(c) for c in chars)


def engineer_features(df):
    """
    Build a numeric feature matrix from raw request fields.
    Expects columns: IP, Method, URL, Status, Size, and a datetime 'ts' column.
    Returns (feature_dataframe, feature_column_names).
    """
    df = df.copy()
    df["ts"] = pd.to_datetime(df["ts"])
    df = df.sort_values(["IP", "ts"]).reset_index(drop=True)

    url_decoded = df["URL"].astype(str).apply(unquote).str.lower()

    feats = pd.DataFrame(index=df.index)
    feats["url_length"] = url_decoded.str.len()
    feats["num_params"] = url_decoded.str.count("&") + (url_decoded.str.contains(r"\?").astype(int))
    feats["num_special_chars"] = url_decoded.apply(lambda u: _count_any(u, "\"'<>;=%()--"))
    feats["has_sql_keyword"] = url_decoded.apply(lambda u: _contains_any(u, SQLI_PATTERNS))
    feats["has_xss_keyword"] = url_decoded.apply(lambda u: _contains_any(u, XSS_PATTERNS))
    feats["has_traversal_keyword"] = url_decoded.apply(lambda u: _contains_any(u, TRAVERSAL_PATTERNS))
    feats["is_login_path"] = url_decoded.apply(lambda u: _contains_any(u, LOGIN_PATH_HINTS))
    feats["is_post"] = (df["Method"].astype(str).str.upper() == "POST").astype(int)
    feats["status_code"] = df["Status"].astype(int)
    feats["response_size"] = df["Size"].astype(int)

    # Requests from the same IP within the previous 10 seconds (brute-force signal)
    df["_epoch"] = df["ts"].astype("int64") // 10**9
    window_counts = []
    for ip, group in df.groupby("IP"):
        times = group["_epoch"].values
        counts = np.zeros(len(times), dtype=int)
        start = 0
        for i in range(len(times)):
            while times[i] - times[start] > 10:
                start += 1
            counts[i] = i - start + 1
        window_counts.append(pd.Series(counts, index=group.index))
    feats["requests_last_10s"] = pd.concat(window_counts).sort_index()

    feature_cols = list(feats.columns)
    result = pd.concat([df.drop(columns=["_epoch"]), feats], axis=1)
    return result, feature_cols
