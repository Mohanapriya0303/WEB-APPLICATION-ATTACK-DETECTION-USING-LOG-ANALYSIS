# Web Attack Detection Using Log Analysis

A complete pipeline: raw Apache access log → engineered features → trained
Random Forest classifier → labeled predictions → interactive local dashboard.
Built to match the flow of a real DVWA/XAMPP log-analysis project.

## Pipeline overview

```
access.log  ──preprocess.py──▶  preprocessed_logs.csv   (feature engineering only, for inspection)
access.log  ──train_model.py─▶  models/model.pkl         (trained on labeled web_attack_logs.csv)
access.log  ──predict.py─────▶  web_attack_logs.csv       (model-labeled, feeds the dashboard)
web_attack_logs.csv ──app.py─▶  http://127.0.0.1:5000     (dashboard)
```

`generate_logs.py` is an optional helper that synthesizes DVWA-style
normal + attack traffic if you want to re-run the whole thing without a
live XAMPP/DVWA setup.

## Setup (VS Code)

1. Unzip and open the folder in VS Code.
2. Open a terminal, create a virtual environment (recommended):
   ```bash
   python -m venv venv
   ```
   Activate: `venv\Scripts\activate` (Windows) or `source venv/bin/activate` (macOS/Linux)
3. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```

## Running the pipeline

A trained model (`models/model.pkl`) and a labeled `data/web_attack_logs.csv`
are already included, so you can skip straight to step 4 if you just want
the dashboard. To rebuild everything from scratch:

**1. (Optional) Generate synthetic traffic**
```bash
python generate_logs.py --output data/access.log --count 500
```

**2. Preprocess — parse the raw log and engineer features**
```bash
python preprocess.py --input data/access.log --output data/preprocessed_logs.csv
```
This is mainly for inspecting the feature set; it doesn't require labels.

**3. Train — fit the Random Forest on labeled data**
```bash
python train_model.py --input data/web_attack_logs.csv
```
Trains on `Attack Type` labels, prints accuracy + classification report,
saves `models/model.pkl` and `models/confusion_matrix.png`.

Note: this needs a CSV that already has `Prediction`/`Attack Type` columns
(ground-truth labels) — that's what makes it training data rather than raw
traffic. `data/web_attack_logs.csv` ships with labels for this reason.

**4. Predict — label new raw traffic with the trained model**
```bash
python predict.py --input data/access.log --output data/web_attack_logs.csv
```
This overwrites `web_attack_logs.csv` with fresh model predictions.

**5. Launch the dashboard**
```bash
python app.py
```
Open **http://127.0.0.1:5000**.

## What the model looks at

Engineered per-request from the URL, method, status, and size — no raw
signatures are hardcoded as "the answer," they're inputs the Random Forest
learns weights for:

| Feature | What it captures |
|---|---|
| `url_length` | Long URLs often carry payloads |
| `num_params`, `num_special_chars` | Quote/bracket/percent-encoding density |
| `has_sql_keyword` | UNION/SELECT/OR 1=1/etc. patterns |
| `has_xss_keyword` | `<script>`, `onerror=`, `alert(`, etc. |
| `has_traversal_keyword` | `../`, `etc/passwd`, etc. |
| `is_login_path` | Request targets a login/auth endpoint |
| `is_post` | POST vs GET |
| `status_code`, `response_size` | Server response signals |
| `requests_last_10s` | Requests from the same IP in the last 10s (brute-force signal) |

On the current dataset the model reaches ~99% test accuracy — expected,
since DVWA attack payloads are quite distinct from normal browsing traffic;
treat this as a learning/demo baseline rather than a production detector.

## Dashboard features
- KPI summary (total requests, attack rate, unique/attacking IPs)
- Hourly Normal vs Attack timeline
- Attack type distribution
- HTTP status code breakdown
- Top attacking IPs
- **All logs** table — every parsed request, with search (IP/URL), a
  Prediction filter, and pagination (50 rows/page)

## Project structure
```
attack-detection-project/
├── features.py              # shared log parser + feature engineering
├── preprocess.py            # raw log -> feature CSV
├── train_model.py           # trains + evaluates the classifier
├── predict.py                # labels new raw logs with the trained model
├── generate_logs.py          # optional synthetic traffic generator
├── app.py                    # Flask dashboard
├── requirements.txt
├── data/
│   ├── access.log             # raw Apache combined-format log
│   ├── preprocessed_logs.csv  # engineered features (from preprocess.py)
│   └── web_attack_logs.csv    # labeled data (training input / dashboard input)
├── models/
│   ├── model.pkl               # trained RandomForest + feature list
│   ├── confusion_matrix.png    # evaluation plot
│   └── feature_importance.json
├── templates/
│   └── index.html
└── static/
    ├── style.css
    └── dashboard.js
```

## Troubleshooting
- **Port in use:** change `port=5000` in `app.py`.
- **`ModuleNotFoundError`:** confirm your virtual environment is active, then `pip install -r requirements.txt` again.
- **`train_model.py` errors on labels:** it needs `Prediction`/`Attack Type` columns present — that's what makes a CSV "labeled" rather than raw traffic.
- **Log lines being dropped in preprocess/predict:** the parser expects the standard Apache *combined* log format; check that quotes and brackets in your log lines aren't malformed.
