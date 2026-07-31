# 🛡️ Attack Watch — Web Application Attack Detection System

A machine learning-powered system that detects **SQL Injection**, **XSS (Cross-Site Scripting)**, and **Brute Force** attacks in real time from web server logs, using a Random Forest classifier and a Flask-based monitoring dashboard.

---

## 📌 Overview

Attack Watch analyzes Apache access logs to identify malicious web traffic patterns and classify them into distinct attack categories. The system was built end-to-end — from generating labeled attack traffic in a controlled lab environment to training a classifier and deploying a live monitoring dashboard.

**Why this project matters:** Traditional signature-based Web Application Firewalls (WAFs) struggle with novel or obfuscated attack patterns. Attack Watch demonstrates how a supervised ML approach can learn to recognize attack signatures directly from log features, offering a lightweight, interpretable alternative for anomaly detection in web traffic.

---

## ⚙️ Key Features

- 🔍 **Multi-class attack detection** — classifies traffic as SQL Injection, XSS, Brute Force, or Normal
- 🌲 **Random Forest classifier** trained on engineered features extracted from raw Apache access logs
- 📊 **Flask dashboard** for real-time visualization of detected threats and traffic statistics
- 🧪 **Self-generated labeled dataset** — attack traffic created using DVWA (Damn Vulnerable Web Application) across multiple security levels, hosted on a local XAMPP environment
- 📈 Interactive charts for attack trends and classification breakdowns

---

## 🏗️ Architecture / Pipeline

```
DVWA (XAMPP) → Apache Access Logs → Log Parsing & Feature Engineering
     → Random Forest Model Training → Flask Dashboard (Live Detection & Visualization)
```

1. **Traffic Generation** — Simulated SQLi, XSS, and brute force attacks against DVWA at varying security levels to produce realistic, labeled log data
2. **Log Parsing** — Extracted and structured raw Apache access log entries
3. **Feature Engineering** — Derived features such as request patterns, payload characteristics, and request frequency
4. **Model Training** — Trained and evaluated a Random Forest classifier for multi-class attack detection
5. **Deployment** — Built a Flask web dashboard to visualize detections and system activity

---

## 🧰 Tech Stack

| Category | Tools |
|---|---|
| Language | Python |
| ML | Scikit-learn (Random Forest) |
| Web Framework | Flask |
| Visualization | Chart.js |
| Attack Simulation | DVWA, XAMPP, Apache |
| Data Handling | Pandas, NumPy |

---

## 🚀 Getting Started

### Prerequisites
- Python 3.8+
- XAMPP (for local Apache/MySQL environment, if regenerating data)

### Installation
```bash
git clone https://github.com/<your-username>/attack-watch.git
cd attack-watch
pip install -r requirements.txt
```

### Run the Dashboard
```bash
python app.py
```
Then open `http://localhost:5000` in your browser.

---

## 📊 Results

- Trained and validated a Random Forest model on self-generated, labeled Apache log data
- Achieved strong classification performance across all three attack categories 
- Dashboard provides live visualization of classified traffic for easier security monitoring
<img width="1364" height="718" alt="Screenshot 2026-07-16 180904" src="https://github.com/user-attachments/assets/f5ec7e40-9a0c-40e7-9e85-59b15a0f60d6" />
<img width="1364" height="709" alt="Screenshot 2026-07-16 180918" src="https://github.com/user-attachments/assets/3b8f88e4-33a0-4070-8036-68aecd2bb844" />
<img width="1354" height="716" alt="Screenshot 2026-07-16 180936" src="https://github.com/user-attachments/assets/4d10d488-483f-4c3d-8620-c8907f99c679" />
<img width="1355" height="716" alt="Screenshot 2026-07-16 180952" src="https://github.com/user-attachments/assets/b3b4ce37-0b07-4978-a4d4-4e37f2e1daa4" />

<img width="1364" height="717" alt="Screenshot 2026-07-16 181009" src="https://github.com/user-attachments/assets/cf2b2fd4-4a5f-44fc-aa01-0fe54e1d3cd9" />



---

## 🔮 Future Enhancements

- Extend detection to additional attack types (e.g., CSRF, Command Injection)
- Incorporate deep learning models for improved detection of obfuscated payloads
- Add real-time alerting (email/Slack notifications)
- Deploy on cloud infrastructure for scalable, production-grade monitoring

---

## 👩‍💻 Author

**Mohanapriya M**
Final-year Cybersecurity Student | Cybersecurity Enthusiast


---

## 📄 License

This project is for academic and educational purposes.
