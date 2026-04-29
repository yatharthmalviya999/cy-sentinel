# 🛡️ CyberSentinel

> **AI-Powered Phishing Detection System** — Real-time browser protection using XGBoost + SHAP explainability.

CyberSentinel is a complete phishing detection pipeline featuring a machine learning backend (XGBoost classifier with SHAP explanations), a Flask REST API, and a Chrome browser extension that scans URLs in real-time.

---

## 🏗️ Architecture

```
┌─────────────────┐     ┌─────────────────┐
│ Browser Extension│────▶│   Flask API     │
│  (Chrome MV3)   │◀────│  /predict       │
└─────────────────┘     └────────┬────────┘
                                 │
                    ┌────────────┼────────────┐
                    ▼            ▼            ▼
              ┌──────────┐ ┌──────────┐ ┌──────────┐
              │   URL    │ │  WHOIS/  │ │   Web    │
              │ Analysis │ │   DNS    │ │ Behavior │
              └────┬─────┘ └────┬─────┘ └────┬─────┘
                   └────────────┼─────────────┘
                                ▼
                    ┌────────────────────┐
                    │  XGBoost Classifier│
                    │   + SHAP Explainer │
                    └────────┬───────────┘
                             ▼
                    ┌────────────────────┐
                    │  Risk Score (0-100)│
                    │  ✅ Safe │ ⚠ Warn │ 🚫 Block │
                    └────────────────────┘
```

## ✨ Features

- **40+ URL features** extracted from URL structure (no network needed)
- **WHOIS/DNS analysis** for domain age and DNS record validation
- **Web behavior analysis** detecting fake login forms, redirect chains, external scripts
- **XGBoost classifier** trained on 2000+ URLs with >90% accuracy
- **SHAP explanations** — human-readable reasons for every prediction
- **Chrome extension** with premium dark UI, animated risk gauge, and scan history
- **Block page** — full-screen warning with "proceed anyway" option

## 📁 Project Structure

```
CyberSentinel/
├── data/                    # Training data
│   ├── generate_dataset.py  # Synthetic dataset generator
│   └── dataset.csv          # Generated training data
├── features/                # Feature extraction
│   ├── url_features.py      # URL structural analysis (40+ features)
│   ├── whois_features.py    # WHOIS/DNS features
│   ├── web_features.py      # Webpage behavior analysis
│   └── extract_all.py       # Combined feature pipeline
├── model/                   # ML model
│   ├── train.py             # XGBoost training script
│   ├── model.pkl            # Trained model
│   ├── explainer.pkl        # SHAP explainer
│   └── metadata.json        # Model metrics
├── api/                     # REST API
│   └── app.py               # Flask server
├── extension/               # Chrome extension
│   ├── manifest.json        # Manifest V3
│   ├── background.js        # Service worker
│   ├── popup.html/css/js    # Extension popup UI
│   ├── blocked.html         # Block warning page
│   └── icons/               # Extension icons
├── requirements.txt         # Python dependencies
└── README.md
```

## 🚀 Quick Start

### 1. Set Up Python Environment

```bash
cd CyberSentinel
python3 -m venv venv
source venv/bin/activate    # macOS/Linux
pip install -r requirements.txt
```

### 2. Generate Dataset & Train Model

```bash
python data/generate_dataset.py
python model/train.py
```

You should see output like:
```
🛡️  CyberSentinel — Model Training
📊 Loaded dataset: 2000 samples
🔍 Extracting features...
🚀 Training XGBoost classifier...
📊 Accuracy: 95.25%
🎉 Training complete!
```

### 3. Start the API Server

```bash
python api/app.py
```

The API will be available at `http://localhost:5000`.

### 4. Test the API

```bash
# Test a safe URL
curl -X POST http://localhost:5000/predict \
  -H "Content-Type: application/json" \
  -d '{"url": "https://www.google.com/search?q=test"}'

# Test a suspicious URL
curl -X POST http://localhost:5000/predict \
  -H "Content-Type: application/json" \
  -d '{"url": "http://192.168.1.1/login/verify/account"}'
```

### 5. Install Chrome Extension

1. Open Chrome → `chrome://extensions/`
2. Enable **Developer mode** (toggle in top-right)
3. Click **Load unpacked**
4. Select the `extension/` folder
5. The CyberSentinel shield icon appears in your toolbar!

## 🔌 API Endpoints

| Method | Endpoint    | Description              |
|--------|-------------|--------------------------|
| POST   | `/predict`  | Analyze a single URL     |
| POST   | `/batch`    | Analyze multiple URLs    |
| GET    | `/health`   | Health check             |

### Request Format
```json
{
  "url": "https://example.com",
  "use_whois": false,
  "use_web": false
}
```

### Response Format
```json
{
  "url": "https://example.com",
  "score": 12,
  "probability": 0.12,
  "label": "safe",
  "verdict": "safe",
  "reasons": [
    {"text": "Uses HTTPS encryption", "impact": "safe", "strength": 0.45},
    {"text": "Uses a common, trusted top-level domain", "impact": "safe", "strength": 0.32}
  ]
}
```

## 🧠 Tech Stack

| Component         | Technology                        |
|--------------------|-----------------------------------|
| ML Model          | XGBoost                           |
| Explainability    | SHAP (TreeExplainer)              |
| Backend API       | Flask + Flask-CORS                |
| Feature Extraction| URL parsing, python-whois, dnspython, BeautifulSoup |
| Browser Extension | Chrome Manifest V3                |
| Data Processing   | pandas, scikit-learn, NumPy       |

## 📊 Model Performance

| Metric    | Score  |
|-----------|--------|
| Accuracy  | ~95%   |
| Precision | ~94%   |
| Recall    | ~96%   |
| F1 Score  | ~95%   |

## 📝 License

MIT License — feel free to use for educational and portfolio purposes.
