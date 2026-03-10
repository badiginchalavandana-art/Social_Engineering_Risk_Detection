================================================================
  SERD ML PROJECT
  Social Engineering Risk Detector — Machine Learning System
  Version 4.0  |  Python + Scikit-learn + Flask + Dashboard
================================================================

WHAT IS THIS?
─────────────
A complete end-to-end ML system that:
  1. Generates a 1,000-message labeled dataset
  2. Trains 4 ML classifiers + an ensemble model
  3. Exposes a REST API via Flask
  4. Connects to a live cybersecurity dashboard

PROJECT STRUCTURE
─────────────────
serd-ml-project/
├── dataset.py           ← Step 1: Build & save dataset (CSV)
├── train_model.py       ← Step 2: Train ML models, save artifacts
├── app.py               ← Step 3: Flask REST API backend
├── dashboard.html       ← Step 4: Live dashboard (open in browser)
├── requirements.txt     ← Python dependencies
├── README.txt           ← This file
│
│   (Generated after running the scripts)
├── serd_dataset.csv         ← 1,000 labeled messages
├── serd_dataset_stats.txt   ← Dataset statistics
├── serd_model.pkl           ← Trained ML model (best)
├── serd_vectorizer.pkl      ← TF-IDF vectorizer
├── serd_hcf.pkl             ← Hand-crafted features extractor
├── serd_report.txt          ← Full training report
├── confusion_matrix.png     ← Confusion matrix plot
└── roc_curve.png            ← ROC curves (all models)

QUICK START (3 steps)
─────────────────────

STEP 1 — Install dependencies
  Open Command Prompt or PowerShell in this folder, then run:

    pip install -r requirements.txt

STEP 2 — Build dataset + train model
  (Run both in sequence)

    python dataset.py
    python train_model.py

  This will:
    • Create serd_dataset.csv with 1,000 messages
    • Train Logistic Regression, Random Forest, Gradient Boosting, SVM
    • Build a Voting Ensemble
    • Save the best model to serd_model.pkl
    • Print a full accuracy report

STEP 3 — Start the API + open dashboard
  In one terminal window:

    python app.py

  Then open dashboard.html in your browser.
  You'll see the green "● API ONLINE" indicator in the top bar.

STEP 4 — Try it out
  • Paste any SMS or message into the scanner
  • Click "Analyze with ML"
  • The dashboard sends it to the Flask API
  • The ML model returns: scam probability, risk level, attack type, keywords
  • The result appears live in the dashboard

NOTE: If app.py is NOT running, the dashboard still works using a
built-in rule-based fallback engine — results are marked "⚠ API offline".

MACHINE LEARNING DETAILS
─────────────────────────

Dataset:
  • 500 scam messages (label = 1)
      - Phishing, Impersonation, Lottery, Job Scam, UPI Fraud, Govt Impersonation
  • 500 legitimate messages (label = 0)
      - Real bank alerts, e-commerce orders, HR, utility bills, travel bookings

Feature Engineering:
  • TF-IDF on cleaned text (unigrams + bigrams, 8,000 features)
  • 42 hand-crafted features:
      - Scam keyword flags (35 keywords)
      - Caps word count, exclamation count, URL presence
      - Digit count, word count, char length, total keyword hits

Models Trained:
  ┌─────────────────────┬──────────────────────────────────────────┐
  │ Logistic Regression │ L2 regularised, class-balanced           │
  │ Random Forest       │ 200 trees, max_depth=20, balanced        │
  │ Gradient Boosting   │ 150 estimators, learning_rate=0.1        │
  │ SVM (LinearSVC)     │ Calibrated for probability output        │
  │ Ensemble            │ Soft-voting across all 4 models          │
  └─────────────────────┴──────────────────────────────────────────┘

Evaluation:
  • 80/20 stratified train/test split
  • 5-fold cross-validation
  • Accuracy, F1-score (weighted), ROC-AUC
  • Confusion matrix, classification report

Expected Performance (on this dataset):
  • Accuracy  : ~95–98%
  • F1-Score  : ~95–98%
  • ROC-AUC   : ~97–99%

API ENDPOINTS
─────────────
  GET  http://localhost:5000/            → Health check
  POST http://localhost:5000/predict     → Predict single message
       Body: {"message": "text here"}
  POST http://localhost:5000/batch       → Batch predict (up to 100)
       Body: {"messages": ["msg1", "msg2"]}
  GET  http://localhost:5000/stats       → Model stats + report
  GET  http://localhost:5000/model-info  → Model type + keywords

DASHBOARD FEATURES
──────────────────
  • 5 KPI cards (total threats, high risk, medium risk, phishing, blocked)
  • ML Scanner: paste any message → instant scam probability
  • Batch mode: analyze multiple messages at once
  • 3 charts: risk distribution bar, attack type doughnut, threats over time line
  • High-risk alert table with pagination
  • Top fraud keyword frequency bars
  • Model accuracy metrics panel
  • Sidebar filters: date, risk level, attack type, source, confidence
  • Live auto-refresh every 30 seconds
  • Fallback rule-based engine if API is offline

TECHNOLOGIES USED
──────────────────
  Python            Data processing & ML
  Scikit-learn      ML algorithms: LR, RF, GBM, SVM, VotingEnsemble
  Pandas + NumPy    Data manipulation
  Matplotlib        Confusion matrix, ROC curves
  Flask             REST API backend
  TF-IDF            Text feature extraction
  Chart.js          Interactive dashboard charts
  HTML/CSS/JS       Frontend dashboard (no framework)

WHAT MAKES THIS PROJECT STRONG
────────────────────────────────
  ✓ Real ML pipeline — not just keyword matching
  ✓ Ensemble model — combines 4 classifiers for best accuracy
  ✓ Feature engineering — TF-IDF + 42 hand-crafted features
  ✓ End-to-end connected — Python model → Flask API → Live dashboard
  ✓ Indian context — covers SBI, HDFC, IRCTC, Paytm, Aadhaar, TRAI
  ✓ Graceful degradation — works even when API is offline
  ✓ Production patterns — calibrated probabilities, cross-validation
  ✓ Research quality — confusion matrix, ROC curves, classification report

================================================================
  Made with Python + Scikit-learn + Flask + Chart.js
  SERD v4 — Social Engineering Risk Detector
================================================================
