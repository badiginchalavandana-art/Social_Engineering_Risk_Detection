"""
================================================================
SERD ML Project  –  Step 2: Model Training
================================================================
"""

import os, re, json, warnings
import numpy as np
import pandas as pd
import joblib
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import seaborn as sns
warnings.filterwarnings("ignore")

from sklearn.model_selection         import train_test_split, cross_val_score
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model            import LogisticRegression
from sklearn.ensemble                import RandomForestClassifier, GradientBoostingClassifier, VotingClassifier
from sklearn.svm                     import LinearSVC
from sklearn.calibration             import CalibratedClassifierCV
from sklearn.metrics                 import (
    accuracy_score, f1_score, classification_report,
    confusion_matrix, roc_auc_score, roc_curve
)
from scipy.sparse import hstack

# ── Import shared class from features.py ──────────────────────
from features import HandCraftedFeatures, SCAM_KEYWORDS

# ──────────────────────────────────────────────
# CONFIG
# ──────────────────────────────────────────────
DATASET_PATH    = "serd_dataset.csv"
MODEL_PATH      = "serd_model.pkl"
VECTORIZER_PATH = "serd_vectorizer.pkl"
HCF_PATH        = "serd_hcf.pkl"
REPORT_PATH     = "serd_report.txt"
PLOT_CM         = "confusion_matrix.png"
PLOT_ROC        = "roc_curve.png"

# ──────────────────────────────────────────────
# TEXT CLEANER
# ──────────────────────────────────────────────
def clean_text(text: str) -> str:
    text = str(text).lower()
    text = re.sub(r"http\S+|www\S+",   " URL ",    text)
    text = re.sub(r"\b\d{10,}\b",      " PHONE ",  text)
    text = re.sub(r"rs\.?\s*[\d,]+",   " AMOUNT ", text)
    text = re.sub(r"\b\d{6}\b",        " OTP ",    text)
    text = re.sub(r"[^a-z0-9\s]",      " ",        text)
    text = re.sub(r"\s+",              " ",        text)
    return text.strip()

# ──────────────────────────────────────────────
# LOAD & PREPARE DATA
# ──────────────────────────────────────────────
print("\n" + "=" * 55)
print("  SERD ML — Training Pipeline")
print("=" * 55)

if not os.path.exists(DATASET_PATH):
    print(f"[!] {DATASET_PATH} not found. Run  python dataset.py  first.")
    exit(1)

df = pd.read_csv(DATASET_PATH)
print(f"[✓] Loaded {len(df)} rows from {DATASET_PATH}")
print(f"    Label distribution:\n{df['label'].value_counts().to_string()}")

df["clean"] = df["message"].apply(clean_text)

X_raw   = df["message"].values
X_clean = df["clean"].values
y       = df["label"].values

# ──────────────────────────────────────────────
# TRAIN / TEST SPLIT
# ──────────────────────────────────────────────
X_raw_tr, X_raw_te, X_cl_tr, X_cl_te, y_tr, y_te = train_test_split(
    X_raw, X_clean, y,
    test_size=0.20, random_state=42, stratify=y
)
print(f"\n[✓] Split: {len(y_tr)} train / {len(y_te)} test")

# ──────────────────────────────────────────────
# FEATURE EXTRACTION
# ──────────────────────────────────────────────
print("\n[…] Extracting features…")

tfidf = TfidfVectorizer(ngram_range=(1, 2), max_features=8000, sublinear_tf=True, min_df=2)
X_tfidf_tr = tfidf.fit_transform(X_cl_tr)
X_tfidf_te = tfidf.transform(X_cl_te)

hcf = HandCraftedFeatures()          # class lives in features.py → pkl saves correctly
X_hcf_tr = hcf.fit_transform(X_raw_tr)
X_hcf_te = hcf.transform(X_raw_te)

X_tr = hstack([X_tfidf_tr, X_hcf_tr])
X_te = hstack([X_tfidf_te, X_hcf_te])
print(f"[✓] Feature shape: {X_tr.shape}")

# ──────────────────────────────────────────────
# MODELS
# ──────────────────────────────────────────────
models = {
    "Logistic Regression": LogisticRegression(
        C=5.0, max_iter=1000, class_weight="balanced", random_state=42
    ),
    "Random Forest": RandomForestClassifier(
        n_estimators=200, max_depth=20, min_samples_split=3,
        class_weight="balanced", random_state=42, n_jobs=-1
    ),
    "Gradient Boosting": GradientBoostingClassifier(
        n_estimators=150, learning_rate=0.1, max_depth=5, random_state=42
    ),
    "SVM (LinearSVC)": CalibratedClassifierCV(
        LinearSVC(C=1.0, max_iter=5000, class_weight="balanced", random_state=42)
    ),
}

# ──────────────────────────────────────────────
# TRAIN & EVALUATE
# ──────────────────────────────────────────────
results = {}
print("\n[…] Training and evaluating models…\n")

for name, clf in models.items():
    print(f"  ▶ {name}")
    clf.fit(X_tr, y_tr)
    y_pred = clf.predict(X_te)
    y_prob = clf.predict_proba(X_te)[:, 1]
    acc  = accuracy_score(y_te, y_pred)
    f1   = f1_score(y_te, y_pred, average="weighted")
    roc  = roc_auc_score(y_te, y_prob)
    cv   = cross_val_score(clf, X_tr, y_tr, cv=5, scoring="f1_weighted", n_jobs=-1)
    results[name] = dict(clf=clf, acc=acc, f1=f1, roc=roc,
                         cv_mean=cv.mean(), cv_std=cv.std(),
                         y_pred=y_pred, y_prob=y_prob)
    print(f"     Accuracy : {acc:.4f}  |  F1 : {f1:.4f}  |  ROC-AUC : {roc:.4f}")
    print(f"     CV F1    : {cv.mean():.4f} ± {cv.std():.4f}\n")

# Ensemble
print("  ▶ Ensemble (Soft Voting)")
ensemble = VotingClassifier(
    estimators=[(n, r["clf"]) for n, r in results.items()], voting="soft"
)
ensemble.fit(X_tr, y_tr)
y_pred_e = ensemble.predict(X_te)
y_prob_e = ensemble.predict_proba(X_te)[:, 1]
acc_e = accuracy_score(y_te, y_pred_e)
f1_e  = f1_score(y_te, y_pred_e, average="weighted")
roc_e = roc_auc_score(y_te, y_prob_e)
results["Ensemble"] = dict(clf=ensemble, acc=acc_e, f1=f1_e, roc=roc_e,
                           cv_mean=0, cv_std=0, y_pred=y_pred_e, y_prob=y_prob_e)
print(f"     Accuracy : {acc_e:.4f}  |  F1 : {f1_e:.4f}  |  ROC-AUC : {roc_e:.4f}\n")

# ──────────────────────────────────────────────
# BEST MODEL
# ──────────────────────────────────────────────
best_name = max(results, key=lambda k: results[k]["roc"])
best      = results[best_name]
print(f"[★] Best model: {best_name}  (ROC-AUC {best['roc']:.4f})")

# ──────────────────────────────────────────────
# SAVE ARTIFACTS
# ──────────────────────────────────────────────
joblib.dump(best["clf"], MODEL_PATH)
joblib.dump(tfidf,       VECTORIZER_PATH)
joblib.dump(hcf,         HCF_PATH)          # ← class is features.HandCraftedFeatures ✓

with open("serd_feature_names.json", "w") as f:
    feat_names = tfidf.get_feature_names_out().tolist()
    kw_names   = [f"KW_{k.replace(' ','_')}" for k in SCAM_KEYWORDS]
    json.dump(feat_names + kw_names + ["n_caps","n_excl","n_url","n_digits","n_words","n_chars","n_kw"], f)

print(f"[✓] Model saved      → {MODEL_PATH}")
print(f"[✓] Vectorizer saved → {VECTORIZER_PATH}")
print(f"[✓] HCF saved        → {HCF_PATH}")

# ──────────────────────────────────────────────
# PLOTS
# ──────────────────────────────────────────────
cm = confusion_matrix(y_te, best["y_pred"])
fig, ax = plt.subplots(figsize=(5, 4))
sns.heatmap(cm, annot=True, fmt="d", cmap="RdYlGn",
            xticklabels=["Legit","Scam"], yticklabels=["Legit","Scam"],
            linewidths=1, ax=ax)
ax.set_xlabel("Predicted"); ax.set_ylabel("Actual")
ax.set_title(f"Confusion Matrix — {best_name}")
plt.tight_layout(); plt.savefig(PLOT_CM, dpi=120); plt.close()

fig, ax = plt.subplots(figsize=(6, 5))
ax.set_facecolor("#0b0f1a"); fig.patch.set_facecolor("#0b0f1a")
colors = ["#00eaff","#4b7cff","#f59e0b","#10b981","#a855f7"]
for (name, res), col in zip(results.items(), colors):
    fpr, tpr, _ = roc_curve(y_te, res["y_prob"])
    ax.plot(fpr, tpr, color=col, lw=1.8, label=f"{name} ({res['roc']:.3f})")
ax.plot([0,1],[0,1],"--",color="#2e3a52",lw=1)
ax.set_xlabel("FPR",color="#cdd6f4"); ax.set_ylabel("TPR",color="#cdd6f4")
ax.set_title("ROC Curves — SERD Models",color="#cdd6f4")
ax.tick_params(colors="#6c7a96"); ax.spines[:].set_color("#2e3a52")
ax.legend(fontsize=8, labelcolor="#cdd6f4", facecolor="#0e1322")
plt.tight_layout(); plt.savefig(PLOT_ROC, dpi=120); plt.close()
print(f"[✓] Plots saved      → {PLOT_CM}, {PLOT_ROC}")

# ──────────────────────────────────────────────
# REPORT
# ──────────────────────────────────────────────
lines = [
    "=" * 60,
    "  SERD ML — Training Report",
    f"  Generated: {pd.Timestamp.now().strftime('%Y-%m-%d %H:%M')}",
    "=" * 60,
    f"  Dataset : {DATASET_PATH}  ({len(df)} messages)",
    f"  Train   : {len(y_tr)}   Test: {len(y_te)}",
    "",
    "  Model Comparison",
    "  " + "-" * 56,
    f"  {'Model':<22} {'Acc':>6} {'F1':>6} {'ROC-AUC':>9} {'CV-F1':>8}",
    "  " + "-" * 56,
]
for name, res in results.items():
    star = " ★" if name == best_name else ""
    lines.append(f"  {name:<22} {res['acc']:>6.4f} {res['f1']:>6.4f} {res['roc']:>9.4f} {res['cv_mean']:>8.4f}{star}")
lines += [
    "  " + "-" * 56, "",
    f"  Best Model: {best_name}", "",
    "  Classification Report:",
    classification_report(y_te, best["y_pred"], target_names=["Legitimate","Scam"]),
    "  Confusion Matrix:", str(cm), "=" * 60,
]
with open(REPORT_PATH, "w", encoding="utf-8") as f:
    f.write("\n".join(lines))
print(f"[✓] Report saved     → {REPORT_PATH}")
print(f"\n[✓] Done. Run  python app.py  next.\n")
