"""
================================================================
SERD ML Project  –  app.py  (v5 — Full Upgrade)
================================================================
New in v5:
  • Precise ML probability output  (model.predict_proba)
  • Deep URL phishing detection engine
  • Session analytics counters  (/analytics endpoint)
  • Serves Flask dashboard at  GET /dashboard
  • Structured probability breakdown in every response

Endpoints:
  GET  /              → health check JSON
  GET  /dashboard     → full analytics dashboard (HTML)
  POST /predict       → predict single message
  POST /batch         → batch predict (max 100)
  POST /analyze-url   → URL-only phishing check
  GET  /analytics     → session counters + risk breakdown
  GET  /model-info    → model metadata

Run:
  python app.py  →  open  http://localhost:5000/dashboard
================================================================
"""

from flask import Flask, request, jsonify, render_template
from flask_cors import CORS
import joblib, re, os, urllib.parse
import numpy as np
from datetime import datetime
from collections import defaultdict
from scipy.sparse import hstack

from features import HandCraftedFeatures, SCAM_KEYWORDS

app  = Flask(__name__)
CORS(app)

BASE = os.path.dirname(os.path.abspath(__file__))

# ══════════════════════════════════════════════
# LOAD MODEL ARTIFACTS
# ══════════════════════════════════════════════
def load(filename):
    path = os.path.join(BASE, filename)
    if not os.path.exists(path):
        raise FileNotFoundError(f"Missing: {path}  — run train_model.py first")
    return joblib.load(path)

try:
    model      = load("serd_model.pkl")
    vectorizer = load("serd_vectorizer.pkl")
    hcf        = load("serd_hcf.pkl")
    MODEL_OK   = True
    print("[✓] All model artifacts loaded")
except FileNotFoundError as e:
    print(f"[!] {e}")
    MODEL_OK = False

# ══════════════════════════════════════════════
# SESSION ANALYTICS  (in-memory counters)
# ══════════════════════════════════════════════
analytics = {
    "total_analyzed": 0,
    "scam_detected":  0,
    "safe_messages":  0,
    "url_flagged":    0,
    "risk_counts":    {"High": 0, "Medium": 0, "Low": 0},
    "attack_counts":  defaultdict(int),
    "hourly":         defaultdict(int),       # "HH" → count
    "recent":         [],                     # last 50 results
}

def record(result: dict):
    analytics["total_analyzed"] += 1
    if result["is_scam"]:
        analytics["scam_detected"] += 1
    else:
        analytics["safe_messages"] += 1
    analytics["risk_counts"][result["risk_level"]] += 1
    analytics["attack_counts"][result["attack_type"]] += 1
    if result.get("url_analysis", {}).get("is_suspicious"):
        analytics["url_flagged"] += 1
    hour = datetime.now().strftime("%H")
    analytics["hourly"][hour] += 1
    analytics["recent"].insert(0, result)
    if len(analytics["recent"]) > 50:
        analytics["recent"].pop()

# ══════════════════════════════════════════════
# URL PHISHING DETECTION ENGINE
# ══════════════════════════════════════════════

SUSPICIOUS_TLDS = {
    ".xyz",".tk",".ml",".ga",".cf",".gq",".top",".icu",
    ".click",".link",".work",".download",".review",
    ".win",".loan",".stream",".accountant",".men",
    ".party",".racing",".science",".trade",".webcam",
    ".country",".cricket",".date",".faith",".gdn",
}

TRUSTED_DOMAINS = {
    "sbi.co.in","onlinesbi.sbi","hdfcbank.com","icicibank.com",
    "axisbank.com","kotak.com","yesbank.in","pnbindia.in",
    "bankofbaroda.in","google.com","gmail.com","microsoft.com",
    "apple.com","amazon.in","amazon.com","flipkart.com",
    "paytm.com","phonepe.com","gpay.com","bhimupi.org.in",
    "irctc.co.in","incometax.gov.in","uidai.gov.in",
    "gov.in","nic.in","rbi.org.in","sebi.gov.in",
    "npci.org.in","digilocker.gov.in","cowin.gov.in",
    "linkedin.com","github.com","stackoverflow.com",
    "wikipedia.org","youtube.com","twitter.com","instagram.com",
    "facebook.com","whatsapp.com","zoom.us","teams.microsoft.com",
    "netflix.com","hotstar.com","jiocinema.com",
    "zomato.com","swiggy.com","myntra.com","meesho.com",
    "ola.com","uber.com","makemytrip.com","goibibo.com",
    "airtel.in","jio.com","bsnl.co.in","vodafone.in",
    "cloudflare.com","netlify.app","vercel.app",
}

URL_SHORTENERS = {
    "bit.ly","tinyurl.com","t.co","goo.gl","ow.ly","is.gd",
    "buff.ly","rebrand.ly","tiny.cc","cutt.ly","shorte.st",
    "adf.ly","bc.vc","sh.st","ouo.io","clk.sh","linktr.ee",
}

BRAND_TYPOSQUATS = [
    ("sbi",    ["sbi-bank","sbi-kyc","sbionline","sbiverify","onlinesbi-"]),
    ("hdfc",   ["hdfc-bank","hdfcnet","hdfc-kyc","hdfcsecure"]),
    ("icici",  ["icici-bank","icicinet","icici-kyc"]),
    ("paypal", ["paypa1","paypa-l","paypall","paypal-secure"]),
    ("amazon", ["amaz0n","amazon-prize","amazon-win","amazonn"]),
    ("google", ["g00gle","googie","google-prize","googlesupport"]),
    ("irctc",  ["irctc-refund","irctconline","irctckyc"]),
]

PHISH_PATH_PATTERNS = re.compile(
    r"(verify|login|signin|account|update|secure|confirm|kyc|otp|"
    r"reset|password|banking|netbanking|authenticate|validate|"
    r"suspend|unlock|unblock|claim|prize|reward|win)",
    re.I
)

def analyze_url(url: str) -> dict:
    """
    Deep URL phishing analysis.
    Returns a structured dict with score 0–100 and reasons list.
    """
    raw_url   = url.strip()
    score     = 0
    reasons   = []
    signals   = {}

    # Normalise — add scheme if missing
    if not re.match(r"https?://", raw_url, re.I):
        raw_url = "http://" + raw_url

    try:
        parsed   = urllib.parse.urlparse(raw_url)
        hostname = parsed.hostname or ""
        path_qs  = (parsed.path + "?" + parsed.query).lower()
    except Exception:
        return {"url": url, "score": 100, "is_suspicious": True,
                "risk_level": "High", "reasons": ["Malformed URL"]}

    # ── 1. Trusted whitelist short-circuit ───────────────────
    root = ".".join(hostname.split(".")[-2:]) if hostname else ""
    if root in TRUSTED_DOMAINS or hostname in TRUSTED_DOMAINS:
        return {
            "url":          url,
            "score":        3,
            "is_suspicious":False,
            "risk_level":   "Low",
            "reasons":      ["Trusted domain"],
            "signals":      {"trusted": True},
        }

    # ── 2. Raw IP address ────────────────────────────────────
    if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", hostname):
        score += 45; reasons.append("Raw IP address (no domain name)")
        signals["raw_ip"] = True

    # ── 3. Suspicious TLD ────────────────────────────────────
    tld = "." + hostname.split(".")[-1] if "." in hostname else ""
    if tld in SUSPICIOUS_TLDS:
        score += 30; reasons.append(f"High-abuse TLD: {tld}")
        signals["bad_tld"] = tld

    # ── 4. URL shortener ─────────────────────────────────────
    if root in URL_SHORTENERS or hostname in URL_SHORTENERS:
        score += 28; reasons.append("URL shortener (hides true destination)")
        signals["shortener"] = True

    # ── 5. Subdomain depth ≥ 3 ───────────────────────────────
    parts = hostname.split(".")
    if len(parts) >= 4:
        score += 18; reasons.append(f"Excessive subdomain depth ({len(parts)-2} levels)")
        signals["subdomain_depth"] = len(parts) - 2

    # ── 6. Very long hostname ────────────────────────────────
    if len(hostname) > 55:
        score += 12; reasons.append(f"Unusually long hostname ({len(hostname)} chars)")
        signals["long_hostname"] = len(hostname)

    # ── 7. Non-standard port ─────────────────────────────────
    if parsed.port and parsed.port not in (80, 443):
        score += 18; reasons.append(f"Non-standard port: {parsed.port}")
        signals["bad_port"] = parsed.port

    # ── 8. @ trick in URL ────────────────────────────────────
    if "@" in raw_url:
        score += 38; reasons.append("@ symbol in URL (credential injection trick)")
        signals["at_trick"] = True

    # ── 9. Double scheme ─────────────────────────────────────
    if re.search(r"https?://.*https?://", raw_url, re.I):
        score += 32; reasons.append("Double scheme detected")
        signals["double_scheme"] = True

    # ── 10. Hex / unicode obfuscation ────────────────────────
    if re.search(r"%[0-9a-f]{2}", hostname, re.I):
        score += 28; reasons.append("Hex encoding in hostname (obfuscation)")
        signals["hex_encode"] = True
    if re.search(r"xn--", hostname, re.I):
        score += 35; reasons.append("Punycode/Unicode homoglyph detected")
        signals["punycode"] = True

    # ── 11. data: URI ────────────────────────────────────────
    if raw_url.lower().startswith("data:"):
        score += 55; reasons.append("data: URI — common in phishing iframes")
        signals["data_uri"] = True

    # ── 12. Brand typosquatting ──────────────────────────────
    for brand, squats in BRAND_TYPOSQUATS:
        for sq in squats:
            if sq in hostname:
                score += 38
                reasons.append(f"Brand typosquatting: '{sq}' mimics '{brand}'")
                signals["typosquat"] = brand
                break

    # ── 13. Suspicious path keywords ────────────────────────
    path_hits = PHISH_PATH_PATTERNS.findall(path_qs)
    if len(path_hits) >= 2:
        score += min(len(path_hits) * 10, 40)
        reasons.append(f"Phishing path keywords: {', '.join(set(path_hits[:4]))}")
        signals["path_keywords"] = list(set(path_hits))

    # ── 14. Multiple subdomains containing brand names ───────
    brand_in_sub = [b for b, _ in BRAND_TYPOSQUATS if b in hostname and root not in TRUSTED_DOMAINS]
    if brand_in_sub:
        score += 22
        reasons.append(f"Brand name in non-official subdomain: {brand_in_sub[0]}")
        signals["brand_in_subdomain"] = brand_in_sub[0]

    # ── 15. HTTP (no TLS) ────────────────────────────────────
    if parsed.scheme == "http":
        score += 8; reasons.append("Unencrypted HTTP (no HTTPS)")
        signals["no_tls"] = True

    score = min(score, 100)
    risk  = "High" if score >= 50 else "Medium" if score >= 22 else "Low"

    return {
        "url":           url,
        "hostname":      hostname,
        "score":         score,
        "is_suspicious": score >= 22,
        "risk_level":    risk,
        "reasons":       reasons,
        "signals":       signals,
    }

def extract_urls(text: str) -> list:
    """Extract all URLs from a message."""
    return re.findall(r"https?://\S+|www\.\S+|[\w-]+\.(xyz|tk|ml|top|icu|click|work|download|com|in|co\.in)\S*",
                      text, re.I)

# ══════════════════════════════════════════════
# PROBABILITY → RISK  (explicit thresholds)
# ══════════════════════════════════════════════
def prob_to_risk(prob: float) -> dict:
    """
    Convert raw model.predict_proba() score to structured risk output.
    Mirrors exactly what a real security risk analysis tool produces.
    """
    pct = round(prob * 100, 2)
    if prob >= 0.80:
        level = "HIGH";   label = "DANGER";      color = "#ff4466"
    elif prob >= 0.50:
        level = "MEDIUM"; label = "SUSPICIOUS";  color = "#ffb830"
    else:
        level = "LOW";    label = "SAFE";         color = "#00d68f"
    return {
        "raw":         round(prob, 6),
        "percentage":  pct,
        "level":       level,
        "label":       label,
        "color":       color,
        "bar_width":   f"{pct}%",
        "description": (
            "Very likely a scam or phishing attempt. Do not interact."
                if prob >= 0.80 else
            "Contains suspicious signals. Proceed with caution."
                if prob >= 0.50 else
            "Appears to be a legitimate message."
        ),
    }

# ══════════════════════════════════════════════
# ATTACK TYPE CLASSIFICATION
# ══════════════════════════════════════════════
ATTACK_TYPE_RULES = {
    "Phishing":        ["otp","kyc","suspended","account","bank","netbanking","verify","password","login"],
    "Impersonation":   ["income tax","rbi","uidai","police","cbi","court","trai","irdai","electricity"],
    "Lottery Scam":    ["won","winner","lottery","congratulation","prize","reward","lucky draw","claim"],
    "Fake Job":        ["job","wfh","earn","work from home","part-time","data entry","hr dept"],
    "Smishing":        ["sim","airtel","jio","bsnl","vi","telecom","mobile","recharge"],
    "Financial Fraud": ["loan","insurance","lic","fd","investment","processing fee","registration fee"],
    "UPI Fraud":       ["upi","gpay","phonepay","paytm","bhim","upi pin","scan qr","qr code"],
}

def classify_attack(text: str, is_scam: bool) -> str:
    if not is_scam:
        return "Legitimate"
    t = text.lower()
    for attack, keywords in ATTACK_TYPE_RULES.items():
        if any(kw in t for kw in keywords):
            return attack
    return "Social Engineering"

def get_triggered_keywords(text: str) -> list:
    t = text.lower()
    return [kw for kw in SCAM_KEYWORDS if kw in t]

def clean_text(text: str) -> str:
    text = str(text).lower()
    text = re.sub(r"http\S+|www\S+",   " URL ",    text)
    text = re.sub(r"\b\d{10,}\b",      " PHONE ",  text)
    text = re.sub(r"rs\.?\s*[\d,]+",   " AMOUNT ", text)
    text = re.sub(r"\b\d{6}\b",        " OTP ",    text)
    text = re.sub(r"[^a-z0-9\s]",      " ",        text)
    text = re.sub(r"\s+",              " ",        text)
    return text.strip()

# ══════════════════════════════════════════════
# CORE PREDICTION  (full output)
# ══════════════════════════════════════════════
def predict_messages(messages: list) -> list:
    if not MODEL_OK:
        return [{"error": "Model not loaded. Run train_model.py first."}] * len(messages)

    cleaned  = [clean_text(m) for m in messages]
    X_tfidf  = vectorizer.transform(cleaned)
    X_hcf    = hcf.transform(messages)
    X_feat   = hstack([X_tfidf, X_hcf])

    # ── THE KEY LINE: model.predict_proba ─────────────────────
    proba    = model.predict_proba(X_feat)   # shape (n, 2)
    probs    = proba[:, 1]                   # probability of class 1 (scam)
    preds    = model.predict(X_feat)

    results = []
    for msg, pred, prob in zip(messages, preds, probs):
        prob        = float(prob)
        is_scam     = bool(pred == 1)
        risk_info   = prob_to_risk(prob)
        attack_type = classify_attack(msg, is_scam)
        triggered   = get_triggered_keywords(msg)

        # URL analysis for every message
        urls        = extract_urls(msg)
        url_results = [analyze_url(u) for u in urls[:5]]   # max 5 URLs
        url_suspicious = any(u["is_suspicious"] for u in url_results)

        # Boost probability if URL is highly suspicious
        if url_suspicious:
            url_max_score = max(u["score"] for u in url_results)
            boosted_prob  = min(1.0, prob + url_max_score / 200)
            if boosted_prob > prob:
                prob      = boosted_prob
                risk_info = prob_to_risk(prob)

        result = {
            # ── Core ML output ──────────────────────────────
            "message":             msg[:300],
            "is_scam":             is_scam,

            # ── Probability breakdown (the main upgrade) ────
            "probability": {
                "scam_prob":   risk_info["raw"],
                "scam_pct":    risk_info["percentage"],
                "safe_prob":   round(1 - risk_info["raw"], 6),
                "safe_pct":    round(100 - risk_info["percentage"], 2),
            },

            # ── Risk level (structured) ──────────────────────
            "risk": {
                "level":       risk_info["level"],
                "label":       risk_info["label"],
                "color":       risk_info["color"],
                "description": risk_info["description"],
                "bar_width":   risk_info["bar_width"],
            },

            # ── Attack classification ────────────────────────
            "attack_type":         attack_type,
            "triggered_keywords":  triggered[:10],

            # ── URL analysis ─────────────────────────────────
            "url_analysis": {
                "urls_found":   urls[:5],
                "url_count":    len(urls),
                "is_suspicious":url_suspicious,
                "details":      url_results,
            },

            # ── Legacy flat fields (for backwards-compat) ───
            "scam_probability":    risk_info["percentage"],
            "confidence":          round(risk_info["raw"] * 100 if is_scam else (1 - risk_info["raw"]) * 100, 2),
            "risk_level":          risk_info["level"].capitalize() if risk_info["level"] != "HIGH" else "High",
            "label":               1 if is_scam else 0,
            "timestamp":           datetime.now().isoformat(),
        }

        record(result)
        results.append(result)

    return results

# ══════════════════════════════════════════════
# ROUTES
# ══════════════════════════════════════════════

@app.route("/", methods=["GET"])
def index():
    return jsonify({
        "service":   "SERD ML API v5",
        "model_ok":  MODEL_OK,
        "endpoints": ["/dashboard","/predict","/batch","/analyze-url","/analytics","/model-info"],
        "timestamp": datetime.now().isoformat(),
    })

@app.route("/dashboard")
def dashboard():
    """Serve the full analytics dashboard."""
    return render_template("dashboard.html")

@app.route("/predict", methods=["POST"])
def predict():
    data = request.get_json(force=True, silent=True)
    if not data or "message" not in data:
        return jsonify({"error": "Send JSON with 'message' key"}), 400
    msg = str(data["message"]).strip()
    if not msg:
        return jsonify({"error": "Message is empty"}), 400
    return jsonify(predict_messages([msg])[0])

@app.route("/batch", methods=["POST"])
def batch():
    data = request.get_json(force=True, silent=True)
    if not data or "messages" not in data:
        return jsonify({"error": "Send JSON with 'messages' list"}), 400
    msgs = [str(m).strip() for m in data["messages"] if str(m).strip()]
    if not msgs:
        return jsonify({"error": "No valid messages"}), 400
    if len(msgs) > 100:
        return jsonify({"error": "Max 100 messages per batch"}), 400
    results = predict_messages(msgs)
    summary = {
        "total":  len(results),
        "scam":   sum(1 for r in results if r.get("is_scam")),
        "legit":  sum(1 for r in results if not r.get("is_scam")),
        "high":   sum(1 for r in results if r.get("risk_level") == "High"),
        "medium": sum(1 for r in results if r.get("risk_level") == "Medium"),
        "low":    sum(1 for r in results if r.get("risk_level") == "Low"),
    }
    return jsonify({"summary": summary, "results": results})

@app.route("/analyze-url", methods=["POST"])
def analyze_url_endpoint():
    """Standalone URL phishing checker."""
    data = request.get_json(force=True, silent=True)
    if not data or "url" not in data:
        return jsonify({"error": "Send JSON with 'url' key"}), 400
    url = str(data["url"]).strip()
    return jsonify(analyze_url(url))

@app.route("/analytics", methods=["GET"])
def get_analytics():
    """Return live session analytics for the dashboard."""
    return jsonify({
        "total_analyzed": analytics["total_analyzed"],
        "scam_detected":  analytics["scam_detected"],
        "safe_messages":  analytics["safe_messages"],
        "url_flagged":    analytics["url_flagged"],
        "scam_rate":      round(analytics["scam_detected"] / max(analytics["total_analyzed"], 1) * 100, 1),
        "risk_counts":    dict(analytics["risk_counts"]),
        "attack_counts":  dict(analytics["attack_counts"]),
        "hourly":         dict(analytics["hourly"]),
        "recent":         analytics["recent"][:10],
        "timestamp":      datetime.now().isoformat(),
    })

@app.route("/model-info", methods=["GET"])
def model_info():
    return jsonify({
        "model_type":      str(type(model).__name__) if MODEL_OK else "Not loaded",
        "model_ok":        MODEL_OK,
        "n_keywords":      len(SCAM_KEYWORDS),
        "attack_types":    list(ATTACK_TYPE_RULES.keys()),
        "risk_thresholds": {
            "HIGH":   "prob ≥ 0.80  (≥80%)",
            "MEDIUM": "prob ≥ 0.50  (50–79%)",
            "LOW":    "prob < 0.50  (<50%)",
        },
        "url_engine": {
            "suspicious_tlds":   len(SUSPICIOUS_TLDS),
            "trusted_domains":   len(TRUSTED_DOMAINS),
            "url_shorteners":    len(URL_SHORTENERS),
            "brand_squats":      len(BRAND_TYPOSQUATS),
            "checks":            15,
        },
    })

@app.route("/stats", methods=["GET"])
def stats():
    report_path = os.path.join(BASE, "serd_report.txt")
    report = ""
    if os.path.exists(report_path):
        with open(report_path, encoding="utf-8") as f:
            report = f.read()
    return jsonify({"model_loaded": MODEL_OK, "report": report})

@app.route("/explorer")
def explorer():
    """All-in-one API explorer — every endpoint testable in one page."""
    return render_template("explorer.html")

# ══════════════════════════════════════════════
# RUN
# ══════════════════════════════════════════════
if __name__ == "__main__":
    print("\n" + "═" * 55)
    print("  SERD ML API  v5  —  Social Engineering Risk Detector")
    print("═" * 55)
    print("  Dashboard  →  http://localhost:5000/dashboard")
    print("  Explorer   →  http://localhost:5000/explorer")
    print("═" * 55 + "\n")
    app.run(host="0.0.0.0", port=5000, debug=True)
