"""
================================================================
SERD ML Project  –  Step 1: Dataset Builder
================================================================
Generates a labeled dataset of 1000 messages:
  - 500 scam / social-engineering messages  (label = 1)
  - 500 legitimate messages                 (label = 0)

Saves:  serd_dataset.csv
        serd_dataset_stats.txt

Run:    python dataset.py
================================================================
"""

import csv
import random
import os
from datetime import datetime, timedelta

random.seed(42)

# ──────────────────────────────────────────────
# SCAM MESSAGE TEMPLATES  (label = 1)
# ──────────────────────────────────────────────
SCAM_TEMPLATES = [
    # Phishing / Bank fraud
    "URGENT: Your {bank} account has been SUSPENDED. Verify your OTP immediately at {url} to restore access",
    "Your {bank} account will be closed in 24 hours. Click {url} to update KYC now",
    "ALERT: Unauthorized transaction of Rs.{amount} detected on your {bank} account. Call {phone} immediately",
    "Dear Customer, your {bank} NetBanking password has expired. Reset now: {url}",
    "Your {bank} credit card was used for Rs.{amount} at an unknown location. Dispute at {url}",
    "WARNING: Your {bank} account login was attempted from {city}. Verify at {url} within 2 hours",
    "{bank} Security Team: Your account needs re-verification. Failure will result in blocking. Go to {url}",
    "KYC EXPIRED: Your {bank} account services will be suspended. Update PAN/Aadhaar at {url}",

    # OTP / Verification scams
    "Your OTP for {bank} transaction is {otp}. NEVER share OTP with anyone. If not you, call {phone}",
    "One-Time Password (OTP) for verifying your mobile number is {otp}. Valid for 10 mins only.",
    "Enter OTP {otp} to complete your {bank} fund transfer of Rs.{amount}. Valid 5 mins",
    "Your SIM swap OTP is {otp}. If you did not request this, call {phone} NOW",

    # Government impersonation
    "Income Tax Department: Outstanding tax dues of Rs.{amount} detected. Pay via {url} to avoid arrest",
    "IRDA Notice: Your insurance policy is invalid. Renew immediately at {url} or face penalty",
    "TRAI: Your mobile number will be deactivated in 24 hours for illegal usage. Call {phone}",
    "CBI/Police: Suspicious package found in your name. Mandatory verification required. Call {phone}",
    "RBI Mandate: All bank accounts must link Aadhaar by {date}. Update at {url} to avoid deactivation",
    "Electricity Department: Your power will be cut in 2 hours for non-payment. Pay now: {url}",
    "UIDAI: Your Aadhaar has been suspended due to suspicious activity. Verify at {url} urgently",
    "Court Notice: A case has been filed against your PAN card. Appear or call {phone} within 48 hours",

    # Prize / Lottery scams
    "CONGRATULATIONS! You have WON Rs.{amount} in the {lottery} lucky draw. Claim at {url}",
    "You are the LUCKY WINNER of our quarterly draw! Prize: Rs.{amount}. Contact {phone} to claim",
    "KBC Lottery: Your number selected for Rs.{amount} prize. Call KBC agent at {phone} now",
    "Amazon Grand Offer: You won an iPhone 15 and Rs.{amount} cash. Collect at {url}",
    "Flipkart Spin and Win: Congratulations! You won Rs.{amount} voucher. Redeem within 24 hrs: {url}",

    # Job / Part-time scams
    "Exciting WFH opportunity! Earn Rs.{amount}/month from home. No experience needed. Apply: {url}",
    "Part-time job: Like and subscribe to YouTube videos. Earn Rs.500/task. Join: {url}",
    "HR Dept: Your resume was shortlisted for a Rs.{amount}/month position. Send Aadhaar to {phone}",
    "Data entry job from home: Earn Rs.{amount} daily. Only Rs.999 registration fee. Apply: {url}",
    "Earn Rs.{amount} weekly by doing simple online tasks. Trusted company. Register: {url}",

    # UPI / Payment scams
    "You have received Rs.{amount} from unknown sender on UPI. Confirm at {url} within 1 hour",
    "PhonePe Cashback: You are eligible for Rs.{amount} cashback. Scan QR or visit {url}",
    "Paytm: Your wallet has Rs.{amount} unclaimed reward. Enter UPI PIN to receive: {url}",
    "BHIM UPI alert: Rs.{amount} payment request from {bank}. Approve at {url} or it will expire",
    "Google Pay offer: Refer 3 friends and get Rs.{amount} instantly. Register: {url}",

    # Delivery / Package scams
    "India Post: Your parcel is held at customs. Pay Rs.{amount} clearance fee: {url}",
    "Amazon: Delivery failed for your order. Reschedule by paying Rs.35 handling: {url}",
    "FedEx: Package from {city} held at warehouse. Confirm delivery details: {url}",
    "Your Flipkart order is stuck. Update address and pay Rs.{amount} at {url} within 6 hours",

    # Loan / Insurance scams
    "Pre-approved loan of Rs.{amount} for you! Minimal documentation. Processing fee Rs.999: {url}",
    "Get instant personal loan of Rs.{amount} in 10 minutes. Only PAN required. Apply: {url}",
    "Your loan application approved! Disburse Rs.{amount} today by paying Rs.{amount2} fee: {phone}",
    "Insurance policy expiring! Renew now at 40% discount. Click {url} before offer ends tonight",
    "LIC: Unclaimed bonus of Rs.{amount} in your policy. Claim before {date}: {url}",

    # SIM / Telecom scams
    "Airtel: Your SIM will be blocked in 2 hours. Update KYC immediately: {url}",
    "Jio: Free 5G upgrade available. Complete verification at {url} to activate",
    "BSNL: Your number will be deactivated for non-usage. Recharge Rs.{amount} or update: {url}",
    "Vi: Congratulations! Your number won a free smartphone. Claim at {url}",

    # Social engineering / Impersonation
    "Hi, I am calling from {bank} customer care. Your account is at risk. Please share your card details",
    "This is {name} from RBI. We need to verify your account. Please provide OTP received on your phone",
    "Hello, I am a police officer. There is a complaint against your number. Call back: {phone}",
    "I am HR from {company}. You are selected for a job. Send Rs.{amount} registration fee to proceed",
]

# ──────────────────────────────────────────────
# LEGITIMATE MESSAGE TEMPLATES  (label = 0)
# ──────────────────────────────────────────────
LEGIT_TEMPLATES = [
    # Bank notifications (real)
    "Your {bank} account was debited Rs.{amount} on {date}. Available balance: Rs.{amount2}",
    "{bank}: Thank you for your payment of Rs.{amount}. Reference no: {ref}",
    "Your {bank} credit card statement for {month} is ready. Log in to NetBanking to view",
    "{bank}: Your FD of Rs.{amount} has been renewed for 12 months at {rate}% p.a.",
    "OTP for your {bank} login: {otp}. This OTP is valid for 3 minutes. Do NOT share.",
    "{bank}: Your account {acc} has been credited with Rs.{amount} via NEFT on {date}",
    "Dear customer, your {bank} EMI of Rs.{amount} will be auto-debited on {date}",
    "{bank}: Your cheque no. {ref} has been cleared. Funds credited to your account",

    # E-commerce confirmations
    "Your order #{ref} from Amazon has been shipped. Expected delivery: {date}",
    "Flipkart: Your order for {product} has been confirmed. Order ID: {ref}",
    "Myntra: Your return for order #{ref} has been approved. Refund in 5-7 business days",
    "Zomato: Your order from {restaurant} is on its way. Estimated delivery: 30 mins",
    "Swiggy: Order confirmed! {restaurant} is preparing your food. Track: App",
    "Amazon: Your package will be delivered tomorrow between 9 AM - 1 PM",

    # Utility / Service bills
    "Your electricity bill for {month} is Rs.{amount}. Due date: {date}. Pay via {bank} app",
    "BSNL: Your broadband bill for {month} is Rs.{amount}. Pay before {date} to avoid late fee",
    "Airtel: Your monthly bill is ready. Amount due: Rs.{amount}. Pay by {date}",
    "Jio: Your postpaid bill for {month}: Rs.{amount}. Auto-pay scheduled on {date}",

    # Travel / Booking
    "IRCTC: Your ticket for {train} on {date} is confirmed. PNR: {ref}",
    "IndiGo: Your flight {flight} on {date} is confirmed. Web check-in opens 48 hrs before",
    "MakeMyTrip: Hotel booking confirmed for {date}. Booking ID: {ref}",
    "Ola: Your ride has been confirmed. Driver: {name}, Vehicle: {ref}",
    "Uber: Your driver {name} is arriving in 3 minutes. Fare estimate: Rs.{amount}",

    # HR / Work notifications
    "Your salary for {month} has been credited to your account. Amount: Rs.{amount}",
    "Reminder: Your leave application for {date} has been approved by your manager",
    "Team meeting scheduled for {date} at 10:00 AM on Microsoft Teams. Link in calendar",
    "Your performance review for Q{quarter} has been submitted. Feedback shared by {name}",
    "IT Alert: Scheduled maintenance on {date} from 11 PM to 2 AM. Save your work",

    # Government / Official
    "Income Tax: Your ITR for AY {year} has been successfully filed. Acknowledgement: {ref}",
    "UIDAI: Your Aadhaar update request has been processed. Download updated Aadhaar at uidai.gov.in",
    "DigiLocker: Your driving licence has been successfully linked. Access at digilocker.gov.in",
    "EPFO: Your PF withdrawal of Rs.{amount} has been processed. Credit in 3-5 working days",
    "Passport Office: Your passport application {ref} is under police verification",

    # Health / Insurance
    "Reminder: Your health insurance premium of Rs.{amount} is due on {date}. Pay to avoid lapse",
    "Apollo: Your OPD appointment with Dr. {name} is confirmed for {date} at {time}",
    "Practo: Your prescription has been shared by Dr. {name}. View in Practo app",
    "Star Health: Your claim for Rs.{amount} has been approved. Credit within 7 working days",

    # Education
    "Your exam hall ticket for {exam} is available. Download from official portal",
    "Result declared for {exam}. Check your result at the official website",
    "Your admission to {college} for {course} is confirmed. Report on {date}",
    "Fee reminder: Your {college} semester fee of Rs.{amount} is due on {date}",

    # Social / Personal
    "Your Aarogya Setu vaccination certificate is ready. Download from CoWIN portal",
    "Happy Birthday! Wishing you a wonderful day ahead",
    "Your PAN card has been dispatched. Expected delivery: {date}. Track at {url}",
    "NSDL: Your PAN {ref} is successfully updated with new mobile number",
    "Voter ID: Your electoral roll entry has been verified for {year} elections",
    "RTO: Your vehicle registration renewal is due on {date}. Renew at parivahan.gov.in",
]

# ──────────────────────────────────────────────
# FILLER DATA for placeholders
# ──────────────────────────────────────────────
BANKS    = ["SBI","HDFC Bank","ICICI Bank","Axis Bank","Kotak Bank","Yes Bank","PNB","Bank of Baroda"]
CITIES   = ["Mumbai","Delhi","Kolkata","Chennai","Bangalore","Hyderabad","Pune","Ahmedabad"]
LOTTERIES= ["KBC","Amazon","Flipkart","BSNL","Lucky Draw 2025","State Lottery"]
NAMES    = ["Amit Sharma","Priya Verma","Rahul Gupta","Anjali Singh","Vikram Patel","Neha Rao"]
COMPANIES= ["Infosys","TCS","Wipro","HCL Technologies","Tech Mahindra","Accenture India"]
PHONES   = ["+91-9876543210","+91-8800123456","1800-XXX-XXXX","1800-425-0000"]
URLS_BAD = ["bit.ly/3xK9mP","secure-bank-kyc.xyz/verify","otp-verify.top/update","paypal-secure.tk/login"]
URLS_OK  = ["sbi.co.in","hdfcbank.com","incometax.gov.in","uidai.gov.in","parivahan.gov.in"]
PRODUCTS = ["boAt Earphones","Samsung Galaxy S24","Nike Shoes","Kurta Set","Laptop Stand"]
TRAINS   = ["Rajdhani Express","Shatabdi Express","Duronto Express","Vande Bharat"]
FLIGHTS  = ["6E-204","AI-302","SG-108","UK-821"]
EXAMS    = ["UPSC Mains","JEE Advanced","NEET UG","CAT 2025","GATE 2025"]
COLLEGES = ["IIT Bombay","IIT Delhi","BITS Pilani","NIT Warangal","VIT Vellore"]
COURSES  = ["B.Tech CSE","MBA Finance","M.Tech AI","BCA","MCA"]
MONTHS   = ["January","February","March","April","May","June","July","August","September","October","November","December"]

def rnd(lo, hi):    return random.randint(lo, hi)
def rfloat(lo, hi): return round(random.uniform(lo, hi), 1)
def rdate():
    d = datetime.now() - timedelta(days=rnd(0, 60))
    return d.strftime("%d %b %Y")

def fill(template, scam=True):
    """Replace {placeholders} with random realistic values."""
    return template.format(
        bank       = random.choice(BANKS),
        amount     = f"{rnd(500, 100000):,}",
        amount2    = f"{rnd(100, 50000):,}",
        city       = random.choice(CITIES),
        phone      = random.choice(PHONES),
        url        = random.choice(URLS_BAD if scam else URLS_OK),
        otp        = str(rnd(100000, 999999)),
        date       = rdate(),
        ref        = f"TXN{rnd(1000000, 9999999)}",
        lottery    = random.choice(LOTTERIES),
        name       = random.choice(NAMES),
        company    = random.choice(COMPANIES),
        acc        = f"XXXX{rnd(1000, 9999)}",
        rate       = rfloat(6.5, 8.5),
        month      = random.choice(MONTHS),
        product    = random.choice(PRODUCTS),
        restaurant = f"{random.choice(CITIES)} Kitchen",
        train      = random.choice(TRAINS),
        flight     = random.choice(FLIGHTS),
        quarter    = rnd(1, 4),
        year       = rnd(2023, 2025),
        time       = f"{rnd(9, 17)}:00 {'AM' if rnd(0, 1) == 0 else 'PM'}",
        exam       = random.choice(EXAMS),
        college    = random.choice(COLLEGES),
        course     = random.choice(COURSES),
    )

def safe_fill(template, scam=True):
    """Fill template safely — skip any KeyError."""
    try:
        return fill(template, scam)
    except (KeyError, IndexError, ValueError):
        # Fallback: strip unfilled placeholders
        import re
        t = re.sub(r'\{[^}]+\}', lambda m: str(rnd(100,9999)), template)
        return t

# ──────────────────────────────────────────────
# ATTACK TYPE MAPPING
# ──────────────────────────────────────────────
def get_attack_type(template, scam):
    if not scam:
        return "Legitimate"
    t = template.lower()
    if any(k in t for k in ["otp","kyc","suspended","account","bank","netbanking"]):
        return "Phishing"
    if any(k in t for k in ["income tax","rbi","uidai","police","cbi","court","trai","irdai"]):
        return "Impersonation"
    if any(k in t for k in ["won","winner","lottery","congratulation","prize","reward"]):
        return "Scam"
    if any(k in t for k in ["job","wfh","earn","work from home","part-time","data entry","hr dept"]):
        return "Fake Job"
    if any(k in t for k in ["sim","airtel","jio","bsnl","vi"]):
        return "Smishing"
    if any(k in t for k in ["loan","insurance","lIC","insurance"]):
        return "Financial Fraud"
    return "Scam"

def get_source():
    return random.choice(["SMS","Email","WhatsApp","Chat"])

# ──────────────────────────────────────────────
# BUILD DATASET
# ──────────────────────────────────────────────
def build_dataset(n_scam=500, n_legit=500):
    rows = []

    # Scam messages
    for i in range(n_scam):
        tmpl = random.choice(SCAM_TEMPLATES)
        msg  = safe_fill(tmpl, scam=True)
        rows.append({
            "id":          i + 1,
            "message":     msg,
            "label":       1,
            "attack_type": get_attack_type(tmpl, scam=True),
            "source":      get_source(),
            "risk_level":  random.choices(["High","Medium"], weights=[0.70,0.30])[0],
        })

    # Legitimate messages
    for i in range(n_legit):
        tmpl = random.choice(LEGIT_TEMPLATES)
        msg  = safe_fill(tmpl, scam=False)
        rows.append({
            "id":          n_scam + i + 1,
            "message":     msg,
            "label":       0,
            "attack_type": "Legitimate",
            "source":      get_source(),
            "risk_level":  "Low",
        })

    random.shuffle(rows)
    # Re-assign IDs after shuffle
    for idx, row in enumerate(rows):
        row["id"] = idx + 1

    return rows

# ──────────────────────────────────────────────
# SAVE TO CSV
# ──────────────────────────────────────────────
def save_csv(rows, path="serd_dataset.csv"):
    fields = ["id","message","label","attack_type","source","risk_level"]
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        w.writerows(rows)
    print(f"[✓] Dataset saved → {path}  ({len(rows)} rows)")

def save_stats(rows, path="serd_dataset_stats.txt"):
    total  = len(rows)
    scam   = sum(1 for r in rows if r["label"] == 1)
    legit  = sum(1 for r in rows if r["label"] == 0)

    attacks = {}
    for r in rows:
        a = r["attack_type"]
        attacks[a] = attacks.get(a, 0) + 1

    sources = {}
    for r in rows:
        s = r["source"]
        sources[s] = sources.get(s, 0) + 1

    lines = [
        "=" * 55,
        "  SERD ML Dataset Statistics",
        "=" * 55,
        f"  Total messages : {total}",
        f"  Scam (label=1) : {scam} ({scam/total*100:.1f}%)",
        f"  Legit (label=0): {legit} ({legit/total*100:.1f}%)",
        "",
        "  Attack Type Distribution:",
    ]
    for k, v in sorted(attacks.items(), key=lambda x: -x[1]):
        lines.append(f"    {k:<22} {v:>4}  ({v/total*100:.1f}%)")
    lines += [
        "",
        "  Source Distribution:",
    ]
    for k, v in sorted(sources.items(), key=lambda x: -x[1]):
        lines.append(f"    {k:<22} {v:>4}  ({v/total*100:.1f}%)")
    lines.append("=" * 55)

    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))

    print(f"[✓] Stats saved  → {path}")
    print("\n".join(lines))

# ──────────────────────────────────────────────
# MAIN
# ──────────────────────────────────────────────
if __name__ == "__main__":
    print("Building SERD dataset…")
    rows = build_dataset(n_scam=500, n_legit=500)
    save_csv(rows)
    save_stats(rows)
    print("\n[✓] Done. Run  python train_model.py  next.")
