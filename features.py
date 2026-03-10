"""
features.py  –  Shared feature extractor for SERD ML Project
Imported by both train_model.py and app.py so that joblib
can pickle/unpickle HandCraftedFeatures without AttributeError.
"""

import re
import numpy as np
from sklearn.base import BaseEstimator, TransformerMixin
from scipy.sparse import csr_matrix

# ── Scam keywords used as binary flag features ──────────────
SCAM_KEYWORDS = [
    "otp","urgent","kyc","suspended","verify","click","link","prize","won","lottery",
    "account blocked","unauthorized","fraud","verify now","bank update","act now",
    "free","congratulations","claim","reward","immediately","expire","blocked",
    "password","login","secure","update","confirm","alert","refund","cashback",
    "arrested","police","court","tax dues","income tax","aadhaar","pan card",
    "part time","work from home","earn","registration fee","processing fee",
    "loan approved","insurance expire","sim deactivate","recharge","lucky draw",
]


class HandCraftedFeatures(BaseEstimator, TransformerMixin):
    """
    Extracts numeric features from raw message text:
      - 1 binary flag per scam keyword  (len = 35)
      - n_caps   : count of ALL-CAPS words
      - n_excl   : count of ! and ? characters
      - n_url    : count of URL-like tokens
      - n_digits : count of digit characters
      - n_words  : word count
      - n_chars  : character length
      - n_kw     : total matched scam keyword count
    Total features = len(SCAM_KEYWORDS) + 7
    """

    def fit(self, X, y=None):
        return self

    def transform(self, X):
        features = []
        for text in X:
            t   = str(text).lower()
            raw = str(text)

            kw_flags = [1 if kw in t else 0 for kw in SCAM_KEYWORDS]
            n_caps   = len(re.findall(r'\b[A-Z]{2,}\b', raw))
            n_excl   = raw.count('!') + raw.count('?')
            n_url    = len(re.findall(r'http|www|\.com|\.in|\.xyz|\.tk|bit\.ly', t))
            n_digits = len(re.findall(r'\d', raw))
            n_words  = len(raw.split())
            n_chars  = len(raw)
            n_kw     = sum(kw_flags)

            row = kw_flags + [n_caps, n_excl, n_url, n_digits, n_words, n_chars, n_kw]
            features.append(row)

        return csr_matrix(np.array(features, dtype=np.float32))
