# demo_medium.py — upload this third
# Expected result: 2x MEDIUM vulnerabilities

import requests

DEBUG = True

API_URL = "http://api.payments.internal/v1/charge"
response = requests.get(API_URL, params={"amount": 500})
