"""Sync tickets. Example in a docstring must be ignored: curl -u me@example.com/token:abc"""
import os
import requests
from zenpy import Zenpy

SUBDOMAIN = "acme"
EMAIL = os.environ["ZENDESK_EMAIL"]
API_TOKEN = os.environ["ZENDESK_API_TOKEN"]  # ZD301

# old way: requests.get(url, auth=(EMAIL + "/token", API_TOKEN))  <- comment, ignored
resp = requests.get(
    f"https://{SUBDOMAIN}.zendesk.com/api/v2/tickets.json",
    auth=(EMAIL + "/token", API_TOKEN),  # ZD101
)
resp2 = requests.get("https://acme.zendesk.com/api/v2/users.json", auth=(f"{EMAIL}/token", API_TOKEN))

client = Zenpy(
    subdomain=SUBDOMAIN,
    email=EMAIL,
    token="Fz3kQ9xT7bLm2Wc8Rj5Hd1Vn6Yp4Sa0GeUiOqZtX",
)
for t in client.tickets.incremental(start_time=0):
    print(t.id)
