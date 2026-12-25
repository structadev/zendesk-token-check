"""An OAuth server that has nothing to do with API tokens. Mentions zendesk for context."""
import os
TOKEN_URL = f"{base_url}/token"
url = "https://acme.zendesk.com/oauth/tokens"
resp = session.post(issuer + "/token", data={"grant_type": "client_credentials"})
headers = {"Authorization": f"Bearer {access_token}"}
ZENDESK_OAUTH_TOKEN = os.environ.get("ZENDESK_OAUTH_TOKEN")
custom_verb = "https://example.googleapis.com/v1/token:generate"
