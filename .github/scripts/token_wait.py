"""Request the job identity token again after long waits. Never prints a token."""
import base64
import json
import os
import sys
import time
import urllib.error
import urllib.request

START = time.time()


def numeric_claims(token):
    """Return only the time claims, or None when the value is not a JWT."""
    try:
        body = token.split(".")[1]
        data = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
        return {k: int(data[k]) for k in ("iat", "nbf", "exp") if k in data}
    except Exception:
        return None


def describe(claims, now):
    if claims is None:
        return {"jwt": False}
    out = {"jwt": True}
    if "exp" in claims:
        out["expires_in_s"] = round(claims["exp"] - now)
        start = claims.get("iat", claims.get("nbf"))
        if start is not None:
            out["lifetime_s"] = claims["exp"] - start
            out["issued_ago_s"] = round(now - start)
    return out


def sample(label):
    request_token = os.environ["ACTIONS_ID_TOKEN_REQUEST_TOKEN"]
    url = os.environ["ACTIONS_ID_TOKEN_REQUEST_URL"] + "&audience=lab-test"
    now = time.time()
    row = {
        "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)),
        "label": label,
        "elapsed_min": round((now - START) / 60, 1),
        "request_credential": describe(numeric_claims(request_token), now),
    }
    try:
        request = urllib.request.Request(
            url, headers={"Authorization": "Bearer " + request_token}
        )
        with urllib.request.urlopen(request, timeout=30) as response:
            token = json.load(response)["value"]
            row["http"] = response.status
        row["identity_token"] = describe(numeric_claims(token), time.time())
        row["ok"] = row["identity_token"]["jwt"]
    except urllib.error.HTTPError as error:
        row["http"] = error.code
        row["ok"] = False
    except Exception as error:
        row["error"] = type(error).__name__
        row["ok"] = False
    print(json.dumps(row), flush=True)


for minute in [float(x) for x in sys.argv[2].split(",")]:
    time.sleep(max(0, START + minute * 60 - time.time()))
    sample(sys.argv[1])
