# Prints selected OIDC claims only. The token itself is never printed.
import base64, json, os, urllib.request
r = urllib.request.Request(os.environ["ACTIONS_ID_TOKEN_REQUEST_URL"] + "&audience=example-audience",
                           headers={"Authorization": "bearer " + os.environ["ACTIONS_ID_TOKEN_REQUEST_TOKEN"]})
token = json.load(urllib.request.urlopen(r))["value"]
body = token.split(".")[1]
claims = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
for k in ("aud", "sub", "environment", "ref", "event_name", "workflow_ref", "job_workflow_ref"):
    print("CLAIM", k, "=", claims.get(k, "<absent>"))
