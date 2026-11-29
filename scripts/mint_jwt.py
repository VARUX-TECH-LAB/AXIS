import base64, json, hmac, hashlib, time

def b64u(bs):
    return base64.urlsafe_b64encode(bs).decode().rstrip('=')

header = {"alg":"HS256","typ":"JWT"}
payload = {
    "actor":"control-plane",
    "tenant":"acme",
    "role":"admin",
    "environment":"prod",
    "app":"control-plane",
    "host":"control-plane",
    "exp": int(time.time()) + 300,
}
secret = "axis-enterprise-local-jwt-demo-secret-000000000000"
header_b = b64u(json.dumps(header).encode('utf-8'))
payload_b = b64u(json.dumps(payload).encode('utf-8'))
sig = hmac.new(secret.encode('utf-8'), f"{header_b}.{payload_b}".encode('utf-8'), hashlib.sha256).digest()
sig_b = b64u(sig)
print(f"{header_b}.{payload_b}.{sig_b}")
