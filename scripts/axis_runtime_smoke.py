import argparse
import json
import sys
import urllib.error
import urllib.request


class SmokeFailure(Exception):
    pass


class AxisClient:
    def __init__(self, base_url):
        self.base_url = base_url.rstrip("/")

    def request(self, method, path, body=None, timeout=10):
        data = None
        headers = {"accept": "application/json"}
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["content-type"] = "application/json"
        req = urllib.request.Request(self.base_url + path, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read().decode("utf-8", errors="replace")
                return resp.status, parse_json(raw), raw
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode("utf-8", errors="replace")
            return exc.code, parse_json(raw), raw


def parse_json(raw):
    try:
        return json.loads(raw)
    except Exception as exc:
        raise SmokeFailure(f"response was not valid JSON: {exc}: {raw[:240]}")


def require(condition, message):
    if not condition:
        raise SmokeFailure(message)


def print_pass(label):
    print(f"[PASS] {label}")


def safe_query_payload(sql):
    return {
        "actor": "runtime-smoke",
        "actor_type": "human",
        "app": "axis-runtime-smoke",
        "tenant": "default",
        "role": "reader",
        "host": "smoke",
        "env": "prod",
        "sql": sql,
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--base", default="http://localhost:6543")
    parser.add_argument("--check-rate-limit", action="store_true")
    args = parser.parse_args()

    client = AxisClient(args.base)
    try:
        status, health, raw = client.request("GET", "/health")
        require(status == 200, f"GET /health expected 200, got {status}: {raw[:240]}")
        require(health.get("status") == "ok", "health.status must be ok")
        print_pass("GET /health")

        status, metrics, raw = client.request("GET", "/runtime/metrics")
        require(status == 200, f"GET /runtime/metrics expected 200, got {status}: {raw[:240]}")
        for field in ("status", "uptime_seconds", "requests", "decisions", "limits", "policy", "audit"):
            require(field in metrics, f"/runtime/metrics missing {field}")
        require(metrics["status"] == "ok", "/runtime/metrics status must be ok")
        print_pass("GET /runtime/metrics")

        status, query, raw = client.request("POST", "/query", safe_query_payload("SELECT 1"))
        require(status == 200, f"POST /query safe SELECT expected 200, got {status}: {raw[:240]}")
        require(query.get("decision") == "ALLOW", "safe SELECT did not return ALLOW")
        print_pass("POST /query safe SELECT")

        oversized_sql = "SELECT '" + ("x" * 262200) + "'"
        status, error, raw = client.request("POST", "/query", safe_query_payload(oversized_sql))
        require(status == 413, f"oversized SQL expected 413, got {status}: {raw[:240]}")
        require(error.get("error", {}).get("code") == "sql_too_large", "oversized SQL error code invalid")
        require("xxxxx" not in json.dumps(error), "oversized SQL response leaked raw SQL")
        print_pass("POST /query oversized SQL structured error")

        if args.check_rate_limit:
            limited = False
            for _ in range(200):
                status, body, _ = client.request("POST", "/query", safe_query_payload("SELECT 1"), timeout=5)
                if status == 429:
                    require(body.get("error", {}).get("code") == "rate_limited", "429 did not use rate_limited code")
                    limited = True
                    break
            require(limited, "rate limit check did not observe HTTP 429")
            print_pass("bounded rate limit check")

        print("[PASS] runtime smoke completed")
    except SmokeFailure as exc:
        print(f"[FAIL] {exc}")
        sys.exit(1)


if __name__ == "__main__":
    main()
