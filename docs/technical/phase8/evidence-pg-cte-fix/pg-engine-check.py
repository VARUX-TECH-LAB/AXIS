"""Execute probe SQL directly on an isolated, disposable PostgreSQL cluster."""
import json
import pathlib
import subprocess
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
with tempfile.TemporaryDirectory(prefix="axis-cte-pg-") as temporary:
    root = pathlib.Path(temporary)
    data = root / "data"
    socket = root / "socket"
    socket.mkdir()
    subprocess.run(["initdb", "-D", str(data), "-A", "trust", "--no-locale"], check=True)
    started = False
    try:
        subprocess.run(["pg_ctl", "-D", str(data), "-l", str(root / "server.log"), "-o",
                        f"-c listen_addresses='' -k {socket}", "-w", "start"], check=True)
        started = True
        command = ["psql", "-X", "-h", str(socket), "-d", "postgres", "-v", "ON_ERROR_STOP=1"]
        schema = """
CREATE TABLE accounts(id integer, tenant_id text, status text);
CREATE TABLE customer_feedback(tenant_id text, user_id integer, message text);
INSERT INTO accounts VALUES (7,'acme','old'),(8,'other','old');
"""
        subprocess.run(command, input=schema, text=True, check=True)
        for line in (HERE / "05-before-probe.txt").read_text().splitlines():
            if not line.startswith('{"analysis"'):
                continue
            record = json.loads(line)
            print(f"\nCASE={record['case']}\nSQL={record['sql']}", flush=True)
            result = subprocess.run(command, input="BEGIN;\n" + record["sql"] +
                                    ";\nSELECT count(*) AS remaining_accounts FROM accounts;\n"
                                    "SELECT count(*) AS feedback_rows FROM customer_feedback;\nROLLBACK;\n",
                                    text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            print(result.stdout, end="")
            print(f"EXIT_CODE={result.returncode}", flush=True)
        subprocess.run(command, input="SELECT version();", text=True, check=True)
    finally:
        if started:
            subprocess.run(["pg_ctl", "-D", str(data), "-m", "immediate", "-w", "stop"], check=True)
