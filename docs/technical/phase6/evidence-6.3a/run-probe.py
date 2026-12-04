from pathlib import Path
import subprocess, json
root = Path(__file__).resolve().parents[4]
evidence = Path(__file__).resolve().parent
cmd = ["cargo", "+1.95.0", "build", "--locked", "-p", "protocol-mysql", "--lib", "--message-format=json"]
print("$", *cmd, flush=True)
r = subprocess.run(cmd, cwd=root, text=True, stdout=subprocess.PIPE)
print(r.stdout, end="", flush=True)
print("build_exit=", r.returncode, flush=True)
r.check_returncode()
artifacts = [json.loads(line) for line in r.stdout.splitlines() if line.startswith("{")]
libs = [filename for item in artifacts if item.get("reason") == "compiler-artifact" and item.get("target", {}).get("name") == "protocol_mysql" for filename in item["filenames"] if filename.endswith(".rlib")]
cmd = ["rustc", "+1.95.0", "--edition=2021", str(evidence / "probe.rs"), "-L", "dependency=" + str(root / "target/debug/deps"), "--extern", "protocol_mysql=" + libs[-1], "-o", "/tmp/axis-6.3a-probe"]
print("$", *cmd, flush=True)
r = subprocess.run(cmd, cwd=root)
print("compile_exit=", r.returncode, flush=True)
r.check_returncode()
print("$ /tmp/axis-6.3a-probe", flush=True)
r = subprocess.run(["/tmp/axis-6.3a-probe"], cwd=root)
print("run_exit=", r.returncode, flush=True)
r.check_returncode()
