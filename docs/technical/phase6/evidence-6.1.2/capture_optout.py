"""Capture the binary's real signed startup opt-out; never retain private keys."""
import os, pathlib, shutil, socket, subprocess, tempfile, time
repo = pathlib.Path.cwd()
out = repo/'docs/technical/phase6/evidence-6.1.2'
with tempfile.TemporaryDirectory(prefix='axis612-optout-') as directory:
    directory = pathlib.Path(directory)
    subprocess.run([repo/'target/debug/axis-evidence-keygen', '--out', directory/'keys'], check=True, stdout=subprocess.DEVNULL)
    key = next((directory/'keys').glob('*.private.json'))
    sock = socket.socket(); sock.bind(('127.0.0.1', 0)); port = sock.getsockname()[1]; sock.close()
    env = {k:v for k,v in os.environ.items() if not k.startswith('AXIS_MYSQL_')}
    env['AXIS_MYSQL_ENGINE_SAFETY'] = 'off'
    with open(directory/'stderr', 'w') as errors:
        process = subprocess.Popen([repo/'target/debug/axis-mysql-tap', f'127.0.0.1:{port}', '127.0.0.1:3307', directory/'audit.wal', key], cwd=directory, env=env, stdout=subprocess.DEVNULL, stderr=errors)
        try:
            for _ in range(100):
                if 'listening on' in (directory/'stderr').read_text(): break
                assert process.poll() is None
                time.sleep(.05)
            else: raise RuntimeError('listener did not start')
            log = (directory/'stderr').read_text()
            assert 'WARN' in log and 'MYSQL ENGINE SAFETY DISABLED' in log
            shutil.copy(directory/'audit.wal', out/'signed-optout.wal')
            shutil.copy(directory/'epochs.log', out/'signed-optout.epochs.log')
            print(log)
        finally:
            process.terminate(); process.wait(timeout=5)
