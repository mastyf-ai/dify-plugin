"""Shared fixtures. The live fixture starts the real Mastyf check service (`mastyf-check serve`);
point MASTYF_CHECK_CJS at packages/check/dist/mastyf-check.cjs from mastyf-ai/mastyf.ai."""
import os
import shutil
import socket
import subprocess
import sys
import time

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
# Tests run on a developer machine, like Dify remote debugging, so loopback test servers are reachable.
# Tests of the loopback refusal clear this or pass allow_loopback=False.
os.environ["INSTALL_METHOD"] = "remote"

from tools._client import CheckClient, CheckServiceError  # noqa: E402

CJS = os.environ.get("MASTYF_CHECK_CJS", "")
LIVE_TOKEN = "live-test-token-" + "x" * 32
HAVE_SERVICE = bool(shutil.which("node") and os.path.isfile(CJS))


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


@pytest.fixture(scope="session")
def live_url():
    if not HAVE_SERVICE:
        pytest.skip("node or MASTYF_CHECK_CJS missing")
    port = free_port()
    env = {**os.environ, "MASTYF_CHECK_TOKEN": LIVE_TOKEN}
    proc = subprocess.Popen(["node", CJS, "serve", "--port", str(port), "--host", "127.0.0.1", "--log", "json"],
                            env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    base = f"http://127.0.0.1:{port}"
    for _ in range(100):
        try:
            CheckClient(base, LIVE_TOKEN, timeout=1).verify()
            break
        except CheckServiceError:
            time.sleep(0.1)
    yield base
    proc.terminate()
    proc.wait(10)
