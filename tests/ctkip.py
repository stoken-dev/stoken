#!/usr/bin/env python3
"""Optional HTTPS interoperability test using dlenski/rsa_ct_kip's fake server."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import threading

try:
    from rsa_ct_kip import fakeserver
    from werkzeug.serving import make_server
except ImportError:
    raise SystemExit(77)

if not shutil.which("openssl"):
    raise SystemExit(77)

stoken = os.getenv("STOKEN", "./stoken")
with tempfile.TemporaryDirectory() as directory:
    cert, key, seed, rc = (Path(directory) / name for name in
                           ("cert.pem", "key.pem", "seed", "stokenrc"))
    ca = Path(directory) / "ca.pem"
    ca_key = Path(directory) / "ca-key.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                    "-subj", "/CN=test CA", "-addext", "basicConstraints=critical,CA:TRUE",
                    "-keyout", ca_key, "-out", ca, "-days", "1"], check=True)
    csr = Path(directory) / "server.csr"
    subprocess.run(["openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes",
                    "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1",
                    "-out", csr, "-keyout", key], check=True)
    subprocess.run(["openssl", "x509", "-req", "-in", csr, "-CA", ca,
                    "-CAkey", ca_key, "-copy_extensions", "copy", "-days", "1",
                    "-out", cert], check=True)
    fakeserver.app.config.update(auth="123456789012", save_K_TOKEN=str(seed))
    server = make_server("127.0.0.1", 0, fakeserver.app,
                         ssl_context=(str(cert), str(key)))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = "https://127.0.0.1:%d/ctkip/services/CtkipService" % server.server_port
    os.environ.update(NO_PROXY="127.0.0.1", no_proxy="127.0.0.1")

    def provision(*args, code="123456789012"):
        return subprocess.run([stoken, "import", "--rcfile", rc, "--ctkip", url,
                               "--stdin", "--new-password=test", *args],
                              input=code + "\n", text=True, capture_output=True)

    os.environ.pop("CURL_CA_BUNDLE", None)
    assert provision().returncode and not seed.exists()
    os.environ["CURL_CA_BUNDLE"] = str(ca)
    assert provision(code="wrong").returncode and not rc.exists()
    result = provision()
    assert result.returncode == 0, result.stderr
    saved = rc.read_bytes()
    expected = seed.read_bytes().hex()
    assert expected not in (result.stdout + result.stderr).lower()
    show = subprocess.check_output([stoken, "show", "--seed", "--rcfile", rc,
                                    "--password=test"], text=True)
    assert expected in show.lower().replace(" ", ""), show
    assert "Tokencode digits : 8" in " ".join(show.split())
    assert "Seconds per tokencode : 60" in " ".join(show.split())
    seed.unlink()
    assert provision().returncode and not seed.exists()
    fakeserver.SERVER_FINISHED = fakeserver.SERVER_FINISHED.replace(
        "{MAC}", "AAAAAAAAAAAAAAAAAAAAAA==")
    result = provision("--force")
    assert result.returncode and "MAC verification failed" in result.stderr, result
    assert rc.read_bytes() == saved
    fakeserver.SERVER_FINISHED = fakeserver.SERVER_FINISHED.replace(
        "AAAAAAAAAAAAAAAAAAAAAA==", "{MAC}").replace(
        'TimeInterval="60"', 'TimeInterval="30"').replace(
        "<OTPLength>8", "<OTPLength>6")
    fakeserver.PROVISIONING_DATA = fakeserver.PROVISIONING_DATA.replace(
        "<AddPIN>1", "<AddPIN>0")
    result = provision("--force")
    assert result.returncode == 0, result.stderr
    show = subprocess.check_output([stoken, "show", "--rcfile", rc,
                                    "--password=test"], text=True)
    fields = " ".join(show.split())
    assert "Tokencode digits : 6" in fields
    assert "Seconds per tokencode : 30" in fields
    assert "PIN mode : 0" in fields
    server.shutdown()
