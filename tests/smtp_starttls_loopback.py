"""Verify strict SMTP STARTTLS against disposable localhost certificates."""
import os
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import tempfile
import threading


def exchange(binary, context, trust, host, expected):
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(8)
        commands = []
        problems = []

        def serve():
            try:
                conn, _ = listener.accept()
                with conn:
                    conn.settimeout(7)
                    conn.sendall(b"220 localhost fixture\r\n")
                    with conn.makefile("rb") as stream:
                        line = stream.readline()
                        commands.append(line)
                        assert line.startswith(b"EHLO ")
                        conn.sendall(b"250-localhost\r\n250 STARTTLS\r\n")
                        line = stream.readline()
                        commands.append(line)
                        assert line == b"STARTTLS\r\n"
                    conn.sendall(b"220 begin TLS\r\n")
                    try:
                        with context.wrap_socket(conn, server_side=True) as secure:
                            with secure.makefile("rb") as stream:
                                line = stream.readline()
                                commands.append(line)
                                assert line.startswith(b"EHLO ")
                                secure.sendall(b"250-localhost\r\n250 SIZE 12345\r\n")
                    except (ssl.SSLError, ConnectionError):
                        if expected:
                            raise
            except (OSError, AssertionError) as err:
                problems.append(repr(err))

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        env = os.environ.copy()
        env["SSL_CERT_FILE"] = str(trust)
        env["SSL_CERT_DIR"] = str(trust.parent / "empty")
        result = subprocess.run(
            [binary, "probe", "smtp-starttls", "--host", host, "--port", str(listener.getsockname()[1])],
            env=env, capture_output=True, text=True, timeout=12, check=False,
        )
        thread.join(10)
        assert not thread.is_alive() and not problems, problems
        assert commands and commands[1] == b"STARTTLS\r\n", commands
        if expected:
            assert len(commands) == 3 and result.returncode == 0, (commands, result.stderr)
            assert "verified certificate and post-upgrade EHLO" in result.stdout, result.stdout
        else:
            assert len(commands) == 2 and result.returncode != 0, (commands, result.stdout)
            assert "verified certificate" not in result.stdout, result.stdout


def cert(root, stem, name):
    key, crt = root / (stem + ".key"), root / (stem + ".pem")
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
         "-keyout", str(key), "-out", str(crt), "-subj", f"/CN={name}",
         "-addext", f"subjectAltName=DNS:{name}"],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    return crt, key


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        (root / "empty").mkdir()
        known, key = cert(root, "fixture", "localhost")
        unrelated, _ = cert(root, "unrelated", "unrelated.invalid")
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(known, key)
        binary = str(Path(sys.argv[1]).resolve())
        exchange(binary, ctx, known, "localhost", True)
        exchange(binary, ctx, known, "127.0.0.1", False)
        exchange(binary, ctx, unrelated, "localhost", False)
        print("SMTP STARTTLS: trusted upgrade passed; wrong hostname and untrusted certificate refused")
