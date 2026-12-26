"""Exercise the packaged CLI against synthetic plaintext capabilities."""
import socket
import subprocess
import sys
import threading
from pathlib import Path


def scenario(binary, protocol, greeting, expected_command, reply, positive):
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(8)
        commands = []
        errors = []

        def serve():
            try:
                conn, _ = listener.accept()
                with conn:
                    conn.settimeout(7)
                    conn.sendall(greeting)
                    with conn.makefile("rb") as stream:
                        line = stream.readline()
                        commands.append(line)
                        if line.startswith(expected_command):
                            conn.sendall(reply)
            except OSError as exc:
                errors.append(str(exc))

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        result = subprocess.run(
            [binary, "probe", protocol, "--host", "127.0.0.1",
             "--port", str(listener.getsockname()[1])],
            capture_output=True, text=True, timeout=12, check=False,
        )
        thread.join(10)
        assert not thread.is_alive() and not errors, (protocol, errors)
        assert commands and commands[0].startswith(expected_command), (protocol, commands)
        if positive:
            assert result.returncode == 0, (protocol, result.stderr)
            assert "TLS, login and mail delivery were not tested" in result.stdout, result.stdout
        else:
            assert result.returncode != 0, (protocol, result.stdout)
            assert "passed" not in result.stdout, result.stdout


if __name__ == "__main__":
    executable = str(Path(sys.argv[1]).resolve())
    for proto, greeting, command, good, bad in [
        ("smtp", b"220 fixture.example\r\n", b"EHLO ", b"250-fixture\r\n250 STARTTLS\r\n",
         b"550 EHLO rejected\r\n"),
        ("imap", b"* OK fixture\r\n", b"A001 CAPABILITY", b"* CAPABILITY IMAP4rev1 STARTTLS\r\nA001 OK finish\r\n",
         b"A001 NO CAPABILITY failed\r\n"),
        ("pop3", b"+OK fixture\r\n", b"CAPA", b"+OK capabilities\r\nSTLS\r\n.\r\n",
         b"-ERR CAPA rejected\r\n"),
    ]:
        scenario(executable, proto, greeting, command, good, True)
        scenario(executable, proto, greeting, command, bad, False)
    print("SMTP, IMAP and POP3 CLI loopback success and rejection passed")
