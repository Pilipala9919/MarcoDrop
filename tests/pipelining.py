"""Exercise early AirDrop Uploads against a gated HTTPS receiver on loopback."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import hashlib
import http.client
from pathlib import Path
import plistlib
import random
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import time
import uuid

from loopback import HOST, cpio, dvzip


@contextmanager
def gated_host(inbox, control):
    host = HOST / "bin/Release/net8.0/LoopbackHost.dll"
    proc = subprocess.Popen(["dotnet", str(host), str(inbox), "--gated", str(control)],
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    with ThreadPoolExecutor(max_workers=1) as pool:
        try:
            port, pin = pool.submit(proc.stdout.readline).result(timeout=15).strip().split()
            yield int(port), pin.replace(":", "").lower()
        finally:
            try:
                proc.communicate("\n", timeout=8)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)


def connect(port, certificate_hash):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    with socket.create_connection(("127.0.0.1", port), timeout=8) as transport:
        transport.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 32 * 1024)
        tls = context.wrap_socket(transport, server_hostname="localhost")
    if hashlib.sha256(tls.getpeercert(binary_form=True)).hexdigest() != certificate_hash:
        tls.close()
        raise AssertionError("Unexpected loopback TLS certificate")
    return tls


def requests(data):
    transfer_id = str(uuid.uuid4())
    offer = {"SenderComputerName": "Fixture", "TransferID": {"id": transfer_id},
             "Files": [{"FileName": "photo.txt", "FileBomPath": "./photo.txt",
                        "FileIsDirectory": False, "FileSize": len(data)}]}
    plist = plistlib.dumps(offer, fmt=plistlib.FMT_BINARY)
    ask = (f"POST /Ask HTTP/1.1\r\nContent-Length: {len(plist)}\r\n"
           "Content-Type: application/octet-stream\r\n\r\n").encode("ascii") + plist
    body = dvzip(cpio([("photo.txt", data)], newc=True), store_first=True)
    header = (f"POST /Upload HTTP/1.1\r\nContent-Length: {len(body)}\r\n"
              f"Content-Type: application/x-dvzip\r\nTransferID: {transfer_id}\r\n\r\n").encode("ascii")
    return ask, header + body


def response(stream):
    # A shared stream preserves the next status line when the server puts both
    # responses into consecutive TLS writes and the client reads ahead.
    status = stream.readline(256).split()
    assert len(status) >= 2 and status[0] == b"HTTP/1.1", f"Unexpected status line: {status}"
    headers = http.client.parse_headers(stream)
    length = int(headers["Content-Length"])
    body = stream.read(length)
    assert len(body) == length
    return int(status[1]), body


def wait_for_marker(path):
    deadline = time.monotonic() + 5
    while not path.exists():
        assert time.monotonic() < deadline, f"Missing test marker: {path.name}"
        time.sleep(0.01)


def wait_for_consent(control, inbox, tls):
    wait_for_marker(control / "1.pending")
    # Leave the sender's already transmitted Upload queued through multiple
    # confirmation polls, looking for final files as well as staging directories.
    for _ in range(10):
        assert not any(inbox.iterdir()), "The server wrote to the inbox before consent"
        time.sleep(0.025)
    normal_timeout = tls.gettimeout()
    tls.settimeout(0.15)
    try:
        premature = tls.recv(1)
    except TimeoutError:
        pass
    else:
        raise AssertionError(f"Expected an open, quiet connection before consent, received {premature!r}")
    finally:
        tls.settimeout(normal_timeout)


def other_connection_has_no_consent(endpoint, upload):
    with connect(*endpoint) as newcomer, newcomer.makefile("rb") as stream:
        # The upload has its predecessor's TransferID. A header is enough to
        # receive the normal denial without sending the same large body again.
        newcomer.sendall(upload[:upload.index(b"\r\n\r\n") + 4])
        assert response(stream)[0] == 403, "Consent followed the sender to another TLS connection"


def run_case(work, case, data):
    inbox, control = work / "inbox", work / "gate"
    inbox.mkdir(parents=True)
    control.mkdir()
    ask, upload = requests(data)
    abandoned = case.startswith("disconnect")
    with gated_host(inbox, control) as endpoint:
        with connect(*endpoint) as tls:
            reset = case == "disconnect-reset-complete"
            if reset:
                (control / "1.watch").write_text(str(tls.getsockname()[1]), encoding="ascii")
            # In the small case, both complete requests occupy one TLS write.
            # The large case queues over 2 MiB, well beyond our send buffer.
            prefix = len(upload) if len(upload) < 8192 else 32 * 1024
            tls.sendall(ask + upload[:prefix])
            wait_for_consent(control, inbox, tls)
            if abandoned:
                # A sender can leave with either a complete small Upload queued
                # or only the first part of a larger Upload transmitted.
                if reset:
                    wait_for_marker(control / "1.connected")
                    # Abort both TCP directions. A FIN alone permits half-close:
                    # a complete request may still be approved on that connection.
                    linger = struct.pack("HH" if sys.platform == "win32" else "ii", 1, 0)
                    tls.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, linger)
                tls.close()
                if reset:
                    wait_for_marker(control / "1.gone")
                (control / "1.accept").touch()
            else:
                with ThreadPoolExecutor(max_workers=1) as writer:
                    pending_write = writer.submit(tls.sendall, upload[prefix:]) if prefix < len(upload) else None
                    if pending_write is not None:
                        time.sleep(0.15)
                        assert not any(inbox.iterdir()), "Queuing a larger Upload started a write before consent"
                    (control / ("1.decline" if case == "decline" else "1.accept")).touch()
                    if pending_write is not None:
                        pending_write.result(timeout=8)
                    with tls.makefile("rb") as stream:
                        status, body = response(stream)
                        if case == "decline":
                            assert status == 403 and not body, "Expected the Ask denial"
                            assert not stream.read(1), "An Upload response followed a declined Ask"
                        else:
                            assert status == 200 and plistlib.loads(body)["ReceiverComputerName"] == "测试电脑"
                            assert response(stream) == (200, b""), "Expected Upload acknowledgement second"
        other_connection_has_no_consent(endpoint, upload)
        if abandoned:
            # A fresh offer reaches a fresh prompt only after the receiver has
            # released the old transfer reservation. A 429 means cleanup is pending.
            deadline = time.monotonic() + 6
            while not (control / "2.pending").exists():
                assert time.monotonic() < deadline, "Abandoned offer did not release its reservation"
                with connect(*endpoint) as probe, probe.makefile("rb") as stream:
                    probe.sendall(ask)
                    (control / "2.decline").touch()
                    status, _ = response(stream)
                    assert status in (403, 429), "Old approval leaked into the new Ask"
                if status == 429:
                    time.sleep(0.03)
            assert status == 403
        if case.startswith("accept"):
            assert list(inbox.iterdir()) == [inbox / "photo.txt"], "Unexpected committed or staging files"
            assert hashlib.sha256((inbox / "photo.txt").read_bytes()).digest() == hashlib.sha256(data).digest()
        else:
            assert not any(inbox.iterdir()), "Failed transfer left a file or staging directory"
    print(f"PASS {case}: early DVZip, {len(data)} file bytes", flush=True)


if __name__ == "__main__":
    subprocess.run(["dotnet", "build", str(HOST), "-c", "Release", "--nologo"], check=True)
    small = b"queued photo fixture"
    large = random.Random(12).randbytes(2 * 1024 * 1024 + 7)
    with tempfile.TemporaryDirectory(prefix="marcodrop-pipelining-") as tmp:
        for case, data in (("accept-small", small), ("accept-large", large),
                           ("decline", small), ("disconnect-partial", large),
                           ("disconnect-reset-complete", small)):
            run_case(Path(tmp) / case, case, data)
