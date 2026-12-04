"""Exercise the published wire format from a separate client on 127.0.0.1."""
import argparse
import base64
import gzip
import hashlib
import http.client
import io
import json
from pathlib import Path
import plistlib
import random
import ssl
import struct
import subprocess
import tempfile
import time
import uuid
import zlib

ROOT = Path(__file__).resolve().parents[1]
HOST = ROOT / "tests" / "LoopbackHost"


def cpio(files, *, directories=(), newc=False):
    out = io.BytesIO()
    members = [(name, b"", 0o40755) for name in directories]
    members += [(name, body, 0o100644) for name, body in files]
    members.append(("TRAILER!!!", b"", 0))
    for index, (name, body, mode) in enumerate(members, 1):
        path = name.encode() + b"\x00"
        if newc:
            fields = (index, mode, 0, 0, 1, 0, len(body), 0, 0, 0, 0, len(path), 0)
            header = "070701" + "".join(f"{i:08x}" for i in fields)
            out.write(header.encode() + path + bytes(-(len(header) + len(path)) % 4))
            out.write(body + bytes(-len(body) % 4))
        else:
            fields = (0, index, mode, 0, 0, 1, 0)
            header = ("070707" + "".join(f"{i:06o}" for i in fields)
                      + f"{0:011o}{len(path):06o}{len(body):011o}")
            out.write(header.encode() + path + body)
    return out.getvalue()


def archive(files, **options):
    return gzip.compress(cpio(files, **options))


def dvzip(cpio_bytes, *, store_first=False):
    # Each big-endian size describes the following payload. The high bit
    # marks a stored block. Each compressed block is a separate zlib stream.
    output = io.BytesIO()
    for start in range(0, len(cpio_bytes), 65536):
        block = cpio_bytes[start:start + 65536]
        stored = store_first and start == 0
        payload = block if stored else zlib.compress(block)
        size = len(payload) | (0x80000000 if stored else 0)
        output.write(struct.pack(">I", size))
        output.write(payload)
    return output.getvalue()


def verify(directory, port, fingerprint, *, idle_discovery=False):
    class Peer(http.client.HTTPSConnection):
        def __init__(self):
            # This ephemeral server's public fingerprint arrives via the local test
            # process. Pin it before sending any requests across this connection.
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            super().__init__("127.0.0.1", port, timeout=10, context=context)

        def connect(self):
            super().connect()
            actual = hashlib.sha256(self.sock.getpeercert(binary_form=True)).hexdigest()
            if actual != fingerprint.replace(":", "").lower():
                self.close()
                raise AssertionError("Unexpected loopback TLS certificate")

        def post(self, route, body, transfer_id=None, chunked=False, content_type=None):
            mime = content_type or ("application/x-cpio" if route == "Upload" else "application/octet-stream")
            headers = {"Content-Type": mime}
            if transfer_id:
                headers["TransferID"] = transfer_id
            self.request("POST", "/" + route, io.BytesIO(body) if chunked else body,
                         headers=headers, encode_chunked=chunked)
            response = self.getresponse()
            return response.status, response.read()

        def ask_reply(self, files, transfer_id, wrapper=None):
            prefix = f"./{wrapper}/" if wrapper else "./"
            offer = {"SenderComputerName": "Fixture", "TransferID": {"id": transfer_id},
                     "Files": [{"FileName": name, "FileBomPath": prefix + name,
                                "FileIsDirectory": False, "FileSize": len(body)}
                               for name, body in files]}
            return self.post("Ask", plistlib.dumps(offer, fmt=plistlib.FMT_BINARY))

        def ask(self, files, transfer_id, wrapper=None):
            return self.ask_reply(files, transfer_id, wrapper)[0]

    def check(label, condition):
        if not condition:
            raise AssertionError(label)
        print("PASS", label, flush=True)

    def check_media(route, body):
        check(f"{route} returns a binary plist", body.startswith(b"bplist00"))
        media = plistlib.loads(body).get("ReceiverMediaCapabilities")
        check(f"{route} media capabilities use plist data", isinstance(media, bytes))
        value = json.loads(media.decode("utf-8"))
        check(f"{route} advertises only integer version 1",
              value == {"Version": 1} and type(value["Version"]) is int)

    for fmt in (plistlib.FMT_BINARY, plistlib.FMT_XML):
        with closing(Peer()) as peer:
            data = plistlib.dumps({"SenderID": "001122334455"}, fmt=fmt)
            status, body = peer.post("Discover", data)
            check(f"{fmt.name} discovery and UTF-16 response",
                  status == 200 and plistlib.loads(body)["ReceiverComputerName"] == "测试电脑")
            check_media(f"{fmt.name} Discover", body)

    # A discovery POST can also be empty. In Everyone mode its optional
    # identity data never participates in file-transfer authorization.
    with closing(Peer()) as peer:
        status, body = peer.post("Discover", b"")
        check("empty everyone-mode discovery", status == 200 and
              plistlib.loads(body)["ReceiverComputerName"] == "测试电脑")

    # Put the next request's first byte in the same TLS write as Discover's
    # headers. A look-ahead must preserve that byte even when it is buffered.
    with closing(Peer()) as peer:
        peer.putrequest("POST", "/Discover")
        peer.putheader("Content-Length", "0")
        peer.endheaders(b"P")
        with peer.getresponse() as response:
            response.read()
            check("discovery before a buffered request byte", response.status == 200)
        # A second Discover on this connection reaches the server's 409
        # state check only if the full method, route and headers were parsed.
        peer.sock.sendall(b"OST /Discover HTTP/1.1\r\nContent-Length: 0\r\n\r\n")
        with http.client.HTTPResponse(peer.sock) as response:
            response.begin()
            response.read()
            check("next HTTP method preserves its buffered first byte", response.status == 409)

    if idle_discovery:
        with closing(Peer()) as peer:
            status, body = peer.post("Discover", b"")
            check("idle regression starts with a successful Discover",
                  status == 200 and plistlib.loads(body)["IsAirDropable"] is True)
            check("Discover kept the TLS connection open", peer.sock is not None)
            peer.auto_open = False  # A new TLS connection would hide the regression.
            print("Waiting 32 seconds before Ask on the same TLS connection", flush=True)
            time.sleep(32)
            peer.sock.settimeout(0.2)
            try:
                unexpected = peer.sock.recv(512)
            except TimeoutError:
                pass  # A quiet, still-open connection has no application data.
            else:
                raise AssertionError(f"idle TLS connection closed or sent an unsolicited response: {unexpected!r}")
            finally:
                peer.sock.settimeout(peer.timeout)
            status = peer.ask([("decline.txt", b"?")], str(uuid.uuid4()))
            # LoopbackHost's consent callback explicitly declines this fixture name.
            check(f"Ask after idle Discover reached the consent callback (HTTP {status})", status == 403)
        check("declined idle offer saved nothing", not any(directory.iterdir()))

    a = [("photo.txt", b"photo contents\n")]
    guid = str(uuid.uuid4())
    with closing(Peer()) as peer:
        check("consent required", peer.post("Upload", archive(a), guid)[0] >= 400)
    with closing(Peer()) as peer:
        check("declined recipient prompt", peer.ask([("decline.txt", b"?")], guid) >= 400)
    with closing(Peer()) as peer:
        status, body = peer.ask_reply(a, guid)
        check("accept regular file", status == 200)
        check_media("accepted Ask", body)
        with closing(Peer()) as newcomer:
            check("authorization stays on the accepted TLS connection",
                  newcomer.post("Upload", archive(a), guid)[0] >= 400)
        check("chunked gzip/odc file upload", peer.post("Upload", archive(a), guid, chunked=True)[0] == 200)
        check("saved bytes", (directory / "photo.txt").read_bytes() == a[0][1])
        check("approval consumed after upload", peer.post("Upload", archive(a), guid)[0] >= 400)
    with closing(Peer()) as peer:
        check("new offer allowed", peer.ask(a, guid) == 200)
        check("transfer ID matched", peer.post("Upload", archive(a), str(uuid.uuid4()))[0] >= 400)
    with closing(Peer()) as peer:
        check("second acceptance", peer.ask(a, guid) == 200)
        check("unoffered entry denied", peer.post("Upload", archive([("other.txt", b"private")]), guid)[0] >= 400)
    check("no file committed on failure", sorted(x.name for x in directory.iterdir()) == ["photo.txt"])
    batch = [("明信片.txt", "来自手机".encode()), ("note.txt", b"second file")]
    with closing(Peer()) as peer:
        check("multi-file offer", peer.ask(batch, guid) == 200)
        check("multi-file receive", peer.post("Upload", archive(batch), guid)[0] == 200)
    for name, data in batch:
        matches = list(directory.rglob(name))
        check("batch contents " + name, len(matches) == 1 and matches[0].read_bytes() == data)
    with closing(Peer()) as peer:
        new_a = [("photo.txt", b"another file")]
        check("repeat filename offered", peer.ask(new_a, guid) == 200)
        check("repeat filename saved", peer.post("Upload", archive(new_a), guid)[0] == 200)
    check("original preserved", (directory / "photo.txt").read_bytes() == a[0][1])
    check("renamed file contents", any(x.is_file() and x.read_bytes() == new_a[0][1] for x in directory.iterdir()))

    png = base64.b64decode("iVBORw0KGgoAAAANSUhEUgAAAAIAAAABCAIAAAB7QOjdAAAAD0lEQVR4nGNg"
                           "Wnj+90V+AAsWA04lia/XAAAAAElFTkSuQmCC")
    png_sha256 = "4ec8f55379e7e5792d99eb83be3d9a40669200f3057d8715b3cc7f609bd4d01d"
    # An AppleDouble v2 header with one 32-byte Finder Info entry.
    metadata = struct.pack(">II16sHIII", 0x00051607, 0x00020000, bytes(16), 1, 9, 38, 32) + bytes(32)
    wrapper = "NSIRD_AirDrop_Example"
    prefix = "./" + wrapper + "/"
    for image_name, newc in (("IMG_8370.PNG", False), ("IMG_8371.PNG", True)):
        image = (prefix + image_name, png)
        sidecar = (prefix + "._" + image_name, metadata)
        before = set(directory.rglob("*"))
        with closing(Peer()) as peer:
            check("accepted wrapped photo " + image_name, peer.ask([(image_name, png)], guid, wrapper) == 200)
            body = archive([image, sidecar] if newc else [sidecar, image],
                           directories=[".", "./" + wrapper], newc=newc)
            check("received wrapped photo " + image_name, peer.post("Upload", body, guid, chunked=newc)[0] == 200)
        saved = directory / image_name
        check("only the approved PNG was committed", set(directory.rglob("*")) - before == {saved})
        check("PNG SHA-256 " + image_name, hashlib.sha256(saved.read_bytes()).hexdigest() == png_sha256)

    before = set(directory.rglob("*"))
    image_name = "IMG_8370.PNG"
    photo = (prefix + image_name, png)
    sidecar = (prefix + "._" + image_name, metadata)
    for label, members, status in (
        ("unrelated metadata", [photo, (prefix + "._other.PNG", metadata)], 400),
        ("duplicate metadata", [photo, sidecar, sidecar], 400),
        ("metadata without the photo", [sidecar], 400),
        ("oversized metadata", [photo, (sidecar[0], bytes(1024 * 1024 + 1))], 413),
    ):
        with closing(Peer()) as peer:
            check("accepted offer before " + label, peer.ask([(image_name, png)], guid, wrapper) == 200)
            check("rejected " + label, peer.post("Upload", archive(members), guid)[0] == status)
        check("nothing committed for " + label, set(directory.rglob("*")) == before)

    explicit = [("note.txt", b"file"), ("._note.txt", b"also offered by name")]
    with closing(Peer()) as peer:
        check("accepted two explicitly named files", peer.ask(explicit, guid) == 200)
        check("both approved names received", peer.post("Upload", archive(explicit), guid)[0] == 200)
    saved = next(directory.rglob("._note.txt"))
    check("explicitly offered dot-underscore file retained", saved.read_bytes() == explicit[1][1])

    def inventory():
        return {path: hashlib.sha256(path.read_bytes()).digest() if path.is_file() else None
                for path in directory.rglob("*")}

    mime = "application/x-dvzip"
    # The file crosses block boundaries inside its data. The first block
    # contains deterministic binary content, the rest contains repeated text.
    binary = random.Random(2026).randbytes(65536)
    text = b"Photo description for a loopback transfer.\n" * 2200
    for label, data, stored, chunked in (
        ("stored + zlib / Content-Length", binary + text[:4000], True, False),
        ("three zlib streams / chunked HTTP", binary + text, False, True),
    ):
        offer = [("photo.txt", data)]
        compressed = dvzip(cpio(offer, newc=chunked), store_first=stored)
        before = inventory()
        with closing(Peer()) as peer:
            check("approved DVZip " + label, peer.ask(offer, guid) == 200)
            status, _ = peer.post("Upload", compressed, guid, chunked=chunked, content_type=mime)
            check(f"received DVZip {label} (HTTP {status})", status == 200)
        after = inventory()
        added = after.keys() - before.keys()
        check("one complete DVZip file with matching SHA-256: " + label,
              len(added) == 1 and after[next(iter(added))] == hashlib.sha256(data).digest())
        check("prior inbox contents retained after DVZip: " + label,
              {p: digest for p, digest in after.items() if p not in added} == before)

    before = inventory()
    declined = [("decline.txt", b"ordinary test file")]
    with closing(Peer()) as peer:
        check("DVZip offer explicitly declined", peer.ask(declined, guid) == 403)
    with closing(Peer()) as peer:
        check("DVZip upload requires its own consent", peer.post(
            "Upload", dvzip(cpio(declined)), guid, content_type=mime)[0] == 403)
    check("declined DVZip preserves the entire inbox", inventory() == before)

    # Both failed uploads contain a complete approved file before the error.
    # This exercises rollback even when its bytes have already been staged.
    small = [("photo.txt", b"approved file for rollback")]
    too_much_metadata = ("._photo.txt", bytes(1024 * 1024 + 1))
    two_files = small + [("note.txt", binary + text)]
    truncated = dvzip(cpio(two_files, newc=True))[:-1]  # incomplete final zlib block
    for label, offered, wire_body, expected in (
        ("metadata budget exceeded", small, dvzip(cpio(small + [too_much_metadata])), 413),
        ("truncated final block", two_files, truncated, 400),
    ):
        with closing(Peer()) as peer:
            check("approved DVZip before " + label, peer.ask(offered, guid) == 200)
            status, _ = peer.post("Upload", wire_body, guid, content_type=mime)
            check(f"rejected DVZip {label} (HTTP {status})", status == expected)
        check("DVZip rollback preserves every path and SHA-256: " + label, inventory() == before)


if __name__ == "__main__":
    from contextlib import closing
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--idle-discovery", action="store_true",
                        help="also idle for 32 seconds between Discover and Ask on one TLS connection")
    args = parser.parse_args()
    subprocess.run(["dotnet", "build", str(HOST), "-c", "Release", "--nologo"], check=True)
    with tempfile.TemporaryDirectory(prefix="marcodrop-check-") as temp:
        proc = subprocess.Popen(["dotnet", str(HOST / "bin/Release/net8.0/LoopbackHost.dll"), temp],
                                stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        try:
            port, pin = proc.stdout.readline().strip().split()
            verify(Path(temp), int(port), pin, idle_discovery=args.idle_discovery)
        finally:
            try:
                proc.communicate("\n", timeout=8)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
