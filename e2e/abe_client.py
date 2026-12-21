"""Python client of abe_service (long-running OpenABE process inside the container).

By default the service is started with
    docker exec -i <container> bash -c "export LD_LIBRARY_PATH=...; exec /openabe/examples/abe_service <mode>"
Set E2E_ABE_CMD to override the command (used for local protocol tests), e.g.
    E2E_ABE_CMD="/path/abe_service_stub {mode}"
"""
import os
import shlex
import struct
import subprocess
import time

CONTAINER = os.getenv("OPENABE_CONTAINER", "sbrc-openabe")
LD = "/openabe/deps/root/lib:/openabe/root/lib:/usr/local/lib"
BIN = os.getenv("E2E_ABE_BIN", "/openabe/examples/abe_service")


class AbeError(RuntimeError):
    pass


class AbeService:
    def __init__(self, mode: str, log_path: str = os.devnull):
        if mode not in ("b64", "bin"):
            raise ValueError("mode must be b64 or bin")
        custom = os.getenv("E2E_ABE_CMD")
        if custom:
            cmd = shlex.split(custom.format(mode=mode))
        else:
            cmd = ["docker", "exec", "-i", CONTAINER, "bash", "-c",
                   f"export LD_LIBRARY_PATH={LD}:$LD_LIBRARY_PATH; exec {BIN} {mode}"]
        self._log = open(log_path, "ab")
        self.p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=self._log, bufsize=0)
        self.mode = mode
        self.ping()

    # ------------------------------------------------------------ protocol
    def _read(self, n: int) -> bytes:
        buf = b""
        while len(buf) < n:
            chunk = self.p.stdout.read(n - len(buf))
            if not chunk:
                raise AbeError("abe_service closed the stream (see its log)")
            buf += chunk
        return buf

    def _call(self, op: bytes, *fields: bytes):
        msg = op + b"".join(struct.pack("<I", len(f)) + f for f in fields)
        self.p.stdin.write(msg)
        self.p.stdin.flush()
        status = self._read(1)[0]
        (n,) = struct.unpack("<I", self._read(4))
        payload = self._read(n) if n else b""
        return status, payload

    def _ok(self, op, *fields):
        st, pl = self._call(op, *fields)
        if st != 0:
            raise AbeError(f"op {op!r} failed (status {st}): {pl[:200]!r}")
        return pl

    # ------------------------------------------------------------ API
    def ping(self) -> float:
        t = time.perf_counter()
        self._ok(b"N")
        return (time.perf_counter() - t) * 1000.0

    def generate(self):
        self._ok(b"G")

    def export_mpk(self) -> bytes:
        return self._ok(b"X")

    def import_mpk(self, mpk: bytes):
        self._ok(b"P", mpk)

    def keygen(self, attrs: str, key_id: str) -> bytes:
        return self._ok(b"K", attrs.encode(), key_id.encode())

    def import_usk(self, key_id: str, usk: bytes):
        self._ok(b"I", key_id.encode(), usk)

    def encrypt(self, policy: str, plaintext: bytes) -> bytes:
        return self._ok(b"E", policy.encode(), plaintext)

    def decrypt(self, key_id: str, ciphertext: bytes):
        st, pl = self._call(b"D", key_id.encode(), ciphertext)
        if st == 0:
            return True, pl
        if st == 1:
            return False, b""
        raise AbeError(f"decrypt error (status {st}): {pl[:200]!r}")

    def close(self):
        try:
            self._call(b"Q")
        except Exception:  # noqa: BLE001
            pass
        try:
            self.p.stdin.close()
            self.p.wait(timeout=5)
        except Exception:  # noqa: BLE001
            self.p.kill()
        self._log.close()
