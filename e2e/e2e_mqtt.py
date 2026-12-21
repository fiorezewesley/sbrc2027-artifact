"""End-to-end MQTT experiment: protection modes under load.

Modes
  plain    no protection (baseline)
  abe_b64  current prototype format: CP-ABE (base64 context) + Base64 + JSON envelope
  abe_bin  CP-ABE per message, binary ciphertext as MQTT payload
  hybrid   CP-ABE encapsulates a 32-byte AES-GCM key once per epoch (key message on
           the same topic); every reading is protected with AES-GCM only

One run = one producer gateway (this process) + k subscriber gateways (one process
each, as separate organizations), all through the Mosquitto broker. Every reading
carries its scheduled time; a subscriber records when the plaintext becomes available.

Usage (from the repository root, venv active):
  python e2e/e2e_mqtt.py run --mode hybrid --rate 50 --subs 4 --duration 20
Roles used internally: run (orchestrator + producer) and sub (subscriber).
"""
import argparse, base64, csv, json, os, queue, signal, statistics, subprocess, sys
import tempfile, threading, time
from pathlib import Path

import paho.mqtt.client as mqtt
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from abe_client import AbeService  # noqa: E402

POLICY = "attr1 or attr2"
AUTH_ATTRS, UNAUTH_ATTRS = "|attr1", "|attr3"
T_KEY, T_DATA = 1, 2


def svc_mode(mode):
    return "b64" if mode == "abe_b64" else "bin"


def mqtt_client(cid):
    c = mqtt.Client(callback_api_version=mqtt.CallbackAPIVersion.VERSION2, client_id=cid,
                    protocol=mqtt.MQTTv311)
    c.max_inflight_messages_set(100)
    c.max_queued_messages_set(0)
    return c


def plaintext(i, t_sched_ns):
    # same fields and size class as the ESP32/DHT22 readings of the PoC (~125 B)
    return json.dumps({"sensor_id": "sensor_001", "source": "esp32_dht22", "sequence": i,
                       "temperature": round(22 + (i % 50) / 10, 1),
                       "humidity": round(60 + (i % 30) / 10, 1),
                       "t_sched_ns": t_sched_ns}, separators=(",", ":")).encode()


# ======================================================================== subscriber
def role_sub(a):
    svc = None
    if a.mode != "plain":
        svc = AbeService(svc_mode(a.mode), log_path=a.out + ".service.log")
        svc.import_mpk(Path(a.mpk).read_bytes())
        svc.import_usk("k", Path(a.usk).read_bytes())
    q = queue.Queue()
    expected = {"n": None}
    subscribed = set()
    ready_written = threading.Event()

    def on_connect(c, u, flags, rc, props=None):
        c.subscribe([(a.topic, a.qos), (a.ctrl, 1)])

    def on_subscribe(c, u, mid, rcs, props=None):
        subscribed.add(mid)
        if not ready_written.is_set():
            Path(a.ready).write_text("ready")
            ready_written.set()

    def on_message(c, u, msg):
        t = time.time_ns()
        if msg.topic == a.ctrl:
            expected["n"] = json.loads(msg.payload)["count"]
            q.put((t, None))
        else:
            q.put((t, msg.payload))

    c = mqtt_client(f"sub-{a.id}-{os.getpid()}")
    c.on_connect, c.on_subscribe, c.on_message = on_connect, on_subscribe, on_message
    c.connect(a.host, a.port, keepalive=60)
    c.loop_start()

    keys = {}
    rows = []
    n_data = 0
    deadline = time.time() + a.timeout
    while time.time() < deadline:
        try:
            t_recv, payload = q.get(timeout=0.5)
        except queue.Empty:
            if expected["n"] is not None and n_data >= expected["n"]:
                break
            continue
        if payload is None:  # END marker
            if n_data >= expected["n"]:
                break
            continue
        qlen = q.qsize()
        t0 = time.perf_counter()
        kind, ok, pt = "data", False, b""
        if a.mode == "plain":
            ok, pt = True, payload
        elif a.mode == "abe_b64":
            ct = base64.b64decode(json.loads(payload)["ciphertext_b64"])
            ok, pt = svc.decrypt("k", ct)
        elif a.mode == "abe_bin":
            ok, pt = svc.decrypt("k", payload)
        else:  # hybrid
            typ, epoch = payload[0], int.from_bytes(payload[1:5], "big")
            if typ == T_KEY:
                kind = "key"
                ok, k = svc.decrypt("k", payload[5:])
                if ok:
                    keys[epoch] = AESGCM(k)
            else:
                g = keys.get(epoch)
                if g is not None:
                    try:
                        pt = g.decrypt(payload[5:17], payload[17:], payload[:5])
                        ok = True
                    except Exception:  # noqa: BLE001
                        ok = False
        dec_ms = (time.perf_counter() - t0) * 1000.0
        t_ready = time.time_ns()
        seq, t_sched = -1, -1
        if ok and kind == "data":
            d = json.loads(pt)
            seq, t_sched = d["sequence"], d["t_sched_ns"]
        if kind == "data":
            n_data += 1
        rows.append((kind, seq, t_sched, t_recv, t_ready, round(dec_ms, 4), len(payload), int(ok), qlen))
        if expected["n"] is not None and n_data >= expected["n"]:
            break

    c.loop_stop()
    c.disconnect()
    if svc:
        svc.close()
    with open(a.out, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["kind", "seq", "t_sched_ns", "t_recv_ns", "t_ready_ns", "proc_ms", "wire_bytes", "ok", "queue_len"])
        w.writerows(rows)
    json.dump({"expected": expected["n"], "received_data": n_data, "timed_out": time.time() >= deadline},
              open(a.out + ".status.json", "w"))


# ======================================================================== orchestrator + producer
def role_run(a):
    stamp = time.strftime("%Y%m%d_%H%M%S")
    run_id = f"{a.mode}_r{a.rate:g}_k{a.subs}_u{a.unauth}_{stamp}"
    rdir = Path(a.out) / run_id
    rdir.mkdir(parents=True, exist_ok=True)
    topic, ctrl = f"e2e/{run_id}/data", f"e2e/{run_id}/ctrl"
    tmp = Path(tempfile.mkdtemp(prefix="e2e_keys_"))

    # ---------------------------------------------------------------- keys
    mpk_f = tmp / "mpk.bin"
    sub_keys = []
    if a.mode != "plain":
        master = AbeService(svc_mode(a.mode), log_path=str(rdir / "master.service.log"))
        master.generate()
        mpk_f.write_bytes(master.export_mpk())
        for i in range(a.subs + a.unauth):
            attrs = AUTH_ATTRS if i < a.subs else UNAUTH_ATTRS
            f = tmp / f"usk_{i}.bin"
            f.write_bytes(master.keygen(attrs, f"sub{i}"))
            sub_keys.append(f)
        master.close()

    # ---------------------------------------------------------------- subscribers
    procs = []
    timeout = a.duration + a.drain + 30
    for i in range(a.subs + a.unauth):
        ready = tmp / f"ready_{i}"
        args = [sys.executable, str(Path(__file__).resolve()), "sub", "--mode", a.mode, "--id", str(i),
                "--host", a.host, "--port", str(a.port), "--qos", str(a.qos),
                "--topic", topic, "--ctrl", ctrl, "--ready", str(ready),
                "--out", str(rdir / f"sub_{i}{'_unauth' if i >= a.subs else ''}.csv"),
                "--timeout", str(timeout)]
        if a.mode != "plain":
            args += ["--mpk", str(mpk_f), "--usk", str(sub_keys[i])]
        procs.append((subprocess.Popen(args), ready))
    t_wait = time.time()
    while not all(r.exists() for _, r in procs):
        if time.time() - t_wait > 60 or any(p.poll() is not None for p, _ in procs):
            for p, _ in procs:
                p.kill()
            sys.exit("[error] subscribers did not become ready")
        time.sleep(0.05)

    # ---------------------------------------------------------------- producer
    svc = None
    if a.mode != "plain":
        svc = AbeService(svc_mode(a.mode), log_path=str(rdir / "producer.service.log"))
        svc.import_mpk(mpk_f.read_bytes())
    pipe_ms = statistics.median([svc.ping() for _ in range(50)]) if svc else 0.0

    pub = mqtt_client(f"prod-{os.getpid()}")
    pub.connect(a.host, a.port, keepalive=60)
    pub.loop_start()
    time.sleep(0.5)

    n = int(round(a.rate * a.duration))
    period = 1e9 / a.rate
    t0 = time.time_ns() + int(0.5e9)
    epoch_ns = int(a.epoch * 1e9)
    cur_epoch, aes = None, None
    prow = []
    last = None
    for i in range(n):
        t_sched = t0 + int(i * period)
        dt = (t_sched - time.time_ns()) / 1e9
        if dt > 0:
            time.sleep(dt)
        pt = plaintext(i, t_sched)
        if a.mode == "hybrid":
            e = (t_sched - t0) // epoch_ns
            if e != cur_epoch:
                key = os.urandom(32)
                tk = time.perf_counter()
                kem = svc.encrypt(POLICY, key)
                kem_ms = (time.perf_counter() - tk) * 1000.0
                kmsg = bytes([T_KEY]) + int(e).to_bytes(4, "big") + kem
                pub.publish(topic, kmsg, qos=a.qos)
                prow.append(("key", -1, t_sched, time.time_ns(), round(kem_ms, 4), len(kmsg)))
                cur_epoch, aes = e, AESGCM(key)
        te = time.perf_counter()
        if a.mode == "plain":
            payload = pt
        elif a.mode == "abe_b64":
            ct = svc.encrypt(POLICY, pt)
            payload = json.dumps({"status": "encrypted", "policy": POLICY,
                                  "ciphertext_b64": base64.b64encode(ct).decode()}).encode()
        elif a.mode == "abe_bin":
            payload = svc.encrypt(POLICY, pt)
        else:
            nonce = os.urandom(12)
            hdr = bytes([T_DATA]) + int(cur_epoch).to_bytes(4, "big")
            payload = hdr + nonce + aes.encrypt(nonce, pt, hdr)
        enc_ms = (time.perf_counter() - te) * 1000.0
        last = pub.publish(topic, payload, qos=a.qos)
        prow.append(("data", i, t_sched, time.time_ns(), round(enc_ms, 4), len(payload)))
        if i == 0:
            plain_len = len(pt)
    if last is not None and a.qos > 0:
        last.wait_for_publish(timeout=60)
    t_end = time.time_ns()
    pub.publish(ctrl, json.dumps({"count": n}), qos=1).wait_for_publish(timeout=30)

    # ---------------------------------------------------------------- wait subscribers
    for p, _ in procs:
        try:
            p.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            p.send_signal(signal.SIGTERM)
    pub.loop_stop()
    pub.disconnect()
    if svc:
        svc.close()

    with open(rdir / "producer.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["kind", "seq", "t_sched_ns", "t_pub_ns", "proc_ms", "wire_bytes"])
        w.writerows(prow)
    meta = dict(run_id=run_id, mode=a.mode, rate=a.rate, subs=a.subs, unauth=a.unauth,
                duration_s=a.duration, epoch_s=a.epoch, qos=a.qos, n_sent=n,
                plaintext_bytes=plain_len, pipe_rtt_ms=round(pipe_ms, 4),
                producer_span_s=round((t_end - t0) / 1e9, 3), policy=POLICY)
    json.dump(meta, open(rdir / "meta.json", "w"), indent=2)
    summarize(rdir, meta, Path(a.out) / "summary_e2e.csv")
    for f in tmp.iterdir():
        f.unlink()
    tmp.rmdir()


def pct(x, p):
    x = sorted(x)
    if not x:
        return float("nan")
    k = (len(x) - 1) * p / 100
    lo, hi = int(k), min(int(k) + 1, len(x) - 1)
    return x[lo] + (x[hi] - x[lo]) * (k - lo)


def summarize(rdir, meta, summary_f):
    prod = list(csv.DictReader(open(rdir / "producer.csv")))
    data = [r for r in prod if r["kind"] == "data"]
    enc = [float(r["proc_ms"]) for r in data]
    lag = [(int(r["t_pub_ns"]) - int(r["t_sched_ns"])) / 1e6 for r in data]
    kems = [float(r["proc_ms"]) for r in prod if r["kind"] == "key"]
    wire = statistics.mean(int(r["wire_bytes"]) for r in data)
    key_bytes = sum(int(r["wire_bytes"]) for r in prod if r["kind"] == "key")
    lat, dec, recv, qmax, auth_ok, unauth_ok, unauth_n, timeouts = [], [], 0, 0, 0, 0, 0, 0
    per_sub_p95 = []
    for f in sorted(rdir.glob("sub_*.csv")):
        rows = [r for r in csv.DictReader(open(f)) if r["kind"] == "data"]
        st = json.load(open(str(f) + ".status.json"))
        timeouts += int(st["timed_out"])
        if f.name.endswith("_unauth.csv"):
            unauth_n += len(rows)
            unauth_ok += sum(int(r["ok"]) for r in rows)
            continue
        recv += len(rows)
        auth_ok += sum(int(r["ok"]) for r in rows)
        L = [(int(r["t_ready_ns"]) - int(r["t_sched_ns"])) / 1e6 for r in rows if int(r["ok"])]
        lat += L
        per_sub_p95.append(pct(L, 95))
        dec += [float(r["proc_ms"]) for r in rows]
        qmax = max([qmax] + [int(r["queue_len"]) for r in rows])
    expected = meta["n_sent"] * meta["subs"]
    row = dict(
        run_id=meta["run_id"], mode=meta["mode"], rate=meta["rate"], subs=meta["subs"], unauth=meta["unauth"],
        n_sent=meta["n_sent"], delivered=recv, lost=expected - recv, decrypted_ok=auth_ok,
        unauth_received=unauth_n, unauth_decrypted=unauth_ok, sub_timeouts=timeouts,
        plaintext_bytes=meta["plaintext_bytes"], wire_bytes_per_msg=round(wire, 1),
        key_msgs_bytes=key_bytes, broker_out_kBps=round((wire * meta["rate"] * (meta["subs"] + meta["unauth"])) / 1000, 2),
        enc_ms_mean=round(statistics.mean(enc), 4), enc_ms_p95=round(pct(enc, 95), 4),
        kem_enc_ms_mean=round(statistics.mean(kems), 4) if kems else "",
        dec_ms_mean=round(statistics.mean(dec), 4) if dec else "", dec_ms_p95=round(pct(dec, 95), 4) if dec else "",
        producer_lag_ms_p95=round(pct(lag, 95), 3),
        lat_ms_mean=round(statistics.mean(lat), 3) if lat else "", lat_ms_p50=round(pct(lat, 50), 3),
        lat_ms_p95=round(pct(lat, 95), 3), lat_ms_p99=round(pct(lat, 99), 3), lat_ms_max=round(max(lat), 3) if lat else "",
        worst_sub_p95_ms=round(max(per_sub_p95), 3) if per_sub_p95 else "", max_queue=qmax,
        pipe_rtt_ms=meta["pipe_rtt_ms"])
    new = not summary_f.exists()
    with open(summary_f, "a", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(row))
        if new:
            w.writeheader()
        w.writerow(row)
    print(f"[{meta['run_id']}] delivered {recv}/{expected} ok={auth_ok} | wire {wire:.0f} B | "
          f"enc {row['enc_ms_mean']} ms | dec {row['dec_ms_mean']} ms | latency p50 {row['lat_ms_p50']} "
          f"p95 {row['lat_ms_p95']} p99 {row['lat_ms_p99']} ms | max queue {qmax}"
          + (f" | unauthorized decrypted {unauth_ok}/{unauth_n}" if meta["unauth"] else ""))


# ======================================================================== CLI
def main():
    p = argparse.ArgumentParser()
    sp = p.add_subparsers(dest="role", required=True)
    r = sp.add_parser("run")
    r.add_argument("--mode", required=True, choices=["plain", "abe_b64", "abe_bin", "hybrid"])
    r.add_argument("--rate", type=float, required=True)
    r.add_argument("--subs", type=int, default=1)
    r.add_argument("--unauth", type=int, default=0, help="extra subscribers holding a non-satisfying key")
    r.add_argument("--duration", type=float, default=20)
    r.add_argument("--epoch", type=float, default=10, help="hybrid: session-key epoch (s)")
    r.add_argument("--drain", type=float, default=120, help="max extra time for subscribers to finish (s)")
    r.add_argument("--qos", type=int, default=1)
    r.add_argument("--host", default=os.getenv("MQTT_HOST", "127.0.0.1"))
    r.add_argument("--port", type=int, default=int(os.getenv("MQTT_PORT", "1883")))
    r.add_argument("--out", default=str(HERE / "results"))
    s = sp.add_parser("sub")
    for k in ["mode", "topic", "ctrl", "ready", "out", "host"]:
        s.add_argument(f"--{k}", required=True)
    s.add_argument("--id", type=int, required=True)
    s.add_argument("--port", type=int, required=True)
    s.add_argument("--qos", type=int, default=1)
    s.add_argument("--timeout", type=float, default=300)
    s.add_argument("--mpk")
    s.add_argument("--usk")
    a = p.parse_args()
    (role_run if a.role == "run" else role_sub)(a)


if __name__ == "__main__":
    main()
