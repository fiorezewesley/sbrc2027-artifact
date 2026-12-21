"""Governance latency on the 4-validator QBFT consortium: V3 (PoC contract) vs V4.

Each organization talks to its own validator:
  manufacturer (data owner, also runs the Attribute Authority) -> node 8645
  vendor (subscriber organization)                              -> node 8646
For every repetition the script measures, with wall-clock timestamps on the host:
  req_confirm_ms      requestAccess sent by the subscriber -> receipt at the subscriber's node
  req_seen_aa_ms      requestAccess sent -> request visible to the AA at the owner's node
  grant_confirm_ms    grant sent by the AA -> receipt at the owner's node
  key_at_sub_ms       requestAccess sent -> protected key readable at the subscriber's node
Cryptographic work (keygen, ECIES) is not included here; it is measured in-process by
cpabe_bench and added in the analysis.

Usage (from the repository root, with the venv active):
  python consortium/consortium_latency.py --label d0 --reps 30
Test mode (single in-memory EVM, used to validate this script):
  python consortium_latency.py --test --reps 3
"""
import argparse, csv, json, os, random, string, sys, time
from pathlib import Path

from eth_account import Account
from web3 import Web3

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent  # repository root

p = argparse.ArgumentParser()
p.add_argument("--label", default="d0", help="experiment label, e.g. the netem delay")
p.add_argument("--reps", type=int, default=30)
p.add_argument("--warmup", type=int, default=2)
p.add_argument("--accounts", default=str(HERE / "network" / "accounts.json"))
p.add_argument("--v3-abi", default=str(ROOT / "contracts/v3/AccessPolicyRegistryV3_abi.json"))
p.add_argument("--v3-bytecode", default=str(ROOT / "contracts/v3/AccessPolicyRegistryV3_bytecode.txt"))
p.add_argument("--v4", default=str(HERE / "build" / "AccessGovernanceV4.json"))
p.add_argument("--out", default=str(HERE / "results"))
p.add_argument("--poll", type=float, default=0.02, help="polling interval (s)")
p.add_argument("--timeout", type=float, default=60.0)
p.add_argument("--test", action="store_true", help="run against an in-memory EVM")
args = p.parse_args()

random.seed(2027)
B64 = string.ascii_letters + string.digits + "+/"
ENC_V3 = "".join(random.choice(B64) for _ in range(2708))           # PoC encUSK size
HASH_HEX = "".join(random.choice("0123456789abcdef") for _ in range(64))
ENC_V4 = random.randbytes(305)                                      # binary ECIES + 1-attr USK

# ------------------------------------------------------------------ connections
if args.test:
    from web3 import EthereumTesterProvider
    from eth_tester import EthereumTester, PyEVMBackend
    backend = PyEVMBackend()
    shared = Web3(EthereumTesterProvider(EthereumTester(backend)))
    nodes = {k: shared for k in ["manufacturer", "vendor", "logistics", "auditor"]}
    funder_key = backend.account_keys[0]
    accs = {}
    for r in ["manufacturer", "vendor", "logistics", "auditor", "attribute_authority"]:
        a = Account.create()
        accs[r] = {"address": a.address, "private_key": a.key.hex()}
        tx = {"to": a.address, "value": 10**21, "gas": 21000, "gasPrice": shared.eth.gas_price,
              "nonce": shared.eth.get_transaction_count(Account.from_key(funder_key.to_bytes()).address),
              "chainId": shared.eth.chain_id}
        shared.eth.send_raw_transaction(Account.sign_transaction(tx, funder_key.to_bytes()).raw_transaction)
else:
    ports = {"manufacturer": 8645, "vendor": 8646, "logistics": 8647, "auditor": 8648}
    nodes = {k: Web3(Web3.HTTPProvider(f"http://127.0.0.1:{v}", request_kwargs={"timeout": 60}))
             for k, v in ports.items()}
    for k, w in nodes.items():
        if not w.is_connected():
            sys.exit(f"[error] validator of {k} is not reachable")
    accs = json.load(open(args.accounts))

K = {r: Account.from_key(v["private_key"]) for r, v in accs.items()}
OWNER_NODE, SUB_NODE = nodes["manufacturer"], nodes["vendor"]
CHAIN_ID = OWNER_NODE.eth.chain_id
nonces = {}


def send(w3, acct, fn=None, deploy=None, gas=None):
    """Signs and sends a transaction through the given node; returns the tx hash."""
    addr = acct.address
    if addr not in nonces:
        nonces[addr] = w3.eth.get_transaction_count(addr, "pending")
    base = {"from": addr, "nonce": nonces[addr], "chainId": CHAIN_ID, "gasPrice": w3.eth.gas_price}
    tx = (deploy or fn).build_transaction({**base, "gas": gas or 8_000_000})
    if gas is None and deploy is None:
        tx["gas"] = int(w3.eth.estimate_gas({k: v for k, v in tx.items() if k != "gas"}) * 1.25)
    h = w3.eth.send_raw_transaction(acct.sign_transaction(tx).raw_transaction)
    nonces[addr] += 1
    return h


def wait(w3, h):
    r = w3.eth.wait_for_transaction_receipt(h, timeout=args.timeout, poll_latency=args.poll)
    if r.status != 1:
        raise RuntimeError(f"transaction reverted: {h.hex()}")
    return r


def until(pred):
    t0 = time.perf_counter()
    while True:
        v = pred()
        if v:
            return v
        if time.perf_counter() - t0 > args.timeout:
            raise TimeoutError("condition not met before timeout")
        time.sleep(args.poll)


def b32(s):
    return Web3.keccak(text=s)


def ms(a, b):
    return round((b - a) * 1000.0, 2)


# ------------------------------------------------------------------ deployment
v3_abi = json.load(open(args.v3_abi))
v3_bc = open(args.v3_bytecode).read().strip()
v4b = json.load(open(args.v4))

AA, MANUF, VENDOR = K["attribute_authority"], K["manufacturer"], K["vendor"]

print(f"[deploy] chain {CHAIN_ID}; V3 owner = AA account; V4 consortium admin = manufacturer")
r = wait(OWNER_NODE, send(OWNER_NODE, AA, deploy=OWNER_NODE.eth.contract(abi=v3_abi, bytecode=v3_bc).constructor()))
v3_addr = r.contractAddress
r = wait(OWNER_NODE, send(OWNER_NODE, MANUF, deploy=OWNER_NODE.eth.contract(abi=v4b["abi"], bytecode=v4b["bytecode"]).constructor(AA.address)))
v4_addr = r.contractAddress
c3 = {k: w.eth.contract(address=v3_addr, abi=v3_abi) for k, w in nodes.items()}
c4 = {k: w.eth.contract(address=v4_addr, abi=v4b["abi"]) for k, w in nodes.items()}

# V3 bootstrap (as in the PoC)
T3 = "sensors/sensor_001/protected"
for fn in [c3["manufacturer"].functions.registerDevice("sensor_001", "CompanyA", "producer"),
           c3["manufacturer"].functions.registerDevice("consumer_001", "CompanyB", "subscriber"),
           c3["manufacturer"].functions.registerSubscriberAttributes("consumer_001", "|attr1"),
           c3["manufacturer"].functions.registerTopicPolicy(T3, "attr1 or attr2")]:
    wait(OWNER_NODE, send(OWNER_NODE, AA, fn))

# V4 bootstrap: organizations, device, subscriber bound to the vendor account, topic
ORG = {k: b32(k) for k in ["manufacturer", "vendor", "logistics", "auditor"]}
for k in ORG:
    wait(OWNER_NODE, send(OWNER_NODE, MANUF, c4["manufacturer"].functions.registerOrganization(ORG[k], K[k].address)))
SUB, TOPIC = b32("consumer_001"), b32("plant1/line3/health")
wait(OWNER_NODE, send(OWNER_NODE, MANUF, c4["manufacturer"].functions.registerDevice(b32("sensor_001"), ORG["manufacturer"])))
wait(SUB_NODE, send(SUB_NODE, VENDOR, c4["vendor"].functions.registerSubscriber(SUB, ORG["vendor"], VENDOR.address)))
wait(OWNER_NODE, send(OWNER_NODE, AA, c4["manufacturer"].functions.setSubscriberAttributes(SUB, "|attr1")))
wait(OWNER_NODE, send(OWNER_NODE, MANUF, c4["manufacturer"].functions.registerTopic(TOPIC, ORG["manufacturer"], "attr1 or attr2")))
print(f"[deploy] V3 at {v3_addr}, V4 at {v4_addr}; bootstrap done")

# ------------------------------------------------------------------ one onboarding round
def round_v3():
    t0 = time.perf_counter()
    h = send(SUB_NODE, VENDOR, c3["vendor"].functions.requestAccess("consumer_001", T3), gas=400_000)
    rr = wait(SUB_NODE, h)
    t_req = time.perf_counter()
    rid = c3["vendor"].events.AccessRequested().process_receipt(rr)[0].args.requestId
    # the AA scans pending requests at its own node (as attribute_authority_service.py does)
    until(lambda: any(x[0] == rid for x in c3["manufacturer"].functions.getPendingAccessRequests().call()))
    t_seen = time.perf_counter()
    tg = time.perf_counter()
    rg = wait(OWNER_NODE, send(OWNER_NODE, AA, c3["manufacturer"].functions.grantEncryptedKey(rid, ENC_V3, HASH_HEX), gas=3_000_000))
    t_gc = time.perf_counter()
    until(lambda: c3["vendor"].functions.hasKeyGrant(rid).call())
    got = c3["vendor"].functions.getKeyGrant(rid).call()
    assert got[2] == ENC_V3, "V3: encUSK read at the subscriber node differs"
    t_key = time.perf_counter()
    return dict(request_id=rid, req_confirm_ms=ms(t0, t_req), req_seen_aa_ms=ms(t0, t_seen),
                grant_confirm_ms=ms(tg, t_gc), key_at_sub_ms=ms(t0, t_key),
                req_gas=rr.gasUsed, grant_gas=rg.gasUsed, req_block=rr.blockNumber, grant_block=rg.blockNumber)


def round_v4():
    t0 = time.perf_counter()
    h = send(SUB_NODE, VENDOR, c4["vendor"].functions.requestAccess(SUB, TOPIC), gas=300_000)
    rr = wait(SUB_NODE, h)
    t_req = time.perf_counter()
    rid = c4["vendor"].events.AccessRequested().process_receipt(rr)[0].args.requestId
    # the AA follows AccessRequested events at its own node
    until(lambda: c4["manufacturer"].events.AccessRequested().get_logs(
        from_block=rr.blockNumber, argument_filters={"requestId": rid}))
    t_seen = time.perf_counter()
    tg = time.perf_counter()
    commit = Web3.keccak(ENC_V4)
    rg = wait(OWNER_NODE, send(OWNER_NODE, AA, c4["manufacturer"].functions.grantKey(rid, commit, ENC_V4), gas=300_000))
    t_gc = time.perf_counter()
    logs = until(lambda: c4["vendor"].events.KeyGranted().get_logs(
        from_block=rg.blockNumber, argument_filters={"requestId": rid}))
    assert logs[0].args.encryptedUserKey == ENC_V4, "V4: encUSK read at the subscriber node differs"
    assert c4["vendor"].functions.grantCommitment(rid).call() == commit
    t_key = time.perf_counter()
    return dict(request_id=rid, req_confirm_ms=ms(t0, t_req), req_seen_aa_ms=ms(t0, t_seen),
                grant_confirm_ms=ms(tg, t_gc), key_at_sub_ms=ms(t0, t_key),
                req_gas=rr.gasUsed, grant_gas=rg.gasUsed, req_block=rr.blockNumber, grant_block=rg.blockNumber)


# ------------------------------------------------------------------ run
os.makedirs(args.out, exist_ok=True)
stamp = time.strftime("%Y%m%d_%H%M%S")
out_f = Path(args.out) / f"latency_{args.label}_{stamp}.csv"
meta = {"label": args.label, "chain_id": CHAIN_ID, "reps": args.reps, "warmup": args.warmup,
        "poll_s": args.poll, "v3": v3_addr, "v4": v4_addr, "test_mode": args.test}
if not args.test:
    try:
        meta["validators"] = OWNER_NODE.provider.make_request("qbft_getValidatorsByBlockNumber", ["latest"])["result"]
        meta["peers"] = {k: w.net.peer_count for k, w in nodes.items()}
    except Exception as e:  # noqa: BLE001
        meta["validators_error"] = str(e)
json.dump(meta, open(str(out_f).replace(".csv", "_meta.json"), "w"), indent=2)

fields = ["label", "contract", "rep", "request_id", "req_confirm_ms", "req_seen_aa_ms",
          "grant_confirm_ms", "key_at_sub_ms", "req_gas", "grant_gas", "req_block", "grant_block"]
with open(out_f, "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=fields)
    w.writeheader()
    # interleave V3 and V4 so both see the same network conditions
    for i in range(-args.warmup + 1, args.reps + 1):
        for name, fn in [("V3", round_v3), ("V4", round_v4)]:
            res = fn()
            if i >= 1:
                w.writerow({"label": args.label, "contract": name, "rep": i, **res})
                f.flush()
            print(f"[{args.label}] {name} rep {i:3d}: req {res['req_confirm_ms']:8.1f} ms | "
                  f"seen by AA {res['req_seen_aa_ms']:8.1f} | grant {res['grant_confirm_ms']:8.1f} | "
                  f"key at subscriber {res['key_at_sub_ms']:8.1f} | gas {res['req_gas']}+{res['grant_gas']}")
print(f"[done] {out_f}")
