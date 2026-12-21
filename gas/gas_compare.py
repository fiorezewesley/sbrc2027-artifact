"""Functional tests and gas comparison: AccessPolicyRegistryV3 (deployed bytecode)
vs AccessGovernanceV4, on a local EVM (py-evm). Gas is deterministic for a given
bytecode and fork; the harness was checked against the Besu dev-node log
(identical gas for every V3 function).

Usage: python gas_compare.py <v3_abi.json> <v3_bytecode.txt> <v4_build.json> <out_dir> [fork]
"""
import csv, json, os, random, string, sys
from web3 import Web3, EthereumTesterProvider
from eth_tester import EthereumTester, PyEVMBackend
from eth_tester.exceptions import TransactionFailed
from web3.exceptions import ContractLogicError
import eth.vm.forks as forks

v3_abi_f, v3_bc_f, v4_f, out_dir = sys.argv[1:5]
FORK = sys.argv[5] if len(sys.argv) > 5 else "ShanghaiVM"
os.makedirs(out_dir, exist_ok=True)

backend = PyEVMBackend(vm_configuration=((0, getattr(forks, FORK)),))
w3 = Web3(EthereumTesterProvider(EthereumTester(backend)))
A = w3.eth.accounts
ADMIN, MANUF, VENDOR, LOGIS, AUDIT, AA, SUB_VENDOR, SUB_LOGIS, MALLORY = A[:9]

random.seed(2027)
B64 = string.ascii_letters + string.digits + "+/"
rows = []          # (scenario, contract, operation, param, gas)
checks = []        # (test, expected, observed, pass)


def rec(scn, ctr, op, param, gas):
    rows.append((scn, ctr, op, param, gas))


def send(fn, sender):
    tx = fn.transact({"from": sender, "gas": 25_000_000})
    r = w3.eth.wait_for_transaction_receipt(tx)
    assert r.status == 1
    return r


def reverts(fn, sender):
    """True only when the EVM reverts the call (not for any other error)."""
    try:
        tx = fn.transact({"from": sender, "gas": 25_000_000})
    except (TransactionFailed, ContractLogicError):
        return True
    # with an explicit gas limit the transaction is mined; a revert gives status 0
    return w3.eth.wait_for_transaction_receipt(tx).status == 0


def check(name, expected, observed):
    checks.append((name, expected, observed, expected == observed))


def b32(s):
    return Web3.keccak(text=s)


def deploy(abi, bc, *args, sender=ADMIN):
    C = w3.eth.contract(abi=abi, bytecode=bc)
    r = w3.eth.wait_for_transaction_receipt(C.constructor(*args).transact({"from": sender, "gas": 25_000_000}))
    return w3.eth.contract(address=r.contractAddress, abi=abi), r.gasUsed


v3_abi = json.load(open(v3_abi_f))
v3_bc = open(v3_bc_f).read().strip()
v4 = json.load(open(v4_f))

# realistic sizes
ENC_V3 = "".join(random.choice(B64) for _ in range(2708))       # PoC encUSK (base64 JSON envelope)
HASH_HEX = "".join(random.choice("0123456789abcdef") for _ in range(64))


def compact_enc(n_attrs):
    """Binary ECIES envelope: compressed ephemeral key (33) + nonce (12) + tag (16)
    + binary OpenABE USK (190 + 54 n bytes, measured in cpabe_bench)."""
    return random.randbytes(33 + 12 + 16 + 190 + 54 * n_attrs)


# ======================================================================== V3
c3, g = deploy(v3_abi, v3_bc)
rec("deploy", "V3", "deploy", "", g)
first = {}
for run in (1, 2):
    tag = "first" if run == 1 else "update"
    rec("bootstrap", "V3", f"registerDevice ({tag})", "", send(c3.functions.registerDevice("sensor_001", "CompanyA", "producer"), ADMIN).gasUsed)
    rec("bootstrap", "V3", f"registerDevice ({tag})", "sub", send(c3.functions.registerDevice("consumer_001", "CompanyB", "subscriber"), ADMIN).gasUsed)
    rec("bootstrap", "V3", f"registerSubscriberAttributes ({tag})", "", send(c3.functions.registerSubscriberAttributes("consumer_001", "|attr1"), ADMIN).gasUsed)
    rec("bootstrap", "V3", f"registerTopicPolicy ({tag})", "", send(c3.functions.registerTopicPolicy("sensors/sensor_001/protected", "attr1 or attr2"), ADMIN).gasUsed)

topic3 = "sensors/sensor_001/protected"
rq = send(c3.functions.requestAccess("consumer_001", topic3), SUB_VENDOR)
rec("onboarding", "V3", "requestAccess", "", rq.gasUsed)
rq = send(c3.functions.requestAccess("consumer_001", topic3), SUB_VENDOR)
rec("onboarding", "V3", "requestAccess (subsequent)", "", rq.gasUsed)
rid = c3.functions.lastRequestId().call()
rec("onboarding", "V3", "grantEncryptedKey", "encUSK=2708 B (PoC)", send(c3.functions.grantEncryptedKey(rid, ENC_V3, HASH_HEX), ADMIN).gasUsed)
rec("data", "V3", "storeProtectedMessage", "per message", send(c3.functions.storeProtectedMessage("sensor_001", topic3, HASH_HEX), ADMIN).gasUsed)
rec("data", "V3", "storeConsumptionEvent", "per message", send(c3.functions.storeConsumptionEvent("consumer_001", topic3, True, HASH_HEX), ADMIN).gasUsed)

# V3 security observations (expected weaknesses)
check("V3: an arbitrary account can request access on behalf of consumer_001",
      True, not reverts(c3.functions.requestAccess("consumer_001", topic3), MALLORY))
check("V3: an arbitrary account can record consumption for consumer_001",
      True, not reverts(c3.functions.storeConsumptionEvent("consumer_001", topic3, True, HASH_HEX), MALLORY))
check("V3: only the owner can grant keys", True, reverts(c3.functions.grantEncryptedKey(1, "x", "y"), MALLORY))

# V3 O(n) pending scan: eth_estimateGas of getPendingAccessRequests vs number of requests
scan = []
target_sizes = [10, 50, 100, 200, 400]
n_now = c3.functions.lastRequestId().call()
for n in target_sizes:
    while n_now < n:
        send(c3.functions.requestAccess("consumer_001", topic3), SUB_VENDOR)
        n_now += 1
    est = c3.functions.getPendingAccessRequests().estimate_gas({"from": AA})
    scan.append((n, est))
    rec("scan", "V3", "getPendingAccessRequests (eth_call)", f"n={n}", est)

# ======================================================================== V4
c4, g = deploy(v4["abi"], v4["bytecode"], AA)
rec("deploy", "V4", "deploy", "", g)
ORG = {k: b32(k) for k in ["manufacturer", "vendor", "logistics", "auditor"]}
for k, adm in zip(ORG, [MANUF, VENDOR, LOGIS, AUDIT]):
    r = send(c4.functions.registerOrganization(ORG[k], adm), ADMIN)
    rec("bootstrap", "V4", "registerOrganization", k, r.gasUsed)

DEV, SUB, SUB2, TOPIC = b32("sensor_001"), b32("consumer_001"), b32("consumer_002"), b32("plant1/line3/health")
for run in (1, 2):
    tag = "first" if run == 1 else "update"
    rec("bootstrap", "V4", f"registerDevice ({tag})", "", send(c4.functions.registerDevice(DEV, ORG["manufacturer"]), MANUF).gasUsed)
    rec("bootstrap", "V4", f"registerSubscriber ({tag})", "", send(c4.functions.registerSubscriber(SUB, ORG["vendor"], SUB_VENDOR), VENDOR).gasUsed)
    rec("bootstrap", "V4", f"setSubscriberAttributes ({tag})", "", send(c4.functions.setSubscriberAttributes(SUB, "|attr1"), AA).gasUsed)
    rec("bootstrap", "V4", f"registerTopic ({tag})", "", send(c4.functions.registerTopic(TOPIC, ORG["manufacturer"], "attr1 or attr2"), MANUF).gasUsed)
send(c4.functions.registerSubscriber(SUB2, ORG["logistics"], SUB_LOGIS), LOGIS)
send(c4.functions.setSubscriberAttributes(SUB2, "|attr3"), AA)

rq = send(c4.functions.requestAccess(SUB, TOPIC), SUB_VENDOR)
rec("onboarding", "V4", "requestAccess", "", rq.gasUsed)
rid4 = c4.functions.lastRequestId().call()

# grant ablation: same 2708-B PoC envelope (design effect) vs compact binary envelope
c4b, _ = deploy(v4["abi"], v4["bytecode"], AA)
for k, adm in zip(ORG, [MANUF, VENDOR, LOGIS, AUDIT]):
    send(c4b.functions.registerOrganization(ORG[k], adm), ADMIN)
send(c4b.functions.registerSubscriber(SUB, ORG["vendor"], SUB_VENDOR), VENDOR)
send(c4b.functions.registerTopic(TOPIC, ORG["manufacturer"], "attr1 or attr2"), MANUF)


_steady = []


def fresh_request(c):
    g_ = send(c.functions.requestAccess(SUB, TOPIC), SUB_VENDOR).gasUsed
    if c.functions.lastRequestId().call() == 2 and not _steady:
        _steady.append(g_)
        rec("onboarding", "V4", "requestAccess (subsequent)", "", g_)
    return c.functions.lastRequestId().call()


commit = random.randbytes(32)
rec("onboarding", "V4", "grantKey", "encUSK=2708 B (PoC envelope)",
    send(c4b.functions.grantKey(fresh_request(c4b), commit, ENC_V3.encode()), AA).gasUsed)
for n in [1, 2, 5, 10, 20]:
    enc = compact_enc(n)
    rec("onboarding", "V4", "grantKey", f"encUSK={len(enc)} B (binary, {n} attr)",
        send(c4b.functions.grantKey(fresh_request(c4b), commit, enc), AA).gasUsed)
r = send(c4.functions.grantKey(rid4, commit, compact_enc(1)), AA)
rec("onboarding", "V4", "grantKey (main)", "encUSK=305 B (binary, 1 attr)", r.gasUsed)

# delivery through the event log: subscriber recovers the exact bytes and the commitment
logs = c4.events.KeyGranted().get_logs(from_block=0, argument_filters={"requestId": rid4})
check("V4: KeyGranted event delivers encUSK and commitment to the subscriber",
      True, len(logs) == 1 and logs[0].args.commitment == commit and len(logs[0].args.encryptedUserKey) == 305)
check("V4: commitment stored on-chain matches", commit, c4.functions.grantCommitment(rid4).call())

# integrity: per message vs per epoch (Merkle root)
h = random.randbytes(32)
rec("data", "V4", "recordMessage", "per message", send(c4.functions.recordMessage(TOPIC, h), MANUF).gasUsed)
epoch_gas = send(c4.functions.recordEpochRoot(TOPIC, 1, random.randbytes(32), 60), MANUF).gasUsed
rec("data", "V4", "recordEpochRoot", "per epoch", epoch_gas)
rec("data", "V4", "recordConsumption", "per epoch", send(c4.functions.recordConsumption(rid4, 1, h), SUB_VENDOR).gasUsed)

# authorization checks (all must revert)
auth = [
    ("registerOrganization by non-admin", c4.functions.registerOrganization(b32("x"), MALLORY), MALLORY),
    ("registerDevice for another org", c4.functions.registerDevice(b32("d2"), ORG["manufacturer"]), VENDOR),
    ("registerSubscriber for another org", c4.functions.registerSubscriber(b32("s9"), ORG["vendor"], MALLORY), MANUF),
    ("setSubscriberAttributes by non-AA", c4.functions.setSubscriberAttributes(SUB, "|attr1|attr2"), VENDOR),
    ("registerTopic overwrite by non-owner org", c4.functions.registerTopic(TOPIC, ORG["vendor"], "attr9"), VENDOR),
    ("requestAccess on behalf of another subscriber", c4.functions.requestAccess(SUB, TOPIC), MALLORY),
    ("requestAccess by subscriber of another org with its own id", c4.functions.requestAccess(SUB, TOPIC), SUB_LOGIS),
    ("grantKey by non-AA", c4.functions.grantKey(rid4, commit, b"x"), MALLORY),
    ("grantKey twice", c4.functions.grantKey(rid4, commit, b"x"), AA),
    ("recordConsumption by another account", c4.functions.recordConsumption(rid4, 1, h), MALLORY),
    ("recordMessage by non-owner org", c4.functions.recordMessage(TOPIC, h), VENDOR),
    ("recordEpochRoot twice for the same epoch", c4.functions.recordEpochRoot(TOPIC, 1, h, 1), MANUF),
    ("revokeAccess by unrelated org", c4.functions.revokeAccess(rid4), LOGIS),
]
for name, fn, who in auth:
    check(f"V4 rejects: {name}", True, reverts(fn, who))

# revocation path
rec("revocation", "V4", "revokeAccess", "", send(c4.functions.revokeAccess(rid4), MANUF).gasUsed)
check("V4: request status after revocation = Revoked(3)", 3, c4.functions.getRequest(rid4).call()[4])
check("V4 rejects: recordConsumption after revocation", True, reverts(c4.functions.recordConsumption(rid4, 2, h), SUB_VENDOR))
check("V4 rejects: grantKey after revocation", True, reverts(c4.functions.grantKey(rid4, commit, b"x"), AA))

# ======================================================================== outputs
with open(os.path.join(out_dir, f"gas_{FORK}.csv"), "w", newline="") as f:
    w = csv.writer(f)
    w.writerow(["scenario", "contract", "operation", "parameter", "gas"])
    w.writerows(rows)
with open(os.path.join(out_dir, f"checks_{FORK}.csv"), "w", newline="") as f:
    w = csv.writer(f)
    w.writerow(["test", "expected", "observed", "pass"])
    w.writerows(checks)

print(f"== fork {FORK}")
for r_ in rows:
    print(f"{r_[0]:11s} {r_[1]:3s} {r_[2]:42s} {r_[3]:34s} {r_[4]:>10,}")
print("== checks")
for c in checks:
    print(("PASS " if c[3] else "FAIL ") + c[0])
print(f"{sum(c[3] for c in checks)}/{len(checks)} checks passed")
