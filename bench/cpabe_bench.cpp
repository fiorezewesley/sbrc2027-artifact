// cpabe_bench.cpp -- in-process micro-benchmark for the SBRC 2027 paper.
//
// Measures the CP-ABE primitives themselves (no docker exec, no process start-up,
// no file I/O), so that the paper can separate cryptographic cost from
// orchestration cost. Three protection modes are compared:
//
//   b64    : current prototype (OpenABECryptoContext with base64 output, which the
//            gateway then Base64-encodes again for MQTT)
//   bin    : same CP-ABE, binary ciphertext (no text encoding)
//   hybrid : CP-ABE encapsulates a 32-byte AES-GCM key once per epoch (KEM);
//            each reading is protected only with AES-GCM (DEM)
//
// Experiments (all rows go to one CSV):
//   setup    : parameter generation
//   keygen   : USK generation vs number of attributes
//   payload  : encrypt/decrypt vs plaintext size (policy "attr1 or attr2")
//   policy   : encrypt/decrypt vs number of attributes, AND and OR policies
//   negative : correctness of denial (keys that must NOT decrypt)
//
// Environment: BENCH_REPS (default 50), BENCH_WARMUP (default 5),
//              BENCH_OUT (default /tmp/cpabe_bench.csv)
//
// The benchmark keeps everything in memory and never touches
// /openabe/examples/state, so the integrated PoC keys are not affected.

#include <chrono>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

#include <openabe/openabe.h>
#include <openabe/zsymcrypto.h>

using namespace std;
using namespace oabe;
using namespace oabe::crypto;
using clk = chrono::steady_clock;

static int REPS = 50;
static int WARMUP = 5;
static ofstream CSV;

static double us_since(clk::time_point t0) {
    return chrono::duration<double, micro>(clk::now() - t0).count();
}

static int env_int(const char *name, int def) {
    const char *v = getenv(name);
    return v ? atoi(v) : def;
}

static void row(const string &exp, const string &mode, const string &op_policy,
                int n_attrs, size_t pt_bytes, int rep, const string &op,
                double time_us, size_t out_bytes, bool ok) {
    CSV << exp << ',' << mode << ',' << op_policy << ',' << n_attrs << ','
        << pt_bytes << ',' << rep << ',' << op << ',' << time_us << ','
        << out_bytes << ',' << (ok ? 1 : 0) << '\n';
}

// "|attr1|attr2|...|attrN"
static string attr_list(int n, int first = 1) {
    string s;
    for (int i = first; i < first + n; i++) s += "|attr" + to_string(i);
    return s;
}

// "attr1 and attr2 and ..." (n == 1 -> "attr1")
static string policy_str(int n, const string &op) {
    string s = "attr1";
    for (int i = 2; i <= n; i++) s += " " + op + " attr" + to_string(i);
    return s;
}

// JSON payload of exactly target bytes, same shape as exp1_overhead_payload_size.py
static string make_payload(size_t target) {
    string head = "{\"device\":\"esp32\",\"sensor\":\"dht22\",\"seq\":1,\"data\":\"";
    string tail = "\"}";
    if (target < head.size() + tail.size()) {
        string h = "{\"d\":\"";
        if (target < h.size() + tail.size()) throw runtime_error("payload too small");
        return h + string(target - h.size() - tail.size(), 'x') + tail;
    }
    return head + string(target - head.size() - tail.size(), 'x') + tail;
}

static bool try_decrypt(OpenABECryptoContext &ctx, const string &key_id,
                        const string &ct, string &pt) {
    try {
        return ctx.decrypt(key_id, ct, pt);
    } catch (...) {
        return false;
    }
}

// ---------------------------------------------------------------- setup
static void bench_setup() {
    int reps = REPS < 10 ? REPS : 10;  // setup is not on the data path
    for (int r = 1; r <= reps; r++) {
        OpenABECryptoContext ctx("CP-ABE", false);
        auto t0 = clk::now();
        ctx.generateParams();
        double t = us_since(t0);
        string mpk;
        ctx.exportPublicParams(mpk);
        row("setup", "bin", "-", 0, 0, r, "setup", t, mpk.size(), true);
    }
}

// ---------------------------------------------------------------- keygen
static void bench_keygen(OpenABECryptoContext &ctx, const vector<int> &counts) {
    for (int n : counts) {
        string attrs = attr_list(n);
        for (int r = -WARMUP + 1; r <= REPS; r++) {
            string kid = "kg_" + to_string(n) + "_" + to_string(r + WARMUP);
            auto t0 = clk::now();
            ctx.keygen(attrs, kid);
            double t = us_since(t0);
            string usk;
            ctx.exportUserKey(kid, usk);
            if (r >= 1) row("keygen", "bin", "-", n, 0, r, "keygen", t, usk.size(), true);
        }
    }
}

// ---------------------------------------------------------------- payload
static void bench_payload_abe(OpenABECryptoContext &ctx, const string &mode,
                              const vector<pair<string, string>> &payloads) {
    const string pol = "attr1 or attr2";
    ctx.keygen("|attr1", "k_or_payload");
    for (auto &p : payloads) {
        const string &pt = p.second;
        for (int r = -WARMUP + 1; r <= REPS; r++) {
            string ct, out;
            auto t0 = clk::now();
            ctx.encrypt(pol, pt, ct);
            double te = us_since(t0);
            auto t1 = clk::now();
            bool ok = try_decrypt(ctx, "k_or_payload", ct, out) && out == pt;
            double td = us_since(t1);
            if (r >= 1) {
                row("payload", mode, "or", 2, pt.size(), r, "encrypt", te, ct.size(), true);
                row("payload", mode, "or", 2, pt.size(), r, "decrypt", td, ct.size(), ok);
            }
        }
    }
}

static void bench_payload_hybrid(OpenABECryptoContext &ctx,
                                 const vector<pair<string, string>> &payloads) {
    const string pol = "attr1 or attr2";
    ctx.keygen("|attr1", "k_or_hybrid");

    // KEM part: wrap a fresh 32-byte session key under the policy (once per epoch)
    for (int r = -WARMUP + 1; r <= REPS; r++) {
        string k, kct, kout;
        generateSymmetricKey(k, 32);
        auto t0 = clk::now();
        ctx.encrypt(pol, k, kct);
        double te = us_since(t0);
        auto t1 = clk::now();
        bool ok = try_decrypt(ctx, "k_or_hybrid", kct, kout) && kout == k;
        double td = us_since(t1);
        if (r >= 1) {
            row("payload", "hybrid", "or", 2, 32, r, "kem_encrypt", te, kct.size(), true);
            row("payload", "hybrid", "or", 2, 32, r, "kem_decrypt", td, kct.size(), ok);
        }
    }

    // DEM part: per-reading AES-GCM with the session key
    string key;
    generateSymmetricKey(key, 32);
    OpenABESymKeyHandleImpl sk(key);
    for (auto &p : payloads) {
        const string &pt = p.second;
        for (int r = -WARMUP + 1; r <= REPS; r++) {
            string ct, out;
            auto t0 = clk::now();
            sk.encrypt(ct, pt);
            double te = us_since(t0);
            bool ok = true;
            auto t1 = clk::now();
            try {
                sk.decrypt(out, ct);
                ok = (out == pt);
            } catch (...) {
                ok = false;
            }
            double td = us_since(t1);
            if (r >= 1) {
                row("payload", "hybrid", "or", 2, pt.size(), r, "dem_encrypt", te, ct.size(), true);
                row("payload", "hybrid", "or", 2, pt.size(), r, "dem_decrypt", td, ct.size(), ok);
            }
        }
    }
}

// ---------------------------------------------------------------- policy
static void bench_policy(OpenABECryptoContext &ctx, const string &mode,
                         const vector<int> &counts, size_t pt_bytes) {
    string pt = make_payload(pt_bytes);
    if (mode == "hybrid") {
        string k;
        generateSymmetricKey(k, 32);
        pt = k;  // in hybrid mode the CP-ABE part only protects the 32-byte key
    }
    for (const string op : {"and", "or"}) {
        for (int n : counts) {
            string pol = policy_str(n, op);
            string kid = "kp_" + mode + "_" + op + "_" + to_string(n);
            // AND: key holds every attribute; OR: key holds only attr1
            ctx.keygen(op == "and" ? attr_list(n) : string("|attr1"), kid);
            for (int r = -WARMUP + 1; r <= REPS; r++) {
                string ct, out;
                auto t0 = clk::now();
                ctx.encrypt(pol, pt, ct);
                double te = us_since(t0);
                auto t1 = clk::now();
                bool ok = try_decrypt(ctx, kid, ct, out) && out == pt;
                double td = us_since(t1);
                if (r >= 1) {
                    string e = mode == "hybrid" ? "kem_encrypt" : "encrypt";
                    string d = mode == "hybrid" ? "kem_decrypt" : "decrypt";
                    row("policy", mode, op, n, pt.size(), r, e, te, ct.size(), true);
                    row("policy", mode, op, n, pt.size(), r, d, td, ct.size(), ok);
                }
            }
        }
    }
}

// ---------------------------------------------------------------- negative
// ok = 1 means the denial behaved correctly (decryption did NOT succeed)
static void bench_negative(OpenABECryptoContext &ctx) {
    string pt = make_payload(256);
    struct Case { string name, policy, key_attrs; int n; };
    vector<Case> cases = {
        {"or_wrong_attr", "attr1 or attr2", "|attr3", 2},
        {"and3_missing_one", policy_str(3, "and"), attr_list(2), 3},
        {"and5_missing_one", policy_str(5, "and"), attr_list(4), 5},
        {"and10_disjoint", policy_str(10, "and"), attr_list(10, 11), 10},
    };
    for (auto &c : cases) {
        string kid = "neg_" + c.name;
        ctx.keygen(c.key_attrs, kid);
        for (int r = 1; r <= REPS; r++) {
            string ct, out;
            ctx.encrypt(c.policy, pt, ct);
            auto t0 = clk::now();
            bool decrypted = try_decrypt(ctx, kid, ct, out);
            double td = us_since(t0);
            row("negative", "bin", c.name, c.n, pt.size(), r, "decrypt_denied", td,
                ct.size(), !decrypted);
        }
    }
}

int main() {
    REPS = env_int("BENCH_REPS", 50);
    WARMUP = env_int("BENCH_WARMUP", 5);
    const char *outp = getenv("BENCH_OUT");
    string out_path = outp ? outp : "/tmp/cpabe_bench.csv";

    CSV.open(out_path);
    if (!CSV) {
        cerr << "cannot open " << out_path << endl;
        return 1;
    }
    CSV << "experiment,mode,policy_op,n_attrs,plaintext_bytes,rep,op,time_us,out_bytes,ok\n";

    try {
        InitializeOpenABE();

        // Payloads: the two real sensor formats plus the synthetic sizes of E2
        vector<pair<string, string>> payloads = {
            {"dht22_compact", "{\"temp\":24.9,\"hum\":77.1}"},
            {"dht22_poc",
             "{\"sensor_id\":\"sensor_001\",\"source\":\"esp32_dht22\",\"sequence\":1528,"
             "\"temperature\":22.0,\"humidity\":62.8,\"timestamp_ms\":7672659}"},
        };
        for (size_t s : {32, 64, 128, 256, 512, 1024, 2048, 4096, 16384})
            payloads.push_back({"synthetic", make_payload(s)});

        vector<int> counts = {1, 2, 3, 4, 5, 10, 15, 20, 30, 50};

        OpenABECryptoContext ctx_b64("CP-ABE", true);
        OpenABECryptoContext ctx_bin("CP-ABE", false);
        ctx_b64.generateParams();
        ctx_bin.generateParams();

        cerr << "[bench] setup" << endl;
        bench_setup();
        cerr << "[bench] keygen" << endl;
        bench_keygen(ctx_bin, counts);
        cerr << "[bench] payload (b64, bin, hybrid)" << endl;
        bench_payload_abe(ctx_b64, "b64", payloads);
        bench_payload_abe(ctx_bin, "bin", payloads);
        bench_payload_hybrid(ctx_bin, payloads);
        cerr << "[bench] policy (b64, bin, hybrid)" << endl;
        bench_policy(ctx_b64, "b64", counts, 256);
        bench_policy(ctx_bin, "bin", counts, 256);
        bench_policy(ctx_bin, "hybrid", counts, 256);
        cerr << "[bench] negative cases" << endl;
        bench_negative(ctx_bin);

        ShutdownOpenABE();
    } catch (const exception &e) {
        cerr << "[error] " << e.what() << endl;
        ShutdownOpenABE();
        return 1;
    }

    CSV.close();
    cerr << "[bench] done: " << out_path << endl;
    return 0;
}
