// abe_service.cpp -- long-running OpenABE CP-ABE service for the end-to-end MQTT
// experiment. A gateway keeps one service process open and sends requests through
// stdin; the OpenABE context stays loaded, so each request costs only the
// cryptographic operation plus a pipe round trip (no process start-up, no files).
//
// Usage: abe_service <b64|bin>
//   b64 : OpenABECryptoContext with base64 output (current prototype format)
//   bin : binary ciphertexts
//
// Protocol (binary, little endian). Request: op (1 byte) followed by N fields,
// each field = uint32 length + bytes. Response: status (1 byte, 0 = ok) +
// uint32 length + payload.
//   'N'                      ping                        -> ""
//   'G'                      generate parameters         -> ""
//   'X'                      export public parameters    -> mpk
//   'P' mpk                  import public parameters    -> ""
//   'K' attrs keyid          keygen (needs 'G')          -> usk
//   'I' keyid usk            import user key             -> ""
//   'E' policy plaintext     encrypt                     -> ciphertext
//   'D' keyid ciphertext     decrypt                     -> plaintext (status 1 if denied)
//   'Q'                      quit
//
// The protocol uses a duplicate of the original stdout; anything the library
// prints to stdout is redirected to stderr and cannot corrupt the stream.

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <iostream>
#include <string>
#include <vector>
#include <unistd.h>

#include <openabe/openabe.h>
#include <openabe/zsymcrypto.h>

using namespace std;
using namespace oabe;
using namespace oabe::crypto;

static int PROTO_OUT = 1;

static bool read_exact(int fd, void *buf, size_t n) {
    char *p = static_cast<char *>(buf);
    while (n > 0) {
        ssize_t r = ::read(fd, p, n);
        if (r <= 0) return false;
        p += r;
        n -= static_cast<size_t>(r);
    }
    return true;
}

static bool write_exact(int fd, const void *buf, size_t n) {
    const char *p = static_cast<const char *>(buf);
    while (n > 0) {
        ssize_t w = ::write(fd, p, n);
        if (w <= 0) return false;
        p += w;
        n -= static_cast<size_t>(w);
    }
    return true;
}

static bool read_field(string &out) {
    uint32_t len = 0;
    if (!read_exact(0, &len, 4)) return false;
    out.assign(len, '\0');
    return len == 0 || read_exact(0, &out[0], len);
}

static void reply(uint8_t status, const string &payload) {
    uint32_t len = static_cast<uint32_t>(payload.size());
    string msg;
    msg.reserve(5 + payload.size());
    msg.push_back(static_cast<char>(status));
    msg.append(reinterpret_cast<const char *>(&len), 4);
    msg.append(payload);
    write_exact(PROTO_OUT, msg.data(), msg.size());
}

int main(int argc, char **argv) {
    string mode = argc > 1 ? argv[1] : "bin";
    bool b64 = (mode == "b64");

    // keep the original stdout for the protocol, send library output to stderr
    PROTO_OUT = dup(1);
    dup2(2, 1);

    InitializeOpenABE();
    int rc = 0;
    try {
        OpenABECryptoContext ctx("CP-ABE", b64);
        cerr << "[abe_service] ready, mode=" << mode << endl;
        while (true) {
            uint8_t op = 0;
            if (!read_exact(0, &op, 1)) break;
            try {
                if (op == 'N') {
                    reply(0, "");
                } else if (op == 'G') {
                    ctx.generateParams();
                    reply(0, "");
                } else if (op == 'X') {
                    string mpk;
                    ctx.exportPublicParams(mpk);
                    reply(0, mpk);
                } else if (op == 'P') {
                    string mpk;
                    if (!read_field(mpk)) break;
                    ctx.importPublicParams(mpk);
                    reply(0, "");
                } else if (op == 'K') {
                    string attrs, kid, usk;
                    if (!read_field(attrs) || !read_field(kid)) break;
                    ctx.keygen(attrs, kid);
                    ctx.exportUserKey(kid, usk);
                    reply(0, usk);
                } else if (op == 'I') {
                    string kid, usk;
                    if (!read_field(kid) || !read_field(usk)) break;
                    ctx.importUserKey(kid, usk);
                    reply(0, "");
                } else if (op == 'E') {
                    string policy, pt, ct;
                    if (!read_field(policy) || !read_field(pt)) break;
                    ctx.encrypt(policy, pt, ct);
                    reply(0, ct);
                } else if (op == 'D') {
                    string kid, ct, pt;
                    if (!read_field(kid) || !read_field(ct)) break;
                    bool ok = false;
                    try {
                        ok = ctx.decrypt(kid, ct, pt);
                    } catch (...) {
                        ok = false;
                    }
                    reply(ok ? 0 : 1, ok ? pt : string());
                } else if (op == 'Q') {
                    reply(0, "");
                    break;
                } else {
                    reply(2, "unknown op");
                }
            } catch (const exception &e) {
                reply(3, e.what());
            } catch (...) {
                reply(3, "OpenABE error");
            }
        }
    } catch (const exception &e) {
        cerr << "[abe_service][error] " << e.what() << endl;
        rc = 1;
    }
    ShutdownOpenABE();
    return rc;
}
