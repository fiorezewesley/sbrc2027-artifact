#include <iostream>
#include <fstream>
#include <string>
#include <cstdlib>
#include <stdexcept>

#include <openabe/openabe.h>
#include <openabe/zsymcrypto.h>

using namespace std;
using namespace oabe;
using namespace oabe::crypto;

const string STATE_DIR = "/openabe/examples/state/";
const string MPK_FILE = STATE_DIR + "mpk.bin";
const string MSK_FILE = STATE_DIR + "msk.bin";
const string USK_FILE = STATE_DIR + "usk_key0.bin";
const string CT_FILE  = STATE_DIR + "ciphertext.bin";

void ensure_state_dir() {
    system("mkdir -p /openabe/examples/state");
}

void write_file(const string &path, const string &data) {
    ofstream out(path, ios::binary);
    if (!out) {
        throw runtime_error("Could not open file for writing: " + path);
    }
    out.write(data.data(), data.size());
    out.close();
}

string read_file(const string &path) {
    ifstream in(path, ios::binary);
    if (!in) {
        throw runtime_error("Could not open file for reading: " + path);
    }

    string data((istreambuf_iterator<char>(in)), istreambuf_iterator<char>());
    in.close();
    return data;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        cerr << "Usage: ./cpabe_split <setup|keygen|encrypt|decrypt>" << endl;
        return 1;
    }

    string mode = argv[1];

    try {
        ensure_state_dir();
        InitializeOpenABE();

        OpenABECryptoContext cpabe("CP-ABE");

        if (mode == "setup") {
            cout << "[setup] generating CP-ABE public and secret parameters" << endl;

            cpabe.generateParams();

            string mpk, msk;
            cpabe.exportPublicParams(mpk);
            cpabe.exportSecretParams(msk);

            write_file(MPK_FILE, mpk);
            write_file(MSK_FILE, msk);

            cout << "[setup] public parameters saved to " << MPK_FILE << endl;
            cout << "[setup] secret parameters saved to " << MSK_FILE << endl;
        }

        else if (mode == "keygen") {
            const char* env_attrs = getenv("OPENABE_ATTRS");
            string attrs = env_attrs ? string(env_attrs) : "|attr1|attr2";

            cout << "[keygen] generating USK for attributes: " << attrs << endl;

            string mpk = read_file(MPK_FILE);
            string msk = read_file(MSK_FILE);

            cpabe.importPublicParams(mpk);
            cpabe.importSecretParams(msk);

            cpabe.keygen(attrs, "key0");

            string usk;
            cpabe.exportUserKey("key0", usk);

            write_file(USK_FILE, usk);

            cout << "[keygen] USK saved to " << USK_FILE << endl;
        }

        else if (mode == "encrypt") {
            const char* env_msg = getenv("OPENABE_MSG");
            const char* env_policy = getenv("OPENABE_POLICY");

            string msg = env_msg ? string(env_msg) : "hello world!";
            string policy = env_policy ? string(env_policy) : "attr1 and attr2";

            cout << "[encrypt] encrypting payload with policy: " << policy << endl;

            string mpk = read_file(MPK_FILE);
            cpabe.importPublicParams(mpk);

            string ct;
            cpabe.encrypt(policy, msg, ct);

            write_file(CT_FILE, ct);

            cout << "[encrypt] ciphertext saved to " << CT_FILE << endl;
            cout << "[encrypt] ciphertext bytes: " << ct.size() << endl;
        }

        else if (mode == "decrypt") {
            cout << "[decrypt] attempting to decrypt ciphertext" << endl;

            string mpk = read_file(MPK_FILE);
            string usk = read_file(USK_FILE);
            string ct  = read_file(CT_FILE);

            cpabe.importPublicParams(mpk);
            cpabe.importUserKey("key0", usk);

            string pt;
            bool result = cpabe.decrypt("key0", ct, pt);

            if (result) {
                cout << "[decrypt] recovered message: " << pt << endl;
            } else {
                cerr << "[decrypt] failed: attributes do not satisfy policy" << endl;
                ShutdownOpenABE();
                return 2;
            }
        }

        else {
            cerr << "Invalid mode: " << mode << endl;
            ShutdownOpenABE();
            return 1;
        }

        ShutdownOpenABE();
        return 0;
    }

    catch (const exception &e) {
        cerr << "[error] " << e.what() << endl;
        ShutdownOpenABE();
        return 1;
    }
}
