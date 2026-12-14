// ============================================================
//  forensics_core.h  -  shared logic (no UI code in here!)
//  Concepts: Abstraction, Inheritance, Polymorphism,
//  Encapsulation, Operator Overloading, Exceptions, STL, File I/O
//  Used by both main_console.cpp and gui.cpp
// ============================================================
#pragma once
#include <iostream>
#include <fstream>
#include <sstream>
#include <vector>
#include <map>
#include <memory>
#include <string>
#include <ctime>
#include <iomanip>
#include <algorithm>
#include <stdexcept>
#include <functional>
#include <cstdint>
using namespace std;

// ---------- Utility: timestamp ----------
inline string nowString() {
    time_t t = time(nullptr);
    char buf[32];
    strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M:%S", localtime(&t));
    return buf;
}

// ---------- Utility: SHA-256 (integrity hash for evidence) ----------
class SHA256 {
    static uint32_t rotr(uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }
public:
    static string hash(const string& data) {
        static const uint32_t k[64] = {
            0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
            0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
            0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
            0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
            0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
            0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
            0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
            0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};
        uint32_t h[8] = {0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};
        string msg = data;
        uint64_t bitLen = (uint64_t)data.size() * 8;
        msg += char(0x80);
        while (msg.size() % 64 != 56) msg += char(0);
        for (int i = 7; i >= 0; --i) msg += char((bitLen >> (i * 8)) & 0xff);
        for (size_t off = 0; off < msg.size(); off += 64) {
            uint32_t w[64];
            for (int i = 0; i < 16; ++i)
                w[i] = (uint8_t(msg[off+i*4])<<24)|(uint8_t(msg[off+i*4+1])<<16)|
                       (uint8_t(msg[off+i*4+2])<<8)|uint8_t(msg[off+i*4+3]);
            for (int i = 16; i < 64; ++i) {
                uint32_t s0 = rotr(w[i-15],7)^rotr(w[i-15],18)^(w[i-15]>>3);
                uint32_t s1 = rotr(w[i-2],17)^rotr(w[i-2],19)^(w[i-2]>>10);
                w[i] = w[i-16] + s0 + w[i-7] + s1;
            }
            uint32_t a=h[0],b=h[1],c=h[2],d=h[3],e=h[4],f=h[5],g=h[6],hh=h[7];
            for (int i = 0; i < 64; ++i) {
                uint32_t S1 = rotr(e,6)^rotr(e,11)^rotr(e,25);
                uint32_t ch = (e&f)^((~e)&g);
                uint32_t t1 = hh + S1 + ch + k[i] + w[i];
                uint32_t S0 = rotr(a,2)^rotr(a,13)^rotr(a,22);
                uint32_t mj = (a&b)^(a&c)^(b&c);
                uint32_t t2 = S0 + mj;
                hh=g; g=f; f=e; e=d+t1; d=c; c=b; b=a; a=t1+t2;
            }
            h[0]+=a;h[1]+=b;h[2]+=c;h[3]+=d;h[4]+=e;h[5]+=f;h[6]+=g;h[7]+=hh;
        }
        ostringstream out;
        for (int i = 0; i < 8; ++i) out << hex << setw(8) << setfill('0') << h[i];
        return out.str();
    }
};

// ---------- Utility: read whole file (binary) ----------
inline string readFile(const string& path) {
    ifstream in(path, ios::binary);
    if (!in) throw runtime_error("Cannot open file: " + path);
    ostringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

// ============================================================
//  Chain of Custody  (who touched the evidence, and when)
// ============================================================
class CustodyEntry {
    string time_, officer_, action_;
public:
    CustodyEntry(string officer, string action)
        : time_(nowString()), officer_(move(officer)), action_(move(action)) {}
    // Operator overloading: print an entry with <<
    friend ostream& operator<<(ostream& os, const CustodyEntry& e) {
        return os << "[" << e.time_ << "] " << e.officer_ << " - " << e.action_;
    }
};

// ============================================================
//  Abstract base class: Evidence
// ============================================================
class Evidence {
protected:
    inline static int counter = 0;   // static member: auto-incrementing IDs
    int id_;
    string name_, path_, content_, hash_;
    vector<CustodyEntry> custody_;
public:
    Evidence(string name, string path, const string& officer)
        : id_(++counter), name_(move(name)), path_(move(path)) {
        content_ = readFile(path_);            // may throw
        hash_ = SHA256::hash(content_);        // fingerprint at collection time
        custody_.emplace_back(officer, "Evidence collected and hashed");
    }
    virtual ~Evidence() = default;

    // Pure virtual -> makes Evidence abstract
    virtual string type() const = 0;
    virtual void analyze(ostream& out) const = 0;

    // Virtual with default behaviour
    virtual void summary(ostream& out) const {
        out << "ID: " << id_ << " | " << type() << " | " << name_
            << " | " << content_.size() << " bytes\n"
            << "   SHA-256: " << hash_ << "\n";
    }

    // Integrity check: has the file changed since collection?
    bool verifyIntegrity(const string& officer) {
        bool ok = false;
        try { ok = (SHA256::hash(readFile(path_)) == hash_); } catch (...) {}
        custody_.emplace_back(officer, string("Integrity check: ") + (ok ? "PASSED" : "FAILED (modified/missing)"));
        return ok;
    }
    void logAccess(const string& officer, const string& action) { custody_.emplace_back(officer, action); }
    void printCustody(ostream& out) const {
        for (const auto& e : custody_) out << "   " << e << "\n";
    }
    int id() const { return id_; }
    const string& name() const { return name_; }
};

// ============================================================
//  FileEvidence: identifies file type via magic bytes,
//  extracts readable strings, searches keywords
// ============================================================
class FileEvidence : public Evidence {
    vector<string> keywords_;
    string detectType() const {
        const string& c = content_;
        auto starts = [&](const string& m) { return c.compare(0, m.size(), m) == 0; };
        if (starts("\x89PNG"))        return "PNG image";
        if (starts("\xFF\xD8\xFF"))   return "JPEG image";
        if (starts("%PDF"))           return "PDF document";
        if (starts("PK\x03\x04"))     return "ZIP / Office archive";
        if (starts("MZ"))             return "Windows executable";
        if (starts("\x7F""ELF"))      return "Linux executable";
        if (starts("GIF8"))           return "GIF image";
        return "Unknown / plain text";
    }
public:
    FileEvidence(string name, string path, const string& officer, vector<string> kw)
        : Evidence(move(name), move(path), officer), keywords_(move(kw)) {}

    string type() const override { return "File"; }

    void analyze(ostream& out) const override {
        out << "--- File Analysis: " << name_ << " ---\n";
        out << "Detected type : " << detectType() << "\n";
        out << "Size          : " << content_.size() << " bytes\n";

        // Extract printable ASCII strings (min length 6), show first 10
        out << "Readable strings (first 10):\n";
        string cur; int shown = 0;
        for (char ch : content_ + '\0') {
            if (isprint((unsigned char)ch)) cur += ch;
            else {
                if (cur.size() >= 6 && shown < 10) { out << "   " << cur << "\n"; ++shown; }
                cur.clear();
            }
        }
        if (!shown) out << "   (none)\n";

        // Keyword search (case-insensitive)
        string lower = content_;
        transform(lower.begin(), lower.end(), lower.begin(), ::tolower);
        out << "Keyword hits:\n";
        bool any = false;
        for (const auto& k : keywords_) {
            string kl = k; transform(kl.begin(), kl.end(), kl.begin(), ::tolower);
            int count = 0; size_t pos = 0;
            while ((pos = lower.find(kl, pos)) != string::npos) { ++count; pos += kl.size(); }
            if (count) { out << "   \"" << k << "\" found " << count << " time(s)\n"; any = true; }
        }
        if (!any) out << "   (no suspicious keywords)\n";
    }
};

// ============================================================
//  LogEvidence: parses a text log, flags suspicious events
// ============================================================
class LogEvidence : public Evidence {
    static const vector<string>& suspicious() {
        static const vector<string> s = {"failed login", "unauthorized", "denied", "root",
                                         "malware", "usb inserted", "deleted", "privilege", "exfil"};
        return s;
    }
public:
    using Evidence::Evidence;   // inherit constructor
    string type() const override { return "Log"; }

    void analyze(ostream& out) const override {
        out << "--- Log Analysis: " << name_ << " ---\n";
        istringstream in(content_);
        string line; int n = 0, flagged = 0;
        map<string, int> tally;
        while (getline(in, line)) {
            ++n;
            string low = line;
            transform(low.begin(), low.end(), low.begin(), ::tolower);
            for (const auto& s : suspicious()) {
                if (low.find(s) != string::npos) {
                    out << "   [line " << n << "] SUSPICIOUS (" << s << "): " << line << "\n";
                    ++tally[s]; ++flagged; break;
                }
            }
        }
        out << "Total lines: " << n << " | Flagged: " << flagged << "\n";
        if (!tally.empty()) {
            out << "Event summary:\n";
            for (const auto& [k, v] : tally) out << "   " << k << ": " << v << "\n";
        }
        if (flagged >= 5) out << "RISK LEVEL: HIGH\n";
        else if (flagged >= 2) out << "RISK LEVEL: MEDIUM\n";
        else out << "RISK LEVEL: LOW\n";
    }
};

// ============================================================
//  Case: owns evidence (composition + polymorphism)
//  Every method writes to an ostream, so the SAME class works
//  with the console (cout) and the GUI (ostringstream).
// ============================================================
class Case {
    string caseId_, title_, investigator_;
    vector<unique_ptr<Evidence>> evidence_;
    Evidence* find(int id) {
        for (auto& e : evidence_) if (e->id() == id) return e.get();
        throw out_of_range("No evidence with ID " + to_string(id));
    }
public:
    Case(string id = "", string title = "", string inv = "")
        : caseId_(move(id)), title_(move(title)), investigator_(move(inv)) {}

    void setInfo(string id, string title, string inv) {
        caseId_ = move(id); title_ = move(title); investigator_ = move(inv);
    }
    const string& investigator() const { return investigator_; }
    const string& caseId() const { return caseId_; }
    const vector<unique_ptr<Evidence>>& items() const { return evidence_; }

    void add(unique_ptr<Evidence> e) { evidence_.push_back(move(e)); }

    void list(ostream& out) const {
        if (evidence_.empty()) { out << "No evidence yet.\n"; return; }
        for (const auto& e : evidence_) e->summary(out);     // polymorphic call
    }
    void analyze(int id, ostream& out) {
        Evidence* e = find(id);
        e->logAccess(investigator_, "Analysis performed");
        e->analyze(out);                                     // polymorphic call
    }
    void verify(int id, ostream& out) {
        bool ok = find(id)->verifyIntegrity(investigator_);
        out << (ok ? "Integrity PASSED: file unchanged.\n"
                   : "Integrity FAILED: file modified or missing!\n");
    }
    void custody(int id, ostream& out) {
        out << "Chain of custody for evidence " << id << ":\n";
        find(id)->printCustody(out);
    }
    string report() const {                                  // returns the filename written
        string filename = "report_" + caseId_ + ".txt";
        ofstream out(filename);
        if (!out) throw runtime_error("Cannot write report");
        out << "==== DIGITAL FORENSICS REPORT ====\n"
            << "Case ID      : " << caseId_ << "\nTitle        : " << title_
            << "\nInvestigator : " << investigator_ << "\nGenerated    : " << nowString() << "\n\n";
        for (const auto& e : evidence_) {
            e->summary(out); e->analyze(out);
            out << "Chain of custody:\n"; e->printCustody(out); out << "\n";
        }
        return filename;
    }
};
