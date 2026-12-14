// Console front end (uses forensics_core.h)
// Compile: g++ -std=c++17 -Wall -o forensics main_console.cpp
#include "forensics_core.h"

int readInt(const string& prompt) {
    cout << prompt; string s; getline(cin, s);
    try { return stoi(s); } catch (...) { return -1; }
}
string readLine(const string& prompt) {
    cout << prompt; string s; getline(cin, s); return s;
}

int main() {
    cout << "=== Digital Forensics Investigation Tool ===\n";
    string caseId = readLine("Case ID: ");
    string title  = readLine("Case title: ");
    string inv    = readLine("Investigator name: ");
    Case c(caseId, title, inv);

    int choice;
    do {
        cout << "\n1. Add file evidence\n2. Add log evidence\n3. List evidence\n"
                "4. Analyze evidence\n5. Verify integrity\n6. Chain of custody\n"
                "7. Generate report\n0. Exit\n";
        choice = readInt("Choice: ");
        try {
            switch (choice) {
            case 1: {
                string name = readLine("Evidence name: "), path = readLine("File path: ");
                string kw = readLine("Keywords to search (comma separated): ");
                vector<string> keywords; stringstream ss(kw); string k;
                while (getline(ss, k, ',')) { k.erase(0, k.find_first_not_of(' ')); if (!k.empty()) keywords.push_back(k); }
                c.add(make_unique<FileEvidence>(name, path, c.investigator(), keywords));
                cout << "File evidence added.\n"; break; }
            case 2: {
                string name = readLine("Evidence name: "), path = readLine("Log file path: ");
                c.add(make_unique<LogEvidence>(name, path, c.investigator()));
                cout << "Log evidence added.\n"; break; }
            case 3: c.list(cout); break;
            case 4: c.analyze(readInt("Evidence ID: "), cout); break;
            case 5: c.verify(readInt("Evidence ID: "), cout); break;
            case 6: c.custody(readInt("Evidence ID: "), cout); break;
            case 7: cout << "Report saved to " << c.report() << "\n"; break;
            case 0: cout << "Goodbye.\n"; break;
            default: cout << "Invalid choice.\n";
            }
        } catch (const exception& e) {
            cout << "Error: " << e.what() << "\n";
        }
    } while (choice != 0);
}
