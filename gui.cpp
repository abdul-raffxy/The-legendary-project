// ============================================================
//  Digital Forensics Investigation Tool - Windows GUI
//  Uses the SAME classes as the console version (forensics_core.h).
//  Only the user interface is new.
//
//  Compile (MinGW):
//    g++ -std=c++17 -o forensics_gui.exe gui.cpp -mwindows -lcomdlg32 -lgdi32
// ============================================================
#include <windows.h>      // must come BEFORE forensics_core.h (avoids "byte" ambiguity)
#include <commdlg.h>
#include "forensics_core.h"

// ---------- Control IDs ----------
enum {
    ID_CASEID = 100, ID_TITLE, ID_INVEST, ID_NAME, ID_PATH, ID_KEYWORDS,
    ID_BROWSE, ID_ADD_FILE, ID_ADD_LOG, ID_LIST, ID_ANALYZE, ID_VERIFY,
    ID_CUSTODY, ID_REPORT, ID_EVLIST, ID_OUTPUT
};

// ============================================================
//  ForensicsApp: wraps the window + the Case object
//  (the GUI itself is organised as a class too)
// ============================================================
class ForensicsApp {
    HWND hwnd_ = nullptr;
    HWND eCaseId_, eTitle_, eInvest_, eName_, ePath_, eKeywords_, lbEvidence_, eOutput_;
    Case case_;                         // the model: no UI code inside it

    // ----- small helpers -----
    static string getText(HWND h) {
        int n = GetWindowTextLengthA(h);
        string s(n + 1, '\0');
        GetWindowTextA(h, &s[0], n + 1);
        s.resize(n);
        return s;
    }
    void show(const string& text) {     // Edit controls need \r\n line endings
        string t;
        for (char c : text) { if (c == '\n') t += "\r\n"; else t += c; }
        SetWindowTextA(eOutput_, t.c_str());
    }
    HWND make(const char* cls, const char* text, DWORD style, int x, int y, int w, int h, int id, DWORD ex = 0) {
        return CreateWindowExA(ex, cls, text, WS_CHILD | WS_VISIBLE | style, x, y, w, h,
                               hwnd_, (HMENU)(INT_PTR)id, GetModuleHandleA(nullptr), nullptr);
    }
    HWND label(const char* text, int x, int y, int w) { return make("STATIC", text, 0, x, y + 3, w, 18, -1); }
    HWND edit(int x, int y, int w, int id) { return make("EDIT", "", WS_BORDER | ES_AUTOHSCROLL, x, y, w, 24, id); }
    HWND button(const char* text, int x, int y, int w, int id) {
        return make("BUTTON", text, BS_PUSHBUTTON, x, y, w, 28, id);
    }

    void syncCaseInfo() { case_.setInfo(getText(eCaseId_), getText(eTitle_), getText(eInvest_)); }

    void refreshList() {
        SendMessageA(lbEvidence_, LB_RESETCONTENT, 0, 0);
        for (const auto& e : case_.items()) {
            string line = "#" + to_string(e->id()) + "  [" + e->type() + "]  " + e->name();
            SendMessageA(lbEvidence_, LB_ADDSTRING, 0, (LPARAM)line.c_str());
        }
    }
    int selectedId() {                  // evidence ID of the selected list row, or -1
        int i = (int)SendMessageA(lbEvidence_, LB_GETCURSEL, 0, 0);
        if (i == LB_ERR) return -1;
        return case_.items()[i]->id();
    }

    // ----- button actions -----
    void browse() {
        char buf[MAX_PATH] = {0};
        OPENFILENAMEA ofn = {};
        ofn.lStructSize = sizeof(ofn);
        ofn.hwndOwner = hwnd_;
        ofn.lpstrFile = buf;
        ofn.nMaxFile = MAX_PATH;
        ofn.lpstrFilter = "All files\0*.*\0";
        ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;
        if (GetOpenFileNameA(&ofn)) {
            SetWindowTextA(ePath_, buf);
            if (getText(eName_).empty()) {              // default name = file name
                string p = buf;
                SetWindowTextA(eName_, p.substr(p.find_last_of("\\/") + 1).c_str());
            }
        }
    }
    void addEvidence(bool isLog) {
        syncCaseInfo();
        if (getText(eInvest_).empty()) { warn("Enter the investigator name first."); return; }
        string name = getText(eName_), path = getText(ePath_);
        if (name.empty() || path.empty()) { warn("Enter an evidence name and a file path."); return; }

        if (isLog) {
            case_.add(make_unique<LogEvidence>(name, path, case_.investigator()));
        } else {
            vector<string> keywords;
            stringstream ss(getText(eKeywords_)); string k;
            while (getline(ss, k, ',')) {
                k.erase(0, k.find_first_not_of(' '));
                k.erase(k.find_last_not_of(' ') + 1);
                if (!k.empty()) keywords.push_back(k);
            }
            case_.add(make_unique<FileEvidence>(name, path, case_.investigator(), keywords));
        }
        refreshList();
        SetWindowTextA(eName_, ""); SetWindowTextA(ePath_, "");
        show("Evidence added and hashed.\nSelect it in the list, then press Analyze.");
    }
    void warn(const string& m) { MessageBoxA(hwnd_, m.c_str(), "Forensics Tool", MB_OK | MB_ICONWARNING); }

    // Runs an action that writes into a stream, then shows the result.
    template <typename F> void run(F action) {
        try {
            syncCaseInfo();
            ostringstream out;
            action(out);
            show(out.str());
        } catch (const exception& e) {
            MessageBoxA(hwnd_, e.what(), "Error", MB_OK | MB_ICONERROR);
        }
    }
    void withSelection(function<void(int, ostream&)> f) {
        int id = selectedId();
        if (id < 0) { warn("Select an evidence item in the list first."); return; }
        run([&](ostream& out) { f(id, out); });
    }

public:
    void create(HWND hwnd) {
        hwnd_ = hwnd;
        label("Case ID:", 10, 12, 60);        eCaseId_ = edit(75, 10, 120, ID_CASEID);
        label("Title:", 210, 12, 40);         eTitle_  = edit(255, 10, 260, ID_TITLE);
        label("Investigator:", 530, 12, 80);  eInvest_ = edit(615, 10, 160, ID_INVEST);

        label("Evidence name:", 10, 48, 95);  eName_ = edit(110, 46, 200, ID_NAME);
        label("File path:", 325, 48, 65);     ePath_ = edit(395, 46, 300, ID_PATH);
        button("Browse...", 705, 44, 70, ID_BROWSE);
        label("Keywords (comma separated, for file evidence):", 10, 82, 300);
        eKeywords_ = edit(320, 80, 455, ID_KEYWORDS);

        button("Add file evidence", 10, 116, 180, ID_ADD_FILE);
        button("Add log evidence", 200, 116, 180, ID_ADD_LOG);

        label("Evidence in this case:", 10, 156, 200);
        lbEvidence_ = make("LISTBOX", "", WS_BORDER | WS_VSCROLL | LBS_NOTIFY, 10, 178, 250, 330, ID_EVLIST);
        button("List all", 10, 516, 120, ID_LIST);
        button("Generate report", 140, 516, 120, ID_REPORT);

        button("Analyze", 275, 156, 120, ID_ANALYZE);
        button("Verify integrity", 405, 156, 140, ID_VERIFY);
        button("Chain of custody", 555, 156, 140, ID_CUSTODY);
        eOutput_ = make("EDIT", "", WS_BORDER | WS_VSCROLL | WS_HSCROLL | ES_MULTILINE | ES_READONLY | ES_AUTOHSCROLL | ES_AUTOVSCROLL,
                        275, 190, 500, 354, ID_OUTPUT);
        SendMessageA(eOutput_, EM_SETLIMITTEXT, 1000000, 0);

        // Fonts: normal UI font everywhere, monospace for the output box
        HFONT ui = (HFONT)GetStockObject(DEFAULT_GUI_FONT);
        EnumChildWindows(hwnd_, [](HWND h, LPARAM f) -> BOOL { SendMessageA(h, WM_SETFONT, f, TRUE); return TRUE; }, (LPARAM)ui);
        HFONT mono = CreateFontA(-14, 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY,
                                 FIXED_PITCH | FF_MODERN, "Consolas");
        SendMessageA(eOutput_, WM_SETFONT, (WPARAM)mono, TRUE);

        show("Welcome. Fill in the case details, add evidence, then analyze it.");
    }

    void command(int id) {
        switch (id) {
        case ID_BROWSE:   browse(); break;
        case ID_ADD_FILE: addEvidence(false); break;
        case ID_ADD_LOG:  addEvidence(true); break;
        case ID_LIST:     run([&](ostream& o) { case_.list(o); }); break;
        case ID_ANALYZE:  withSelection([&](int i, ostream& o) { case_.analyze(i, o); }); break;
        case ID_VERIFY:   withSelection([&](int i, ostream& o) { case_.verify(i, o); }); break;
        case ID_CUSTODY:  withSelection([&](int i, ostream& o) { case_.custody(i, o); }); break;
        case ID_REPORT:
            run([&](ostream& o) { o << "Report saved to " << case_.report() << "\n(in the program's folder)\n"; });
            break;
        }
    }
};

// ============================================================
//  Win32 plumbing: window procedure + WinMain
// ============================================================
static ForensicsApp app;

LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
    case WM_CREATE:  app.create(hwnd); return 0;
    case WM_COMMAND: if (HIWORD(wp) == BN_CLICKED) app.command(LOWORD(wp)); return 0;
    case WM_DESTROY: PostQuitMessage(0); return 0;
    }
    return DefWindowProcA(hwnd, msg, wp, lp);
}

int WINAPI WinMain(HINSTANCE hInst, HINSTANCE, LPSTR, int nShow) {
    WNDCLASSA wc = {};
    wc.lpfnWndProc = WndProc;
    wc.hInstance = hInst;
    wc.hCursor = LoadCursor(nullptr, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_BTNFACE + 1);
    wc.lpszClassName = "ForensicsWnd";
    RegisterClassA(&wc);

    DWORD style = WS_OVERLAPPEDWINDOW & ~WS_THICKFRAME & ~WS_MAXIMIZEBOX;
    RECT r = {0, 0, 790, 560};
    AdjustWindowRect(&r, style, FALSE);
    HWND h = CreateWindowA("ForensicsWnd", "Digital Forensics Investigation Tool", style,
                           CW_USEDEFAULT, CW_USEDEFAULT, r.right - r.left, r.bottom - r.top,
                           nullptr, nullptr, hInst, nullptr);
    ShowWindow(h, nShow);

    MSG m;
    while (GetMessageA(&m, nullptr, 0, 0)) { TranslateMessage(&m); DispatchMessageA(&m); }
    return 0;
}
