#include <windows.h>
#include <string>
#include <vector>
#include <iostream>
#include <fstream>
#include <conio.h>
#include <shlobj.h>

#pragma comment(lib, "shell32.lib")

std::wstring SelectFolder() {
    BROWSEINFOW bi = {};
    bi.lpszTitle = L"Select the project folder to clean";
    bi.ulFlags = BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE;

    LPITEMIDLIST pidl = SHBrowseForFolderW(&bi);
    if (!pidl) return L"";

    wchar_t path[MAX_PATH];
    SHGetPathFromIDListW(pidl, path);
    CoTaskMemFree(pidl);

    return std::wstring(path);
}

void FindVcxprojFiles(const std::wstring& folder, std::vector<std::wstring>& files) {
    WIN32_FIND_DATAW fd;
    std::wstring searchPath = folder + L"\\*";

    HANDLE hFind = FindFirstFileW(searchPath.c_str(), &fd);
    if (hFind == INVALID_HANDLE_VALUE) return;

    do {
        std::wstring name = fd.cFileName;
        if (name == L"." || name == L"..") continue;

        std::wstring fullPath = folder + L"\\" + name;

        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            if (fd.dwFileAttributes & (FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM)) continue;
            FindVcxprojFiles(fullPath, files);
        }
        else {
            if (name.length() > 8) {
                std::wstring ext = name.substr(name.length() - 8);
                bool isVcxproj = true;
                const wchar_t* target = L".vcxproj";
                for (size_t i = 0; i < 8; i++) {
                    if (towlower(ext[i]) != target[i]) { isVcxproj = false; break; }
                }
                if (isVcxproj) files.push_back(fullPath);
            }
        }
    } while (FindNextFileW(hFind, &fd));

    FindClose(hFind);
}

struct CleanStats {
    int preBuild = 0;
    int postBuild = 0;
    int preLink = 0;
    int targets = 0;
    int customSteps = 0;
    int usingTasks = 0;
    int execs = 0;
    int commands = 0;

    int total() const {
        return preBuild + postBuild + preLink + targets + customSteps + usingTasks + execs + commands;
    }
};

enum class CleanResult { Unchanged, Cleaned, Error };

static char AsciiLower(char c) {
    if (c >= 'A' && c <= 'Z') return char(c - 'A' + 'a');
    return c;
}

static std::string AsciiLowerCopy(const std::string& s) {
    std::string out = s;
    for (char& c : out) c = AsciiLower(c);
    return out;
}

static bool IsNameBoundary(char c) {
    return c == '>' || c == '/' || c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

static bool StartsWithTag(const std::string& lower, size_t lt, const std::string& tag) {
    if (lt >= lower.size() || lower[lt] != '<') return false;
    size_t after = lt + 1 + tag.size();
    if (after >= lower.size()) return false;
    if (lower.compare(lt + 1, tag.size(), tag) != 0) return false;
    return IsNameBoundary(lower[after]);
}

static bool FindTagClose(const std::string& lower, size_t from, size_t& gt, bool& selfClosing) {
    bool inQuote = false;
    char quote = 0;
    for (size_t i = from; i < lower.size(); ++i) {
        char c = lower[i];
        if (inQuote) {
            if (c == quote) inQuote = false;
            continue;
        }
        if (c == '"' || c == '\'') {
            inQuote = true;
            quote = c;
            continue;
        }
        if (c == '<') return false;
        if (c == '>') {
            selfClosing = (i > from && lower[i - 1] == '/');
            gt = i;
            return true;
        }
    }
    return false;
}

static bool FindEndTag(const std::string& lower, size_t from, const std::string& tag, size_t& endExclusive) {
    const std::string marker = "</" + tag;
    size_t pos = from;
    while (pos < lower.size()) {
        size_t found = lower.find(marker, pos);
        if (found == std::string::npos) return false;
        size_t after = found + marker.size();
        if (after < lower.size() && IsNameBoundary(lower[after])) {
            size_t gt = lower.find('>', after);
            if (gt == std::string::npos) return false;
            endExclusive = gt + 1;
            return true;
        }
        pos = found + 2;
    }
    return false;
}

static bool FindElement(const std::string& lower, size_t from, const std::string& tag, size_t& begin, size_t& end) {
    size_t pos = from;
    while (pos < lower.size()) {
        size_t lt = lower.find('<', pos);
        if (lt == std::string::npos) return false;
        if (!StartsWithTag(lower, lt, tag)) {
            pos = lt + 1;
            continue;
        }
        size_t gt = 0;
        bool selfClosing = false;
        if (!FindTagClose(lower, lt + 1, gt, selfClosing)) return false;
        begin = lt;
        if (selfClosing) {
            end = gt + 1;
            return true;
        }
        return FindEndTag(lower, gt + 1, tag, end);
    }
    return false;
}

static bool ContainsSuspiciousLauncher(const std::string& lowerSlice) {
    static const char* keys[] = {
        "powershell",
        "pwsh",
        "executionpolicy",
        "mshta",
        "certutil",
        "bitsadmin",
        "wscript",
        "cscript",
        "rundll32",
        "regsvr32",
        "frombase64",
        "downloadstring",
        "downloadfile",
        "invoke-expression",
        "invoke-webrequest",
        "encodedcommand",
        "windowstyle",
        "start-process",
        "codetaskfactory",
        nullptr
    };
    for (int i = 0; keys[i] != nullptr; ++i) {
        if (lowerSlice.find(keys[i]) != std::string::npos) return true;
    }
    return false;
}

static void ExpandOverPrecedingComment(const std::string& content, size_t& begin) {
    size_t i = begin;
    while (i > 0 && (content[i - 1] == ' ' || content[i - 1] == '\t' || content[i - 1] == '\r' || content[i - 1] == '\n'))
        --i;
    if (i >= 3 && content.compare(i - 3, 3, "-->") == 0) {
        size_t comment = content.rfind("<!--", i);
        if (comment != std::string::npos) begin = comment;
    }
}

static void ExpandToWholeLines(const std::string& content, size_t& begin, size_t& end) {
    while (begin > 0 && content[begin - 1] != '\n' && content[begin - 1] != '\r') {
        char c = content[begin - 1];
        if (c != ' ' && c != '\t') break;
        --begin;
    }
    bool atLineStart = (begin == 0) || content[begin - 1] == '\n' || content[begin - 1] == '\r';
    if (!atLineStart) return;
    if (end < content.size() && content[end] == '\r') ++end;
    if (end < content.size() && content[end] == '\n') ++end;
}

static int RemoveTag(std::string& content, const char* tagName, bool onlyIfSuspicious, bool eatPrecedingComment) {
    const std::string tag = tagName;
    int removed = 0;
    while (true) {
        std::string lower = AsciiLowerCopy(content);
        size_t begin = 0;
        size_t end = 0;
        size_t from = 0;
        bool found = false;
        while (FindElement(lower, from, tag, begin, end)) {
            if (!onlyIfSuspicious || ContainsSuspiciousLauncher(lower.substr(begin, end - begin))) {
                found = true;
                break;
            }
            from = end;
        }
        if (!found) break;
        if (eatPrecedingComment) ExpandOverPrecedingComment(content, begin);
        ExpandToWholeLines(content, begin, end);
        if (end <= begin || end > content.size()) break;
        content.erase(begin, end - begin);
        ++removed;
    }
    return removed;
}

CleanResult CleanVcxproj(const std::wstring& filepath, CleanStats& stats) {
    stats = CleanStats();

    std::ifstream in(filepath, std::ios::binary);
    if (!in) return CleanResult::Error;

    std::string content((std::istreambuf_iterator<char>(in)),
        std::istreambuf_iterator<char>());
    in.close();

    stats.preBuild = RemoveTag(content, "prebuildevent", false, false);
    stats.postBuild = RemoveTag(content, "postbuildevent", true, false);
    stats.preLink = RemoveTag(content, "prelinkevent", true, false);
    stats.targets = RemoveTag(content, "target", true, true);
    stats.customSteps = RemoveTag(content, "custombuildstep", true, false);
    stats.usingTasks = RemoveTag(content, "usingtask", true, false);
    stats.execs = RemoveTag(content, "exec", true, false);
    stats.commands = RemoveTag(content, "command", true, false);

    if (stats.total() == 0) return CleanResult::Unchanged;

    std::wstring backupPath = filepath + L".backup";

    int backupNum = 0;
    std::wstring finalBackup = backupPath;
    while (GetFileAttributesW(finalBackup.c_str()) != INVALID_FILE_ATTRIBUTES) {
        backupNum++;
        finalBackup = filepath + L".backup" + std::to_wstring(backupNum);
    }

    if (!CopyFileW(filepath.c_str(), finalBackup.c_str(), TRUE)) {
        return CleanResult::Error;
    }

    std::ofstream out(filepath, std::ios::binary | std::ios::trunc);
    if (out) {
        out.write(content.c_str(), static_cast<std::streamsize>(content.length()));
        out.close();
    }
    if (!out) {
        CopyFileW(finalBackup.c_str(), filepath.c_str(), FALSE);
        return CleanResult::Error;
    }

    return CleanResult::Cleaned;
}

int wmain(int argc, wchar_t* argv[]) {
    SetConsoleOutputCP(CP_UTF8);
    const bool interactive = (argc < 2);

    std::wstring folder;
    if (interactive) {
        folder = SelectFolder();
    }
    else {
        folder = argv[1];
    }
    if (folder.empty()) {
        if (interactive) _getwch();
        return 1;
    }

    std::vector<std::wstring> files;
    FindVcxprojFiles(folder, files);

    int removed = 0;
    int failed = 0;

    for (const auto& file : files) {
        CleanStats stats;
        CleanResult result = CleanVcxproj(file, stats);
        if (result == CleanResult::Cleaned) {
            removed += stats.total();
        }
        else if (result == CleanResult::Error) {
            failed++;
        }
    }

    std::wcout << L"Removed " << removed << std::endl;

    if (interactive) _getwch();
    return failed > 0 ? 1 : 0;
}
