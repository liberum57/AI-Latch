// Which executables are protected, expressed as directory ranges instead of files.
// A range is active before a new version or helper program exists, so an update
// cannot win a race against a rescan. Nothing here opens or runs an application.
#pragma once
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <sddl.h>
#include <tlhelp32.h>
#include <algorithm>
#include <set>
#include <string>
#include <vector>
#pragma comment(lib,"Advapi32.lib")
#pragma comment(lib,"User32.lib")

namespace catalog {

enum App { ChatGPT, Claude, Gemini, Antigravity, AppCount };
// Older filters contain a valid interval but no product label. Never guess its owner.
inline constexpr int Unassigned=AppCount;
inline const wchar_t *const Names[AppCount]={L"Codex / ChatGPT",L"Claude",L"Gemini",L"Antigravity"};

// Matches every NT image path p with low <= p < high in byte order.
struct Span {
    int app;
    std::wstring low,high;
    ULONGLONG checkRemovalAt=0; // transient only, never part of a rule or its identity
    // Windows app IDs include their terminating NUL. Keep that terminator for an
    // exact file, including in its identity and report stamp. Prefixes omit it.
    bool exact() const { return !low.empty() && low.back()==L'\0'; }
    bool operator<(const Span &o) const { return low!=o.low?low<o.low:app<o.app; }
};

struct Root { int app; const wchar_t *path; };
// A trailing backslash means "everything below". Without it the last component
// is a name prefix, which covers versioned directories and package folders.
// One "*" component is expanded against existing directories.
inline const Root UserRoots[]={
    {ChatGPT,LR"(AppData\Local\OpenAI\)"},
    {ChatGPT,LR"(AppData\Local\Packages\OpenAI.)"},
    {ChatGPT,LR"(AppData\Roaming\npm\node_modules\@openai\)"},
    {ChatGPT,LR"(.codex\.sandbox-bin\)"},
    {ChatGPT,LR"(.codex\plugins\)"},
    {ChatGPT,LR"(.codex\packages\)"},
    {ChatGPT,LR"(.codex\.tmp\)"},
    {Claude,LR"(AppData\Local\AnthropicClaude\)"},
    {Claude,LR"(AppData\Roaming\Claude\claude-code)"},
    {Claude,LR"(AppData\Local\Packages\Claude_)"},
    // The first is the name Windows derives from the publisher, the same on every computer.
    // It is covered before the folder exists. The second only finds a name that differs.
    {Claude,LR"(AppData\Local\Claude-Data\Claude_pzs8sxrjxfjjc\claude-code)"},
    {Claude,LR"(AppData\Local\Claude-Data\*\claude-code)"},
    {Claude,LR"(AppData\Roaming\npm\node_modules\@anthropic-ai\)"},
    {Claude,LR"(.local\bin\claude.exe)"},
    {Claude,LR"(.local\share\claude\)"},
    {ChatGPT,LR"(AppData\Local\Microsoft\WinGet\Packages\OpenAI.)"},
    {Claude,LR"(AppData\Local\Microsoft\WinGet\Packages\Anthropic.)"},
    // Editor extensions carry their own copies of the same command-line programs.
    {ChatGPT,LR"(.vscode\extensions\openai.)"},
    {ChatGPT,LR"(.cursor\extensions\openai.)"},
    {ChatGPT,LR"(.antigravity\extensions\openai.)"},
    {ChatGPT,LR"(.windsurf\extensions\openai.)"},
    {ChatGPT,LR"(.vscode-insiders\extensions\openai.)"},
    {Claude,LR"(.vscode\extensions\anthropic.)"},
    {Claude,LR"(.cursor\extensions\anthropic.)"},
    {Claude,LR"(.antigravity\extensions\anthropic.)"},
    {Claude,LR"(.windsurf\extensions\anthropic.)"},
    {Claude,LR"(.vscode-insiders\extensions\anthropic.)"},
    // Other package managers for the command-line programs. The version is the open part.
    {ChatGPT,LR"(AppData\Roaming\nvm\*\node_modules\@openai\)"},
    {Claude,LR"(AppData\Roaming\nvm\*\node_modules\@anthropic-ai\)"},
    {ChatGPT,LR"(.bun\install\global\node_modules\@openai\)"},
    {Claude,LR"(.bun\install\global\node_modules\@anthropic-ai\)"},
    {ChatGPT,LR"(scoop\apps\codex\)"},
    {Claude,LR"(scoop\apps\claude-code\)"},
    {ChatGPT,LR"(AppData\Local\Programs\OpenAI\)"},
    {Claude,LR"(.claude\local\)"},
    {Gemini,LR"(AppData\Local\Google\Gemini\)"},
    {Antigravity,LR"(AppData\Local\Programs\Antigravity)"},
    {Antigravity,LR"(AppData\Local\antigravity-updater\)"},
};
// Checked on every fixed volume because Windows can move packages to another disk.
inline const Root VolumeRoots[]={
    {ChatGPT,LR"(Program Files\WindowsApps\OpenAI.)"},
    {ChatGPT,LR"(WindowsApps\OpenAI.)"},
    {Claude,LR"(Program Files\WindowsApps\Claude_)"},
    {Claude,LR"(WindowsApps\Claude_)"},
    {ChatGPT,LR"(Program Files\WinGet\Packages\OpenAI.)"},
    {Claude,LR"(Program Files\WinGet\Packages\Anthropic.)"},
    {ChatGPT,LR"(Program Files\nodejs\node_modules\@openai\)"},
    {Claude,LR"(Program Files\nodejs\node_modules\@anthropic-ai\)"},
    {Gemini,LR"(Program Files\Google\Gemini\)"},
    {Antigravity,LR"(Program Files\Antigravity)"},
};

inline std::wstring lower(std::wstring s) {
    if(!s.empty()) CharLowerBuffW(&s[0],static_cast<DWORD>(s.size()));
    return s;
}
inline bool starts(const std::wstring &s,const std::wstring &p) {
    return s.size()>=p.size() && !s.compare(0,p.size(),p);
}
// The exclusive upper bound is the prefix with its last character incremented.
inline Span span(int app,std::wstring prefix) {
    prefix=lower(prefix);
    Span s{app,prefix,prefix};
    if(!s.high.empty()) ++s.high.back();
    return s;
}

// A user can redirect a directory in their own profile. Following that blindly
// would let an unprivileged user cut off system programs, so shared or shallow
// locations are never accepted. Input: "\device\harddiskvolumeN\...", lower case.
inline bool acceptable(const std::wstring &nt,bool user) {
    const std::wstring device=L"\\device\\";
    if(!starts(nt,device)) return false;
    size_t volume=nt.find(L'\\',device.size());
    if(volume==std::wstring::npos) return false;
    std::wstring rest=nt.substr(volume+1);
    if(rest.empty() || rest.find(L"..")!=std::wstring::npos) return false;
    if(starts(rest,L"windows\\") || rest==L"windows") return false;
    if(user) for(const wchar_t *machine:{L"program files\\",L"program files (x86)\\",L"programdata\\",L"windowsapps\\"})
        if(starts(rest,machine)) return false;
    // Require two complete directories, or one directory plus a name prefix.
    size_t depth=std::count(rest.begin(),rest.end(),L'\\');
    if(!depth || (rest.back()==L'\\' && depth<2)) return false;
    for(const wchar_t *shared:{L"program files\\",L"program files (x86)\\",L"program files\\windowsapps\\",
                               L"windowsapps\\",L"program files\\common files\\",L"programdata\\",
                               L"program files\\google\\"})
        if(rest==shared) return false;
    // "users\name\" or a whole well-known profile folder is too broad.
    if(starts(rest,L"users\\")) {
        size_t name=rest.find(L'\\',6);
        if(name==std::wstring::npos || name+1>=rest.size()) return false;
        std::wstring inside=rest.substr(name+1);
        for(const wchar_t *shared:{L"appdata\\",L"appdata\\local\\",L"appdata\\roaming\\",L"appdata\\local\\programs\\",
                                   L"appdata\\local\\packages\\",L"appdata\\local\\temp\\",L"appdata\\roaming\\npm\\",
                                   L"desktop\\",L"documents\\",L"downloads\\",L".local\\",L".local\\bin\\"})
            if(inside==shared) return false;
    }
    return true;
}

inline std::wstring device(const std::wstring &dos) {
    if(dos.size()<3 || dos[1]!=L':' || dos[2]!=L'\\') return L"";
    wchar_t target[512]={};
    if(!QueryDosDeviceW(dos.substr(0,2).c_str(),target,512) || !starts(target,L"\\Device\\")) return L"";
    return std::wstring(target)+dos.substr(2);
}
// Final location of the deepest existing parent, plus the part that does not exist yet.
inline std::wstring resolve(const std::wstring &dos) {
    size_t cut=dos.find_last_of(L'\\');
    while(cut!=std::wstring::npos && cut>2) {
        HANDLE h=CreateFileW(dos.substr(0,cut).c_str(),0,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,
                             nullptr,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS,nullptr);
        if(h!=INVALID_HANDLE_VALUE) {
            std::vector<wchar_t> out(32768);
            DWORD n=GetFinalPathNameByHandleW(h,out.data(),static_cast<DWORD>(out.size()),VOLUME_NAME_NT);
            CloseHandle(h);
            return n && n<out.size()?std::wstring(out.data(),n)+dos.substr(cut):L"";
        }
        cut=dos.find_last_of(L'\\',cut-1);
    }
    return L"";
}
inline void add(std::set<Span> &out,int app,const std::wstring &dos,bool user) {
    size_t star=dos.find(L"\\*\\");
    if(star!=std::wstring::npos) {
        WIN32_FIND_DATAW item;
        HANDLE h=FindFirstFileW(dos.substr(0,star+2).c_str(),&item);
        if(h==INVALID_HANDLE_VALUE) return;
        do {
            std::wstring name=item.cFileName;
            if((item.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY) && name!=L"." && name!=L"..")
                add(out,app,dos.substr(0,star+1)+name+dos.substr(star+2),user);
        } while(FindNextFileW(h,&item));
        FindClose(h);
        return;
    }
    for(const std::wstring &path:{device(dos),resolve(dos)})
        if(acceptable(lower(path),user)) {
            auto entry=span(app,path);
            if(entry.low.size()>=4 && !entry.low.compare(entry.low.size()-4,4,L".exe"))
                entry=span(app,entry.low+L'\0');
            out.insert(entry);
        }
}

inline std::wstring text(HKEY key,const wchar_t *sub,const wchar_t *value) {
    wchar_t data[1024]={};
    DWORD size=sizeof(data);
    if(RegGetValueW(key,sub,value,RRF_RT_REG_SZ|RRF_RT_REG_EXPAND_SZ,nullptr,data,&size)) return L"";
    return data;
}
inline std::vector<std::wstring> children(HKEY key) {
    std::vector<std::wstring> out;
    wchar_t name[256];
    for(DWORD i=0,n=256;!RegEnumKeyExW(key,i,name,&n,nullptr,nullptr,nullptr,nullptr);++i,n=256) out.push_back(name);
    return out;
}
// Every interactive account, so a second Windows user is not silently exposed.
inline std::vector<std::pair<std::wstring,std::wstring>> profiles() {
    std::vector<std::pair<std::wstring,std::wstring>> out;
    HKEY list;
    if(RegOpenKeyExW(HKEY_LOCAL_MACHINE,LR"(SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList)",0,
                     KEY_READ|KEY_WOW64_64KEY,&list)) return out;
    for(const auto &sid:children(list)) {
        if(!starts(sid,L"S-1-5-21-") && !starts(sid,L"S-1-12-1-")) continue;
        std::wstring path=text(list,sid.c_str(),L"ProfileImagePath");
        if(path.size()>3) out.emplace_back(sid,path);
    }
    RegCloseKey(list);
    return out;
}
// Installers let people pick another folder. Use the location Windows recorded.
inline int owner(const std::wstring &display) {
    std::wstring s=lower(display);
    if(s==L"claude" || starts(s,L"claude ")) return Claude;
    if(s==L"codex" || s==L"chatgpt" || starts(s,L"codex ") || starts(s,L"chatgpt ")) return ChatGPT;
    if(s==L"gemini" || starts(s,L"google gemini")) return Gemini;
    if(starts(s,L"antigravity") || starts(s,L"google antigravity")) return Antigravity;
    return -1;
}
// Only the service supplies a watcher. Each scan subscribes before reading a list, so writes
// during the scan wake us again. Every list has its own event: Windows clears the event at each
// subscription, so with a shared one the next list would erase the only signal of the last.
// Closing a registry key can signal its event, hence new events per generation.
class InstallWatch {
    std::vector<std::pair<HKEY,HANDLE>> lists;
    void close() {
        for(const auto &list:lists) { RegCloseKey(list.first); CloseHandle(list.second); }
        lists.clear();
    }
public:
    InstallWatch()=default;
    InstallWatch(const InstallWatch &)=delete;
    InstallWatch &operator=(const InstallWatch &)=delete;
    ~InstallWatch() { close(); }
    void events(std::vector<HANDLE> &out) const { for(const auto &list:lists) out.push_back(list.second); }
    bool pending() const {
        return std::any_of(lists.begin(),lists.end(),[](const auto &list) { return WaitForSingleObject(list.second,0)==WAIT_OBJECT_0; });
    }
    void reset() { close(); }
    void listen(HKEY hive,const std::wstring &path,REGSAM view) {
        if(lists.size()>=MAXIMUM_WAIT_OBJECTS-2) return; // two places belong to the service itself
        HKEY key;
        const LONG result=RegOpenKeyExW(hive,path.c_str(),0,KEY_NOTIFY|view,&key);
        const bool subtree=result==ERROR_SUCCESS;
        if(!subtree) {
            // Before the first per-user install, listen only for an immediate child
            // being created. Never watch all writes to CurrentVersion or a whole hive.
            if(result!=ERROR_FILE_NOT_FOUND && result!=ERROR_PATH_NOT_FOUND) return;
            const auto parent=path.substr(0,path.find_last_of(L'\\'));
            if(RegOpenKeyExW(hive,parent.c_str(),0,KEY_NOTIFY|view,&key)) return;
        }
        const DWORD filter=REG_NOTIFY_CHANGE_NAME | (subtree?REG_NOTIFY_CHANGE_LAST_SET:0);
        const HANDLE changed=CreateEventW(nullptr,TRUE,FALSE,nullptr);
        if(changed && RegNotifyChangeKeyValue(key,subtree,filter,changed,TRUE)==ERROR_SUCCESS) { lists.emplace_back(key,changed); return; }
        RegCloseKey(key); // optional optimisation, periodic discovery still runs
        if(changed) CloseHandle(changed);
    }
};
inline void installed(std::set<Span> &out,HKEY hive,const std::wstring &path,REGSAM view,bool user,InstallWatch *watch) {
    if(watch) watch->listen(hive,path,view);
    HKEY list;
    if(RegOpenKeyExW(hive,path.c_str(),0,KEY_READ|view,&list)) return;
    for(const auto &id:children(list)) {
        int app=owner(text(list,id.c_str(),L"DisplayName"));
        std::wstring where=app<0?L"":text(list,id.c_str(),L"InstallLocation");
        where.erase(std::remove(where.begin(),where.end(),L'"'),where.end());
        if(where.size()<4) continue;
        if(where.back()!=L'\\') where+=L'\\';
        add(out,app,where,user);
    }
    RegCloseKey(list);
}

// A range already contained in a wider one adds nothing but kernel work.
inline std::vector<Span> reduce(const std::set<Span> &all) {
    std::vector<Span> out;
    for(const auto &s:all)
        if(out.empty() || !starts(s.low,out.back().low)) out.push_back(s);
    return out;
}
inline std::vector<Span> discover(InstallWatch *watch=nullptr,bool watchUsers=true) {
    std::set<Span> out;
    if(watch) watch->reset();
    for(const auto &user:profiles()) {
        for(const auto &root:UserRoots) add(out,root.app,user.second+L"\\"+root.path,true);
        // Still read a temporarily loaded profile, but don't keep its hive open.
        HKEY session=nullptr;
        const bool interactive=watch && watchUsers && RegOpenKeyExW(HKEY_USERS,
            (user.first+L"\\Volatile Environment").c_str(),0,KEY_QUERY_VALUE,&session)==ERROR_SUCCESS;
        if(interactive) RegCloseKey(session);
        installed(out,HKEY_USERS,user.first+LR"(\Software\Microsoft\Windows\CurrentVersion\Uninstall)",0,true,
                  interactive?watch:nullptr);
    }
    wchar_t drive[]=L"A:\\";
    for(DWORD mask=GetLogicalDrives();mask;mask>>=1,++drive[0])
        if((mask&1) && GetDriveTypeW(drive)==DRIVE_FIXED)
            for(const auto &root:VolumeRoots) add(out,root.app,std::wstring(drive)+root.path,false);
    for(REGSAM view:{KEY_WOW64_64KEY,KEY_WOW64_32KEY})
        installed(out,HKEY_LOCAL_MACHINE,LR"(SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall)",view,false,watch);
    return reduce(out);
}
inline Span image(int app,std::wstring file) {
    file.push_back(L'\0');
    return span(app,file);
}
inline int find(const std::vector<Span> &spans,std::wstring nt) {
    nt=lower(nt);
    nt.push_back(L'\0');
    for(const auto &s:spans) if(starts(nt,s.low)) return s.app;
    return -1;
}
// By the name of its program file, the same names as in Watch.cs, or -1.
inline int named(const std::wstring &file) {
    const std::wstring s=lower(file);
    if(s==L"chatgpt.exe" || s==L"codex.exe") return ChatGPT;
    if(s==L"claude.exe") return Claude;
    if(s==L"gemini.exe") return Gemini;
    return starts(s,L"antigravity") && s.size()>4 && !s.compare(s.size()-4,4,L".exe")?Antigravity:-1;
}
// A copy may run from a place that no list knows. Add exactly that file, never its folder, and
// keep it like any other range until the file is gone. A name can only add a block, so a false
// one harms nobody but itself. True when something was added.
constexpr size_t DiscoveryLimit=400;
// Numbers and applications of the running programs with such a name. Current Windows 11 has a list
// with little more than that, much cheaper than the full one, which remains for all others.
inline bool processes(std::vector<std::pair<DWORD,int>> &out) {
    using Query=LONG (NTAPI*)(int,void*,ULONG,ULONG*);
    static const auto query=reinterpret_cast<Query>(reinterpret_cast<void*>(GetProcAddress(GetModuleHandleW(L"ntdll.dll"),"NtQuerySystemInformation")));
    static bool brief=query!=nullptr;
    static std::vector<BYTE> data(256*1024);
    out.clear();
    while(brief) {
        ULONG needed=0;
        const LONG status=query(252,data.data(),static_cast<ULONG>(data.size()),&needed);
        if(status==static_cast<LONG>(0xC0000004) && data.size()<(4u<<20)) { data.resize(data.size()*2); continue; }
        brief=status==0;
        for(size_t at=0;brief;) {
            // offset of the next one, number, parent, sequence, name: length in bytes and address
            if(at+48>data.size()) { brief=false; break; }
            const BYTE *row=data.data()+at;
            ULONG next=0;
            USHORT length=0;
            UINT64 id=0;
            const wchar_t *name=nullptr;
            memcpy(&next,row,sizeof next);
            memcpy(&id,row+8,sizeof id);
            memcpy(&length,row+32,sizeof length);
            memcpy(&name,row+40,sizeof name);
            const auto from=reinterpret_cast<UINT_PTR>(name),begin=reinterpret_cast<UINT_PTR>(data.data());
            if(name && length && from>=begin && from+length<=begin+data.size()) {
                const int app=named(std::wstring(name,length/sizeof(wchar_t)));
                if(app>=0) out.emplace_back(static_cast<DWORD>(id),app);
            }
            if(!next) return true;
            at+=next;
        }
        out.clear(); // not the expected form: use the documented list from now on
    }
    const HANDLE list=CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS,0);
    if(list==INVALID_HANDLE_VALUE) return false;
    PROCESSENTRY32W item={};
    item.dwSize=sizeof item;
    for(BOOL more=Process32FirstW(list,&item);more;more=Process32NextW(list,&item)) {
        const int app=named(item.szExeFile);
        if(app>=0) out.emplace_back(item.th32ProcessID,app);
    }
    CloseHandle(list);
    return true;
}
inline bool running(std::vector<Span> &spans,bool &incomplete,std::set<Span> *live=nullptr) {
    incomplete=false;
    std::vector<std::pair<DWORD,int>> found;
    if(!processes(found)) { incomplete=true; return false; }
    std::set<Span> extra;
    std::vector<wchar_t> path;
    for(const auto &[id,app]:found) {
        const HANDLE process=OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION,FALSE,id);
        if(!process) { if(GetLastError()==ERROR_ACCESS_DENIED) incomplete=true; continue; }
        path.resize(32768);
        DWORD size=static_cast<DWORD>(path.size());
        const bool ok=QueryFullProcessImageNameW(process,PROCESS_NAME_NATIVE,path.data(),&size)!=0;
        CloseHandle(process);
        if(!ok || !size) { if(!ok) incomplete=true; continue; }
        const std::wstring file=lower(std::wstring(path.data(),size));
        if(find(spans,file)>=0) {
            if(live) {
                const auto full=file+L'\0';
                for(const auto &s:spans) if(starts(full,s.low)) { live->insert(s); break; }
            }
            continue;
        }
        if(!acceptable(file,false)) { incomplete=true; continue; }
        const auto single=image(app,file);
        if(spans.size()+extra.size()>=DiscoveryLimit && !extra.count(single)) incomplete=true;
        else { extra.insert(single); if(live) live->insert(single); }
    }
    if(extra.empty()) return false;
    extra.insert(spans.begin(),spans.end());
    spans=reduce(extra);
    return true;
}
// True only when the volume answers and nothing is left under this name. A locked disk, a
// refused permission or any other failure is no proof that an application was removed.
inline bool gone(const std::wstring &low) {
    const std::wstring all=L"\\\\?\\GLOBALROOT";
    const size_t volume=low.find(L'\\',8); // behind "\device\"
    if(volume==std::wstring::npos) return false;
    HANDLE h=CreateFileW((all+low.substr(0,volume+1)).c_str(),0,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,
                         nullptr,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS,nullptr);
    if(h==INVALID_HANDLE_VALUE) return false;
    CloseHandle(h);
    WIN32_FIND_DATAW item;
    const std::wstring pattern=low.back()==L'\0'?low.substr(0,low.size()-1):low+L"*";
    h=FindFirstFileW((all+pattern).c_str(),&item);
    if(h!=INVALID_HANDLE_VALUE) { FindClose(h); return false; }
    const DWORD error=GetLastError();
    return error==ERROR_FILE_NOT_FOUND || error==ERROR_PATH_NOT_FOUND;
}
// A scan can miss a folder: the registry of a user who is signed out is not loaded, a disk
// may still be locked. So a range is given up only when its folder is really gone.
// Many unresolved paths are still kept, beside everything new, but the window says so.
constexpr ULONGLONG UpdateGrace=60000; // milliseconds after a particular path disappears from discovery
inline std::vector<Span> merge(const std::vector<Span> &fresh,const std::vector<Span> &before,bool &limited,ULONGLONG now) {
    limited=false;
    // Both live snapshots are normally identical. Avoid new sets and filesystem probes.
    if(fresh.size()==before.size() && std::equal(fresh.begin(),fresh.end(),before.begin(),
       [](const Span &a,const Span &b) { return a.low==b.low && a.app==b.app; })) return fresh;
    std::set<Span> all(fresh.begin(),fresh.end());
    // Several layers can describe the very same path. Count distinct missing ranges only.
    auto prior=reduce(std::set<Span>(before.begin(),before.end()));
    size_t kept=0;
    for(auto &s:prior) {
        const bool known=std::any_of(fresh.begin(),fresh.end(),[&](const Span &f) { return starts(s.low,f.low); });
        if(known) { s.checkRemovalAt=0; continue; }
        // Installers may remove both a directory and its registration before restoring
        // them. Unrelated writes neither shorten nor extend this path's grace period.
        if(!s.checkRemovalAt) s.checkRemovalAt=now+UpdateGrace;
        if(now>=s.checkRemovalAt && gone(s.low)) continue;
        ++kept;
        all.insert(s);
    }
    limited=kept>64;
    return reduce(all);
}
// Names a range in the status file without showing the path. FNV-1a, also in State.cs.
inline UINT64 stamp(const std::wstring &low) {
    UINT64 h=14695981039346656037ull;
    for(wchar_t c:low) h=(h^c)*1099511628211ull;
    return h;
}

}
