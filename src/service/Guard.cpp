// AI-TUN-Guard background service. One small process, driven by Windows events.
#include "Filters.h"
#include "Tunnel.h"
#include <cstdio>
#include <cstring>
#include <ctime>
#include <memory>
#pragma comment(lib,"Advapi32.lib")

namespace {
constexpr wchar_t Service[]=L"AITunGuard";
constexpr wchar_t Title[]=L"AI-TUN-Guard";
constexpr char Version[]="1.1.0";
SERVICE_STATUS_HANDLE registration=nullptr;
HANDLE wake=nullptr;
volatile LONG stopping=0;
volatile LONG rescan=0; // someone signed in or the computer woke up
constexpr DWORD RefreshStartup=128;

// Only an explicit manual start setting opts out of persistent filters.
bool automatic() {
    DWORD mode=0,size=sizeof mode;
    LONG err=RegGetValueW(HKEY_LOCAL_MACHINE,L"SYSTEM\\CurrentControlSet\\Services\\AITunGuard",
                          L"Start",RRF_RT_REG_DWORD,nullptr,&mode,&size);
    return err!=ERROR_SUCCESS || mode!=SERVICE_DEMAND_START;
}

std::wstring self() {
    std::vector<wchar_t> path(32768);
    DWORD n=GetModuleFileNameW(nullptr,path.data(),static_cast<DWORD>(path.size()));
    if(!n || n>=path.size()) throw filters::Failure("own path",ERROR_BAD_PATHNAME);
    return std::wstring(path.data(),n);
}
std::wstring folder(const std::wstring &file) { return file.substr(0,file.find_last_of(L'\\')+1); }

struct Report {
    std::string state="starting",problem;
    int filters=0,repairs=0,spans[catalog::AppCount]={};
    long long changed=0;
    bool persistent=true;
};
// Readable by everyone, writable only by administrators and the service.
// It never contains paths, addresses or user names.
bool publish(const Report &r,const std::wstring &dir=folder(self())) {
    static std::string last;
    char body[640];
    int n=snprintf(body,sizeof body,
        "{\"version\":\"%s\",\"state\":\"%s\",\"filters\":%d,\"repairs\":%d,"
        "\"apps\":[%d,%d,%d,%d],\"changed\":%lld,\"problem\":\"%s\",\"persistent\":%s}\n",
        Version,r.state.c_str(),r.filters,r.repairs,r.spans[0],r.spans[1],r.spans[2],r.spans[3],
        r.changed,r.problem.c_str(),r.persistent?"true":"false");
    if(n<=0 || n>=static_cast<int>(sizeof body)) return false;
    if(last==body) return true;
    std::wstring file=dir+L"status.json",fresh=file+L".new";
    HANDLE h=CreateFileW(fresh.c_str(),GENERIC_WRITE,0,nullptr,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,nullptr);
    if(h==INVALID_HANDLE_VALUE) return false;
    DWORD written=0;
    bool ok=WriteFile(h,body,static_cast<DWORD>(n),&written,nullptr) && written==static_cast<DWORD>(n);
    CloseHandle(h);
    if(!ok || !MoveFileExW(fresh.c_str(),file.c_str(),MOVEFILE_REPLACE_EXISTING)) return false;
    last=body;
    return true;
}

class Worker {
    std::unique_ptr<filters::Engine> engine;
    std::vector<catalog::Span> spans;
    UINT64 current=0;
    ULONGLONG scanned=0;
    bool settled=false;
    HANDLE changes=nullptr;
    Report report;

    static void CALLBACK removed(void*,const FWPM_FILTER_CHANGE0*) { SetEvent(wake); }
    void connect() {
        engine.reset(new filters::Engine);
        // Wake immediately when someone deletes one of our filters.
        FWPM_FILTER_SUBSCRIPTION0 want={};
        want.flags=FWPM_SUBSCRIPTION_FLAG_NOTIFY_ON_DELETE;
        FwpmFilterSubscribeChanges0(engine->raw(),&want,removed,nullptr,&changes);
    }
public:
    // One idempotent pass. Rules that are already right stay, so open connections survive.
    void pass() {
        try {
            if(!engine) connect();
            bool rescanned=false;
            // The timer wakes us every minute, so a new account or custom folder waits no longer than that.
            if(InterlockedExchange(&rescan,0) || spans.empty() || GetTickCount64()-scanned>=55000) {
                auto fresh=catalog::discover();
                if(fresh.empty()) throw filters::Failure("empty catalog",ERROR_NOT_FOUND);
                rescanned=fresh.size()!=spans.size() || !std::equal(fresh.begin(),fresh.end(),spans.begin(),
                    [](const catalog::Span &a,const catalog::Span &b) { return a.low==b.low; });
                spans=fresh;
                scanned=GetTickCount64();
                for(int &n:report.spans) n=0;
                for(const auto &s:spans) ++report.spans[s.app];
            }
            const UINT64 luid=tunnel::find();
            const bool keep=automatic();
            const auto change=engine->apply(spans,luid,keep);
            // Anything we had to restore after a settled pass was changed by someone else.
            if(settled && !rescanned && luid==current && report.persistent==keep && change.added) ++report.repairs;
            report.persistent=keep;
            current=luid;
            settled=true;
            report.filters=change.total;
            std::string state=luid?"protected":"waiting";
            if(state!=report.state) { report.state=state; report.changed=static_cast<long long>(time(nullptr)); }
            report.problem.clear();
        } catch(const filters::Failure &e) {
            // Persistent filters stay as they are. Start over with a new connection.
            settled=false;
            engine.reset();
            changes=nullptr;
            report.state="error";
            report.problem=std::string(e.what())+" "+std::to_string(e.code);
        }
        publish(report);
    }
    bool healthy() const { return report.problem.empty(); }
    // A report must never outlive the process it describes.
    void mark(const char *state) { report.state=state; report.changed=static_cast<long long>(time(nullptr)); publish(report); }
};

void report(DWORD state,DWORD error=NO_ERROR) {
    SERVICE_STATUS s={};
    s.dwServiceType=SERVICE_WIN32_OWN_PROCESS;
    s.dwCurrentState=state;
    s.dwWin32ExitCode=error;
    if(state==SERVICE_RUNNING) s.dwControlsAccepted=SERVICE_ACCEPT_STOP|SERVICE_ACCEPT_SHUTDOWN|
        SERVICE_ACCEPT_POWEREVENT|SERVICE_ACCEPT_SESSIONCHANGE;
    if(state==SERVICE_START_PENDING || state==SERVICE_STOP_PENDING) { s.dwCheckPoint=1; s.dwWaitHint=30000; }
    SetServiceStatus(registration,&s);
}
DWORD WINAPI control(DWORD code,DWORD,void*,void*) {
    if(code==SERVICE_CONTROL_STOP || code==SERVICE_CONTROL_SHUTDOWN) InterlockedExchange(&stopping,1);
    else if(code==SERVICE_CONTROL_INTERROGATE) return NO_ERROR;
    else if(code==SERVICE_CONTROL_POWEREVENT || code==SERVICE_CONTROL_SESSIONCHANGE) InterlockedExchange(&rescan,1);
    else if(code!=RefreshStartup) return ERROR_CALL_NOT_IMPLEMENTED;
    SetEvent(wake);
    return NO_ERROR;
}
void WINAPI networkChanged(void*,MIB_IPINTERFACE_ROW*,MIB_NOTIFICATION_TYPE) { SetEvent(wake); }

void WINAPI run(DWORD,LPWSTR*) {
    wake=CreateEventW(nullptr,FALSE,FALSE,nullptr);
    registration=RegisterServiceCtrlHandlerExW(Service,control,nullptr);
    if(!wake || !registration) return;
    report(SERVICE_START_PENDING);
    HANDLE network=nullptr;
    NotifyIpInterfaceChange(AF_UNSPEC,networkChanged,nullptr,FALSE,&network);
    {
        Worker worker;
        worker.mark("starting");
        worker.pass();
        report(SERVICE_RUNNING);
        SetProcessWorkingSetSize(GetCurrentProcess(),static_cast<SIZE_T>(-1),static_cast<SIZE_T>(-1));
        while(!stopping) {
            DWORD reason=WaitForSingleObject(wake,worker.healthy()?60000:3000);
            if(stopping) break;
            if(reason==WAIT_OBJECT_0) Sleep(150); // adapters and rules change in bursts
            worker.pass();
        }
        report(SERVICE_STOP_PENDING);
        // Stopping is not a request for direct access. The filters remain.
        worker.mark("stopped");
    }
    if(network) CancelMibChangeNotify2(network);
    report(SERVICE_STOPPED);
}

struct Handle {
    SC_HANDLE h;
    explicit Handle(SC_HANDLE v):h(v) {}
    ~Handle() { if(h) CloseServiceHandle(h); }
    operator SC_HANDLE() const { return h; }
};
void last(bool ok,const char *what) { if(!ok) throw filters::Failure(what,GetLastError()); }
constexpr wchar_t Windows[]=L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion";
// Not from the environment: a user can change that before an elevated start.
std::wstring setting(const std::wstring &key,const wchar_t *name) {
    wchar_t value[MAX_PATH]={};
    DWORD size=sizeof value;
    filters::require(static_cast<DWORD>(RegGetValueW(HKEY_LOCAL_MACHINE,key.c_str(),name,RRF_RT_REG_SZ|RRF_SUBKEY_WOW6464KEY,
                                                     nullptr,value,&size)),"system folder");
    return value;
}
std::wstring target() { return setting(Windows,L"ProgramFilesDir")+L"\\AITunGuard\\"; }

void halt(SC_HANDLE service) {
    SERVICE_STATUS s={};
    // A service that is still starting refuses the request, so keep asking.
    for(int i=0;i<250;++i) {
        last(QueryServiceStatus(service,&s)!=0,"query service");
        if(s.dwCurrentState==SERVICE_STOPPED) return;
        if(s.dwCurrentState!=SERVICE_STOP_PENDING) ControlService(service,SERVICE_CONTROL_STOP,&s);
        Sleep(100);
    }
    throw filters::Failure("stop service",ERROR_SERVICE_REQUEST_TIMEOUT);
}
std::string readReport(const std::wstring &dir) {
    char body[640]={};
    DWORD size=0;
    HANDLE h=CreateFileW((dir+L"status.json").c_str(),GENERIC_READ,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,
                         nullptr,OPEN_EXISTING,0,nullptr);
    if(h==INVALID_HANDLE_VALUE) return {};
    if(!ReadFile(h,body,sizeof body-1,&size,nullptr)) size=0;
    CloseHandle(h);
    return std::string(body,size);
}
bool ready(SC_HANDLE service,const std::wstring &dir,const char *expected="") {
    for(int i=0;i<200;++i) {
        const auto body=readReport(dir);
        SERVICE_STATUS s={};
        if(!QueryServiceStatus(service,&s) || s.dwCurrentState==SERVICE_STOPPED) return false;
        if(s.dwCurrentState==SERVICE_RUNNING && body.find(expected)!=std::string::npos &&
           (body.find("\"state\":\"protected\"")!=std::string::npos ||
            body.find("\"state\":\"waiting\"")!=std::string::npos)) return true;
        Sleep(100);
    }
    return false;
}
// Running is not enough. The new program must report a completed first pass.
bool begin(SC_HANDLE service,const std::wstring &dir) {
    DeleteFileW((dir+L"status.json").c_str());
    if(!StartServiceW(service,0,nullptr) && GetLastError()!=ERROR_SERVICE_ALREADY_RUNNING) return false;
    return ready(service,dir);
}
void configure(SC_HANDLE service,const std::wstring &command,bool startAtBoot) {
    const DWORD mode=startAtBoot?SERVICE_AUTO_START:SERVICE_DEMAND_START;
    last(ChangeServiceConfigW(service,SERVICE_WIN32_OWN_PROCESS,mode,SERVICE_ERROR_NORMAL,command.c_str(),
                              nullptr,nullptr,L"BFE\0nsi\0",L"LocalSystem",nullptr,nullptr)!=0,"update service");
    wchar_t about[]=L"Keeps selected AI applications offline unless they use the adapter of the local proxy core.";
    SERVICE_DESCRIPTIONW description={about};
    ChangeServiceConfig2W(service,SERVICE_CONFIG_DESCRIPTION,&description);
    SC_ACTION restart[3]={{SC_ACTION_RESTART,1000},{SC_ACTION_RESTART,3000},{SC_ACTION_RESTART,10000}};
    SERVICE_FAILURE_ACTIONSW recovery={};
    recovery.dwResetPeriod=3600;
    recovery.cActions=3;
    recovery.lpsaActions=restart;
    last(ChangeServiceConfig2W(service,SERVICE_CONFIG_FAILURE_ACTIONS,&recovery)!=0,"recovery actions");
    SERVICE_FAILURE_ACTIONS_FLAG always={TRUE};
    ChangeServiceConfig2W(service,SERVICE_CONFIG_FAILURE_ACTIONS_FLAG,&always);
}
// A program in use cannot be deleted, only moved. Deleting the original name after
// the next restart would also destroy a copy that was reinstalled in between.
void discard(const std::wstring &file) {
    if(DeleteFileW(file.c_str()) || GetLastError()==ERROR_FILE_NOT_FOUND) return;
    wchar_t root[MAX_PATH]={},away[MAX_PATH]={};
    GetSystemWindowsDirectoryW(root,MAX_PATH);
    if(!GetTempFileNameW((std::wstring(root)+L"\\Temp").c_str(),L"atg",0,away)) return;
    if(MoveFileExW(file.c_str(),away,MOVEFILE_REPLACE_EXISTING)) MoveFileExW(away,nullptr,MOVEFILE_DELAY_UNTIL_REBOOT);
}
void clear(const std::wstring &dir) {
    WIN32_FIND_DATAW item;
    HANDLE search=FindFirstFileW((dir+L"*").c_str(),&item);
    if(search==INVALID_HANDLE_VALUE) return;
    do {
        const std::wstring name=item.cFileName;
        if(name==L"." || name==L"..") continue;
        const bool link=(item.dwFileAttributes&FILE_ATTRIBUTE_REPARSE_POINT)!=0;
        if(!(item.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY)) discard(dir+name);
        else if(link) RemoveDirectoryW((dir+name).c_str());
        else clear(dir+name+L"\\");
    } while(FindNextFileW(search,&item));
    FindClose(search);
    RemoveDirectoryW(dir.c_str());
}
// Works offline and with a missing or broken service.
void uninstall() {
    Handle manager(OpenSCManagerW(nullptr,nullptr,SC_MANAGER_ALL_ACCESS));
    last(manager.h!=nullptr,"service manager");
    Handle service(OpenServiceW(manager,Service,SERVICE_ALL_ACCESS));
    if(service.h) { halt(service); last(DeleteService(service)!=0,"delete service"); }
    filters::Engine().remove();
    RegDeleteKeyExW(HKEY_LOCAL_MACHINE,(std::wstring(Windows)+L"\\Uninstall\\AITunGuard").c_str(),KEY_WOW64_64KEY,0);
    DeleteFileW((setting(std::wstring(Windows)+L"\\Explorer\\Shell Folders",L"Common Programs")+L"\\AI-TUN-Guard.lnk").c_str());
    clear(target());
}

void paused(const std::wstring &dir) {
    Report r;
    r.state="paused";
    r.persistent=false;
    r.changed=static_cast<long long>(time(nullptr));
    if(!publish(r,dir)) throw filters::Failure("write pause status",ERROR_WRITE_FAULT);
}
void startup(SC_HANDLE service,bool enable) {
    last(ChangeServiceConfigW(service,SERVICE_NO_CHANGE,enable?SERVICE_AUTO_START:SERVICE_DEMAND_START,
                              SERVICE_NO_CHANGE,nullptr,nullptr,nullptr,nullptr,nullptr,nullptr,nullptr)!=0,"startup");
}
// Explicit administrator actions. Closing the window, terminating a process
// and SCM stop never remove the filters.
void manage(const std::wstring &command) {
    const auto dir=target();
    Handle manager(OpenSCManagerW(nullptr,nullptr,SC_MANAGER_CONNECT));
    last(manager.h!=nullptr,"service manager");
    Handle service(OpenServiceW(manager,Service,SERVICE_ALL_ACCESS));
    last(service.h!=nullptr,"open service");
    SERVICE_STATUS s={};
    last(QueryServiceStatus(service,&s)!=0,"query service");
    const bool running=s.dwCurrentState==SERVICE_RUNNING;
    if(!running && s.dwCurrentState!=SERVICE_STOPPED)
        throw filters::Failure("service is changing state",ERROR_SERVICE_CANNOT_ACCEPT_CTRL);
    if(command==L"pause") {
        halt(service);
        try {
            filters::Engine().remove();
            paused(dir);
        } catch(const filters::Failure&) {
            if(running) begin(service,dir);
            throw;
        }
    } else if(command==L"resume") {
        if(!running && !begin(service,dir)) throw filters::Failure("resume",ERROR_SERVICE_NOT_ACTIVE);
    } else {
        const bool enable=command==L"auto-on",previous=automatic();
        startup(service,enable);
        if(!running) return;
        // The running worker swaps rule lifetimes in one transaction, without
        // stopping the service or releasing the fence, even for an instant.
        if(!ControlService(service,RefreshStartup,&s) ||
           !ready(service,dir,enable?"\"persistent\":true":"\"persistent\":false")) {
            startup(service,previous);
            ControlService(service,RefreshStartup,&s);
            throw filters::Failure("startup policy not confirmed",ERROR_SERVICE_REQUEST_TIMEOUT);
        }
    }
}

// Also the upgrade and repair path. The filters stay active while files are replaced.
// A version that cannot protect is withdrawn: the previous one returns, or nothing stays.
void install(bool repair) {
    const std::wstring dir=target(),exe=dir+L"AITunGuard.exe",previous=exe+L".previous",source=self();
    wchar_t build[16]={};
    DWORD size=sizeof build;
    if(RegGetValueW(HKEY_LOCAL_MACHINE,L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion",L"CurrentBuildNumber",
                    RRF_RT_REG_SZ,nullptr,build,&size) || _wtoi(build)<26100)
        throw filters::Failure("Windows 11 24H2 or later is required",ERROR_OLD_WIN_VERSION);
    Handle manager(OpenSCManagerW(nullptr,nullptr,SC_MANAGER_ALL_ACCESS));
    last(manager.h!=nullptr,"service manager");
    if(!CreateDirectoryW(dir.c_str(),nullptr) && GetLastError()!=ERROR_ALREADY_EXISTS) last(false,"create folder");
    DWORD attributes=GetFileAttributesW(dir.c_str());
    if(attributes==INVALID_FILE_ATTRIBUTES || (attributes&FILE_ATTRIBUTE_REPARSE_POINT))
        throw filters::Failure("folder is redirected",ERROR_INVALID_DATA);
    Handle service(OpenServiceW(manager,Service,SERVICE_ALL_ACCESS));
    const bool fresh=!service.h;
    if(fresh && GetLastError()!=ERROR_SERVICE_DOES_NOT_EXIST) last(false,"open existing service");
    const bool startAtBoot=fresh || automatic();
    SERVICE_STATUS before={};
    if(!fresh) last(QueryServiceStatus(service,&before)!=0,"query before upgrade");
    const bool stayPaused=!fresh && !repair && before.dwCurrentState==SERVICE_STOPPED &&
        readReport(dir).find("\"state\":\"paused\"")!=std::string::npos;
    bool replaced=false;
    try {
        if(!fresh) halt(service);
        if(_wcsicmp(source.c_str(),exe.c_str())) {
            last(CopyFileW(source.c_str(),(exe+L".new").c_str(),FALSE)!=0,"copy program");
            replaced=MoveFileExW(exe.c_str(),previous.c_str(),MOVEFILE_REPLACE_EXISTING)!=0;
            last(MoveFileExW((exe+L".new").c_str(),exe.c_str(),MOVEFILE_REPLACE_EXISTING|MOVEFILE_WRITE_THROUGH)!=0,"replace program");
        }
        const std::wstring command=L"\""+exe+L"\"";
        if(fresh) {
            // Starts before anyone signs in, right after the filtering engine it needs.
            service.h=CreateServiceW(manager,Service,Title,SERVICE_ALL_ACCESS,SERVICE_WIN32_OWN_PROCESS,
                SERVICE_AUTO_START,SERVICE_ERROR_NORMAL,command.c_str(),nullptr,nullptr,L"BFE\0nsi\0",nullptr,nullptr);
            last(service.h!=nullptr,"create service");
        }
        configure(service,command,startAtBoot);
        if(stayPaused) paused(dir);
        else if(!begin(service,dir)) throw filters::Failure("new version did not become ready",ERROR_SERVICE_NOT_ACTIVE);
    } catch(const filters::Failure&) {
        if(replaced) {
            halt(service);
            MoveFileExW(previous.c_str(),exe.c_str(),MOVEFILE_REPLACE_EXISTING|MOVEFILE_WRITE_THROUGH);
        }
        if(!fresh) { if(!stayPaused) begin(service,dir); }
        else { if(service.h) CloseServiceHandle(service.h); service.h=nullptr; uninstall(); }
        throw;
    }
    discard(previous);
}
// Read only. Counts per application, and whether one given program is covered.
int plan(int programs,wchar_t **program) {
    auto spans=catalog::discover();
    int count[catalog::AppCount]={};
    for(const auto &s:spans) ++count[s.app];
    for(int i=0;i<catalog::AppCount;++i) printf("%ls: %d ranges\n",catalog::Names[i],count[i]);
    printf("Proxy adapter: %s\n",tunnel::find()?"present":"absent");
    int missing=0;
    for(int i=0;i<programs;++i) if(catalog::find(spans,catalog::resolve(program[i]))<0) {
        printf("NOT COVERED: %ls\n",program[i]);
        ++missing;
    }
    return missing?1:0;
}
}

int wmain(int argc,wchar_t **argv) {
    if(argc<2) {
        SERVICE_TABLE_ENTRYW table[]={{const_cast<wchar_t*>(Service),run},{nullptr,nullptr}};
        return StartServiceCtrlDispatcherW(table)?0:1;
    }
    const std::wstring command=argv[1];
    try {
        if(command==L"plan") return plan(argc-2,argv+2);
        // Serialize administrative operations from different windows. The
        // handle is closed by the OS on process exit, including a crash.
        HANDLE lock=CreateMutexW(nullptr,TRUE,L"Global\\AITunGuard-Maintenance");
        if(!lock || GetLastError()==ERROR_ALREADY_EXISTS) throw filters::Failure("maintenance busy",ERROR_BUSY);
        if(command==L"install" || command==L"repair") { install(command==L"repair"); puts("Installed."); return 0; }
        if(command==L"pause" || command==L"resume" || command==L"auto-on" || command==L"auto-off") {
            manage(command);
            return 0;
        }
        if(command==L"uninstall") { uninstall(); puts("Removed. Applications can connect directly again."); return 0; }
    } catch(const filters::Failure &e) {
        fprintf(stderr,"Failed: %s (%lu)\n",e.what(),e.code);
        return 1;
    }
    puts("Usage: AITunGuard.exe install | repair | pause | resume | auto-on | auto-off | uninstall | plan [program ...]");
    return 2;
}
