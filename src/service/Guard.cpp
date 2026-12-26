// AI-TUN-Guard background service. One small process, driven by Windows events.
#include "Filters.h"
#include "Entry.h"
#include <cstdio>
#include <ctime>
#include <memory>

namespace {
constexpr wchar_t Service[]=L"AITunGuard";
constexpr wchar_t Title[]=L"AI-TUN-Guard";
constexpr char Version[]="0.2.0";
SERVICE_STATUS_HANDLE registration=nullptr;
HANDLE wake=nullptr;
volatile LONG stopping=0;

std::wstring self() {
    std::vector<wchar_t> path(32768);
    DWORD n=GetModuleFileNameW(nullptr,path.data(),static_cast<DWORD>(path.size()));
    if(!n || n>=path.size()) throw filters::Failure("own path",ERROR_BAD_PATHNAME);
    return std::wstring(path.data(),n);
}
std::wstring folder(const std::wstring &file) { return file.substr(0,file.find_last_of(L'\\')+1); }
std::wstring system(const wchar_t *file) {
    wchar_t dir[MAX_PATH]={};
    GetSystemDirectoryW(dir,MAX_PATH);
    return std::wstring(dir)+L"\\"+file;
}
DWORD execute(const std::wstring &file,const std::wstring &arguments) {
    std::wstring line=L"\""+file+L"\" "+arguments;
    STARTUPINFOW start={sizeof start};
    PROCESS_INFORMATION child={};
    if(!CreateProcessW(file.c_str(),&line[0],nullptr,nullptr,FALSE,CREATE_NO_WINDOW,nullptr,nullptr,&start,&child))
        return GetLastError();
    DWORD code=ERROR_TIMEOUT;
    if(WaitForSingleObject(child.hProcess,15000)==WAIT_OBJECT_0) GetExitCodeProcess(child.hProcess,&code);
    CloseHandle(child.hThread);
    CloseHandle(child.hProcess);
    return code;
}
// Windows accepts connection policies but ignores them unless this option is on.
// "active" keeps the change out of the stored configuration: a reboot clears it.
void routePolicies(bool on) {
    for(const wchar_t *family:{L"ipv4",L"ipv6"}) {
        DWORD code=execute(system(L"netsh.exe"),std::wstring(L"interface ")+family+
            L" set global routepolicies="+(on?L"enabled":L"disabled")+L" store=active");
        if(on) filters::require(code,"route policies");
    }
}

struct Report {
    std::string state="starting",problem;
    int filters=0,repairs=0,spans[catalog::AppCount]={};
    size_t ports=0;
    long long changed=0;
};
// Readable by everyone, writable only by administrators and the service.
// It never contains paths, addresses or user names.
void publish(const Report &r) {
    static std::string last;
    char body[640];
    int n=snprintf(body,sizeof body,
        "{\"version\":\"%s\",\"state\":\"%s\",\"filters\":%d,\"repairs\":%d,\"proxyPorts\":%zu,"
        "\"apps\":[%d,%d,%d,%d],\"changed\":%lld,\"problem\":\"%s\"}\n",
        Version,r.state.c_str(),r.filters,r.repairs,r.ports,r.spans[0],r.spans[1],r.spans[2],r.spans[3],
        r.changed,r.problem.c_str());
    if(n<=0 || n>=static_cast<int>(sizeof body) || last==body) return;
    std::wstring file=folder(self())+L"status.json",fresh=file+L".new";
    HANDLE h=CreateFileW(fresh.c_str(),GENERIC_WRITE,0,nullptr,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,nullptr);
    if(h==INVALID_HANDLE_VALUE) return;
    DWORD written=0;
    bool ok=WriteFile(h,body,static_cast<DWORD>(n),&written,nullptr) && written==static_cast<DWORD>(n);
    CloseHandle(h);
    if(ok && MoveFileExW(fresh.c_str(),file.c_str(),MOVEFILE_REPLACE_EXISTING)) last=body;
}

class Worker {
    std::unique_ptr<filters::Engine> engine;
    filters::Steering steering;
    std::vector<catalog::Span> spans;
    std::set<UINT16> known;
    UINT64 steered=0;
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
    // One idempotent pass. Closing down always happens before opening up.
    void pass() {
        try {
            if(!engine) connect();
            bool rescanned=false;
            if(spans.empty() || GetTickCount64()-scanned>=300000) {
                auto fresh=catalog::discover();
                if(fresh.empty()) throw filters::Failure("empty catalog",ERROR_NOT_FOUND);
                rescanned=fresh.size()!=spans.size() || !std::equal(fresh.begin(),fresh.end(),spans.begin(),
                    [](const catalog::Span &a,const catalog::Span &b) { return a.low==b.low; });
                spans=fresh;
                scanned=GetTickCount64();
                for(int &n:report.spans) n=0;
                for(const auto &s:spans) ++report.spans[s.app];
            }
            const UINT64 luid=entry::find();
            const auto ports=entry::proxyPorts();
            if(luid!=steered || rescanned) {
                steering.stop();
                steered=0;
                settled=false;
            }
            auto change=engine->apply(spans,steered,ports);
            if(luid) filters::require(entry::isolate(luid),"isolate entry");
            if(luid && !steered) {
                routePolicies(true);
                steering.start(spans,luid);
                auto opened=engine->apply(spans,luid,ports);
                steered=luid;
                change.total=opened.total;
            }
            // Anything we had to restore after a settled pass was changed by someone else.
            if(settled && ports==known && change.added) ++report.repairs;
            known=ports;
            settled=true;
            report.filters=change.total;
            report.ports=ports.size();
            std::string state=steered?"protected":"waiting";
            if(state!=report.state) { report.state=state; report.changed=static_cast<long long>(time(nullptr)); }
            report.problem.clear();
        } catch(const filters::Failure &e) {
            // Persistent filters stay as they are. Withdraw the route, then start over.
            steering.stop();
            steered=0;
            settled=false;
            engine.reset();
            changes=nullptr;
            report.state="error";
            report.problem=std::string(e.what())+" "+std::to_string(e.code);
        }
        publish(report);
    }
    bool healthy() const { return report.problem.empty(); }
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
    else if(code!=SERVICE_CONTROL_POWEREVENT && code!=SERVICE_CONTROL_SESSIONCHANGE) return ERROR_CALL_NOT_IMPLEMENTED;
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
std::wstring target() {
    wchar_t dir[MAX_PATH]={};
    if(!GetEnvironmentVariableW(L"ProgramW6432",dir,MAX_PATH)) throw filters::Failure("Program Files",GetLastError());
    return std::wstring(dir)+L"\\AITunGuard\\";
}
void halt(SC_HANDLE service) {
    SERVICE_STATUS s={};
    ControlService(service,SERVICE_CONTROL_STOP,&s);
    for(int i=0;i<100 && QueryServiceStatus(service,&s) && s.dwCurrentState!=SERVICE_STOPPED;++i) Sleep(100);
    if(s.dwCurrentState!=SERVICE_STOPPED) throw filters::Failure("stop service",ERROR_SERVICE_REQUEST_TIMEOUT);
}
void last(bool ok,const char *what) { if(!ok) throw filters::Failure(what,GetLastError()); }

// Also the upgrade and repair path. The filters stay active while files are replaced.
void install() {
    const std::wstring dir=target(),exe=dir+L"AITunGuard.exe",source=self();
    Handle manager(OpenSCManagerW(nullptr,nullptr,SC_MANAGER_ALL_ACCESS));
    last(manager.h!=nullptr,"service manager");
    if(!CreateDirectoryW(dir.c_str(),nullptr) && GetLastError()!=ERROR_ALREADY_EXISTS) last(false,"create folder");
    DWORD attributes=GetFileAttributesW(dir.c_str());
    if(attributes==INVALID_FILE_ATTRIBUTES || (attributes&FILE_ATTRIBUTE_REPARSE_POINT))
        throw filters::Failure("folder is redirected",ERROR_INVALID_DATA);
    Handle service(OpenServiceW(manager,Service,SERVICE_ALL_ACCESS));
    if(service.h) halt(service);
    if(_wcsicmp(source.c_str(),exe.c_str())) {
        const std::wstring fresh=exe+L".new",previous=exe+L".previous";
        last(CopyFileW(source.c_str(),fresh.c_str(),FALSE)!=0,"copy program");
        bool upgrade=MoveFileExW(exe.c_str(),previous.c_str(),MOVEFILE_REPLACE_EXISTING)!=0;
        if(!MoveFileExW(fresh.c_str(),exe.c_str(),MOVEFILE_REPLACE_EXISTING|MOVEFILE_WRITE_THROUGH)) {
            DWORD code=GetLastError();
            if(upgrade) MoveFileExW(previous.c_str(),exe.c_str(),MOVEFILE_REPLACE_EXISTING);
            throw filters::Failure("replace program",code);
        }
    }
    const std::wstring command=L"\""+exe+L"\"";
    if(!service.h) {
        // Starts before anyone signs in, right after the filtering engine it needs.
        service.h=CreateServiceW(manager,Service,Title,SERVICE_ALL_ACCESS,SERVICE_WIN32_OWN_PROCESS,
            SERVICE_AUTO_START,SERVICE_ERROR_NORMAL,command.c_str(),nullptr,nullptr,L"BFE\0nsi\0",nullptr,nullptr);
        last(service.h!=nullptr,"create service");
    } else last(ChangeServiceConfigW(service,SERVICE_NO_CHANGE,SERVICE_AUTO_START,SERVICE_NO_CHANGE,command.c_str(),
                                     nullptr,nullptr,nullptr,nullptr,nullptr,nullptr)!=0,"update service");
    wchar_t about[]=L"Keeps selected AI applications offline unless they use the dedicated proxy entry.";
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
    last(StartServiceW(service,0,nullptr)!=0,"start service");
}
// Works offline and with a missing or broken service.
void uninstall() {
    Handle manager(OpenSCManagerW(nullptr,nullptr,SC_MANAGER_ALL_ACCESS));
    last(manager.h!=nullptr,"service manager");
    Handle service(OpenServiceW(manager,Service,SERVICE_ALL_ACCESS));
    if(service.h) { halt(service); last(DeleteService(service)!=0,"delete service"); }
    filters::Engine().remove();
    routePolicies(false);
    const std::wstring dir=target();
    for(const wchar_t *file:{L"status.json",L"status.json.new",L"AITunGuard.exe.previous",L"AITunGuard.exe.new",
                             L"AITunGuard.exe"})
        if(!DeleteFileW((dir+file).c_str()) && GetLastError()==ERROR_ACCESS_DENIED)
            MoveFileExW((dir+file).c_str(),nullptr,MOVEFILE_DELAY_UNTIL_REBOOT);
    if(!RemoveDirectoryW(dir.c_str())) MoveFileExW(dir.c_str(),nullptr,MOVEFILE_DELAY_UNTIL_REBOOT);
}
// Read only. Counts per application, and whether one given program is covered.
int plan(const wchar_t *program) {
    auto spans=catalog::discover();
    int count[catalog::AppCount]={};
    for(const auto &s:spans) ++count[s.app];
    for(int i=0;i<catalog::AppCount;++i) printf("%ls: %d ranges\n",catalog::Names[i],count[i]);
    printf("Dedicated entry: %s, proxy ports: %zu\n",entry::find()?"present":"absent",entry::proxyPorts().size());
    if(!program) return 0;
    int app=catalog::find(spans,catalog::resolve(program));
    printf("%s\n",app<0?"NOT COVERED":"COVERED");
    return app<0?1:0;
}
}

int wmain(int argc,wchar_t **argv) {
    if(argc<2) {
        SERVICE_TABLE_ENTRYW table[]={{const_cast<wchar_t*>(Service),run},{nullptr,nullptr}};
        return StartServiceCtrlDispatcherW(table)?0:1;
    }
    const std::wstring command=argv[1];
    try {
        if(command==L"plan") return plan(argc>2?argv[2]:nullptr);
        if(command==L"install" || command==L"repair") { install(); puts("Installed. Protection is active."); return 0; }
        if(command==L"uninstall") { uninstall(); puts("Removed. Applications can connect directly again."); return 0; }
    } catch(const filters::Failure &e) {
        fprintf(stderr,"Failed: %s (%lu)\n",e.what(),e.code);
        return 1;
    }
    puts("Usage: AITunGuard.exe install | repair | uninstall | plan [program]");
    return 2;
}
