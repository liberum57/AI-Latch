// Windows service host. The only shipping binding in this tree is a disposable
// lab target. Never import executable names or policy from an untrusted caller.
#ifndef GUARD_LAB
#error A reviewed deployment binding is required
#endif
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <initguid.h>
#include <fwpmu.h>
#include <vector>
#include <string>
#include <stdexcept>
#include <cstring>
#pragma comment(lib,"Fwpuclnt.lib")
#pragma comment(lib,"Iphlpapi.lib")
#pragma comment(lib,"Advapi32.lib")
#pragma comment(lib,"Ws2_32.lib")

namespace {
wchar_t name[]=L"GuardIsolatedSvc";
constexpr UINT16 port=38654;
HANDLE stopEvent=nullptr;
SERVICE_STATUS_HANDLE registration=nullptr;
std::wstring home;
void require(DWORD status) { if(status!=ERROR_SUCCESS) throw std::runtime_error("Windows API failure"); }
GUID key(unsigned char slot) {
    return GUID{0xfe4172e9,0x96af,0x40f1,{0xae,0x9c,0x66,0x74,0xaa,0x14,0x81,slot}};
}

DWORD listener() {
    DWORD length=0;
    if(GetExtendedTcpTable(nullptr,&length,FALSE,AF_INET,TCP_TABLE_OWNER_PID_LISTENER,0)!=ERROR_INSUFFICIENT_BUFFER)
        return 0;
    std::vector<BYTE> rows(length);
    if(GetExtendedTcpTable(rows.data(),&length,FALSE,AF_INET,TCP_TABLE_OWNER_PID_LISTENER,0)) return 0;
    const auto table=reinterpret_cast<const MIB_TCPTABLE_OWNER_PID*>(rows.data());
    DWORD pid=0;
    for(DWORD i=0;i<table->dwNumEntries;++i) {
        const auto &row=table->table[i];
        if(ntohs(static_cast<u_short>(row.dwLocalPort))!=port) continue;
        if(row.dwLocalAddr!=htonl(0x7f000001) || pid) return 0;
        pid=row.dwOwningPid;
    }
    if(!pid) return 0;
    HANDLE process=OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION|SYNCHRONIZE,FALSE,pid);
    if(!process) return 0;
    wchar_t file[MAX_PATH]={};
    DWORD size=MAX_PATH;
    bool matches=QueryFullProcessImageNameW(process,0,file,&size) &&
        !_wcsicmp(file,(home+L"GuardLabProxy.exe").c_str()) && WaitForSingleObject(process,0)==WAIT_TIMEOUT;
    CloseHandle(process);
    return matches ? pid : 0;
}

// All four restrictive filters remain installed even when the extra hold is off.
// A transaction installs missing filters before removing any hold.
struct Policy {
    HANDLE engine=nullptr;
    FWP_BYTE_BLOB *app=nullptr;
    FWP_BYTE_BLOB *proxy=nullptr;
    ~Policy() {
        if(engine) FwpmEngineClose0(engine);
        if(proxy) FwpmFreeMemory0(reinterpret_cast<void**>(&proxy));
        if(app) FwpmFreeMemory0(reinterpret_cast<void**>(&app));
    }
    void open() {
        require(FwpmGetAppIdFromFileName0((home+L"GuardTestClient.exe").c_str(),&app));
        require(FwpmGetAppIdFromFileName0((home+L"GuardLabProxy.exe").c_str(),&proxy));
        FWPM_SESSION0 options={};
        options.txnWaitTimeoutInMSec=2000;
        require(FwpmEngineOpen0(nullptr,RPC_C_AUTHN_WINNT,nullptr,&options,&engine));
    }
    static bool same(const FWPM_FILTER0 &a,const FWPM_FILTER0 &b) {
        if(a.layerKey!=b.layerKey || a.subLayerKey!=b.subLayerKey ||
           a.action.type!=FWP_ACTION_BLOCK || !(a.flags&FWPM_FILTER_FLAG_PERSISTENT) ||
           (a.flags&FWPM_FILTER_FLAG_DISABLED) || a.numFilterConditions!=b.numFilterConditions) return false;
        for(UINT32 i=0;i<a.numFilterConditions;++i) {
            auto &x=a.filterCondition[i]; auto &y=b.filterCondition[i];
            auto &v=x.conditionValue; auto &w=y.conditionValue;
            if(x.fieldKey!=y.fieldKey || x.matchType!=y.matchType || v.type!=w.type) return false;
            switch(v.type) {
                case FWP_BYTE_BLOB_TYPE:
                    if(!v.byteBlob || v.byteBlob->size!=w.byteBlob->size ||
                       memcmp(v.byteBlob->data,w.byteBlob->data,v.byteBlob->size)) return false;
                    break;
                case FWP_UINT32: if(v.uint32!=w.uint32) return false; break;
                case FWP_UINT16: if(v.uint16!=w.uint16) return false; break;
                case FWP_UINT8: if(v.uint8!=w.uint8) return false; break;
                default: return false;
            }
        }
        return true;
    }
    bool sync(bool hold,bool apply,bool remove=false) {
        bool changed=false;
        if(apply) require(FwpmTransactionBegin0(engine,0));
        for(unsigned char slot=0;slot<7;++slot) {
            FWPM_FILTER_CONDITION0 c[2]={};
            c[0].fieldKey=FWPM_CONDITION_ALE_APP_ID;
            c[0].matchType=FWP_MATCH_EQUAL;
            c[0].conditionValue.type=FWP_BYTE_BLOB_TYPE;
            c[0].conditionValue.byteBlob=app;
            c[1].matchType=FWP_MATCH_NOT_EQUAL;
            if(slot==1) {
                c[1].fieldKey=FWPM_CONDITION_IP_REMOTE_ADDRESS;
                c[1].conditionValue.type=FWP_UINT32;
                c[1].conditionValue.uint32=0x7f000001;
            } else if(slot==2) {
                c[1].fieldKey=FWPM_CONDITION_IP_REMOTE_PORT;
                c[1].conditionValue.type=FWP_UINT16;
                c[1].conditionValue.uint16=port;
            } else if(slot==3) {
                c[1].fieldKey=FWPM_CONDITION_IP_PROTOCOL;
                c[1].conditionValue.type=FWP_UINT8;
                c[1].conditionValue.uint8=IPPROTO_TCP;
            }
            FWPM_FILTER0 filter={};
            wchar_t label[]=L"Guard isolated service test";
            filter.displayData.name=label;
            filter.filterKey=key(slot);
            filter.layerKey=slot==0?FWPM_LAYER_ALE_AUTH_CONNECT_V6:FWPM_LAYER_ALE_AUTH_CONNECT_V4;
            filter.subLayerKey=FWPM_SUBLAYER_UNIVERSAL;
            filter.action.type=FWP_ACTION_BLOCK;
            filter.flags=FWPM_FILTER_FLAG_PERSISTENT;
            filter.weight.type=FWP_EMPTY;
            filter.numFilterConditions=slot==0 || slot==4?1:2;
            filter.filterCondition=c;
            if(slot>=5) {
                // Lab-only exclusive TCP port. Never apply to a shared user listener.
                filter.layerKey=slot==5?FWPM_LAYER_ALE_AUTH_LISTEN_V4:FWPM_LAYER_ALE_AUTH_LISTEN_V6;
                c[0].matchType=FWP_MATCH_NOT_EQUAL;
                c[0].conditionValue.byteBlob=proxy;
                c[1].fieldKey=FWPM_CONDITION_IP_LOCAL_PORT;
                c[1].matchType=FWP_MATCH_EQUAL;
                c[1].conditionValue.type=FWP_UINT16;
                c[1].conditionValue.uint16=port;
            }
            FWPM_FILTER0 *found=nullptr;
            DWORD result=FwpmFilterGetByKey0(engine,&filter.filterKey,&found);
            bool present=result==ERROR_SUCCESS;
            if(present) {
                bool ours=same(*found,filter);
                FwpmFreeMemory0(reinterpret_cast<void**>(&found));
                if(!ours) throw std::runtime_error("Unrecognized policy object");
            } else if(result!=static_cast<DWORD>(FWP_E_FILTER_NOT_FOUND)) require(result);
            if(present==(!remove && (slot!=4 || hold))) continue;
            changed=true;
            if(!apply) continue;
            if(present) require(FwpmFilterDeleteByKey0(engine,&filter.filterKey));
            else require(FwpmFilterAdd0(engine,&filter,nullptr,nullptr));
        }
        if(apply) require(FwpmTransactionCommit0(engine));
        return changed;
    }
};

void report(DWORD state,DWORD error=NO_ERROR) {
    SERVICE_STATUS status={};
    status.dwServiceType=SERVICE_WIN32_OWN_PROCESS;
    status.dwCurrentState=state;
    status.dwWin32ExitCode=error;
    if(state==SERVICE_RUNNING) status.dwControlsAccepted=SERVICE_ACCEPT_STOP|SERVICE_ACCEPT_SHUTDOWN;
    if(state==SERVICE_START_PENDING || state==SERVICE_STOP_PENDING) {
        status.dwCheckPoint=1;
        status.dwWaitHint=10000;
    }
    SetServiceStatus(registration,&status);
}
void WINAPI control(DWORD code) {
    if(code==SERVICE_CONTROL_STOP || code==SERVICE_CONTROL_SHUTDOWN) SetEvent(stopEvent);
}
void WINAPI run(DWORD,LPWSTR*) {
    stopEvent=CreateEventW(nullptr,TRUE,FALSE,nullptr);
    registration=RegisterServiceCtrlHandlerW(name,control);
    if(!registration || !stopEvent) return;
    report(SERVICE_START_PENDING);
    DWORD error=NO_ERROR;
    try {
        Policy rules;
        rules.open();
        rules.sync(true,true);
        report(SERVICE_RUNNING);
        DWORD last=0;
        for(;;) {
            DWORD pid=listener();
            bool hold=!pid || pid!=last;
            if(rules.sync(hold,false)) rules.sync(hold || listener()!=pid,true);
            last=pid;
            if(WaitForSingleObject(stopEvent,1000)!=WAIT_TIMEOUT) break;
        }
        report(SERVICE_STOP_PENDING);
        rules.sync(true,true);
    } catch(...) {
        error=ERROR_GEN_FAILURE;
        try { Policy fallback; fallback.open(); fallback.sync(true,true); } catch(...) {}
    }
    report(SERVICE_STOPPED,error);
}
}

int wmain(int argc,wchar_t **argv) {
    wchar_t path[MAX_PATH]={};
    DWORD n=GetModuleFileNameW(nullptr,path,MAX_PATH);
    if(!n || n>=MAX_PATH) return 2;
    home=std::wstring(path);
    home.resize(home.find_last_of(L'\\')+1);
    if(argc==2 && GetEnvironmentVariableW(L"GITHUB_ACTIONS",nullptr,0)) {
        try {
            Policy rules;
            rules.open();
            if(!wcscmp(argv[1],L"cleanup")) { rules.sync(true,true,true); return 0; }
            if(!wcscmp(argv[1],L"drop-test-rule")) {
                GUID k=key(2);
                require(FwpmFilterDeleteByKey0(rules.engine,&k));
                return 0;
            }
        } catch(...) { return 3; }
    }
    SERVICE_TABLE_ENTRYW table[]={{name,run},{nullptr,nullptr}};
    return StartServiceCtrlDispatcherW(table)?0:1;
}
