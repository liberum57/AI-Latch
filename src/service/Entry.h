// Finds the dedicated entry and local proxy ports. Observation only.
#pragma once
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <set>
#include <string>
#include <vector>
#pragma comment(lib,"Iphlpapi.lib")
#pragma comment(lib,"Ws2_32.lib")

namespace entry {

// The proxy core creates this adapter. Only administrators can create a network
// adapter, while any program can occupy a loopback port, so the adapter is the
// thing worth trusting.
inline constexpr wchar_t Adapter[]=L"AI-Guard";

struct Freed { void *p; ~Freed() { if(p) FreeMibTable(p); } };

// The interface LUID when exactly one adapter qualifies, otherwise 0.
inline UINT64 find() {
    MIB_IF_TABLE2 *table=nullptr;
    if(GetIfTable2(&table)) return 0;
    Freed owner{table};
    UINT64 found=0;
    for(ULONG i=0;i<table->NumEntries;++i) {
        const MIB_IF_ROW2 &row=table->Table[i];
        if(_wcsicmp(row.Alias,Adapter)) continue;
        if(found || row.Type!=IF_TYPE_PROP_VIRTUAL || row.InterfaceAndOperStatusFlags.HardwareInterface ||
           row.OperStatus!=IfOperStatusUp) return 0;
        found=row.InterfaceLuid.Value;
    }
    return found;
}

// The core enables forwarding on its adapters. Windows then sends weak-host style:
// it honours the chosen source address but may still pick another adapter. Turning
// that off on the dedicated adapter alone binds its address to its own path.
// The low-priority default routes exist only on this adapter. Without them Windows
// considers every destination unreachable from here. No other program prefers them.
inline DWORD isolate(UINT64 luid) {
    for(ADDRESS_FAMILY family:{static_cast<ADDRESS_FAMILY>(AF_INET),static_cast<ADDRESS_FAMILY>(AF_INET6)}) {
        MIB_IPINTERFACE_ROW row;
        InitializeIpInterfaceEntry(&row);
        row.Family=family;
        row.InterfaceLuid.Value=luid;
        DWORD status=GetIpInterfaceEntry(&row);
        if(status==ERROR_NOT_FOUND && family==AF_INET6) continue; // IPv6 is optional
        if(status) return status;
        if(row.ForwardingEnabled || row.WeakHostSend || row.WeakHostReceive) {
            row.ForwardingEnabled=row.WeakHostSend=row.WeakHostReceive=FALSE;
            row.SitePrefixLength=0; // required by SetIpInterfaceEntry for IPv4
            status=SetIpInterfaceEntry(&row);
            if(status) return status;
        }
        MIB_IPFORWARD_ROW2 route;
        InitializeIpForwardEntry(&route);
        route.InterfaceLuid.Value=luid;
        route.DestinationPrefix.Prefix.si_family=family;
        route.NextHop.si_family=family;
        route.Metric=9000;
        route.Protocol=MIB_IPPROTO_NETMGMT;
        status=CreateIpForwardEntry2(&route);
        if(status && status!=ERROR_OBJECT_ALREADY_EXISTS) return status;
    }
    return NO_ERROR;
}

inline bool knownCore(DWORD pid) {
    HANDLE process=OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION,FALSE,pid);
    if(!process) return false;
    wchar_t file[1024]={};
    DWORD size=1024;
    bool ok=QueryFullProcessImageNameW(process,0,file,&size)!=0;
    CloseHandle(process);
    if(!ok) return false;
    std::wstring name=file;
    name=name.substr(name.find_last_of(L'\\')+1);
    CharLowerBuffW(&name[0],static_cast<DWORD>(name.size()));
    for(const wchar_t *known:{L"verge-mihomo",L"mihomo",L"clash",L"sing-box",L"xray",L"v2ray",L"nekobox"})
        if(!name.compare(0,wcslen(known),known)) return true;
    return false;
}
template<class Table> inline void collect(ULONG family,std::set<UINT16> &out) {
    DWORD size=0;
    GetExtendedTcpTable(nullptr,&size,FALSE,family,TCP_TABLE_OWNER_PID_LISTENER,0);
    for(int attempt=0;attempt<3;++attempt) {
        std::vector<BYTE> data(size+4096);
        size=static_cast<DWORD>(data.size());
        DWORD status=GetExtendedTcpTable(data.data(),&size,FALSE,family,TCP_TABLE_OWNER_PID_LISTENER,0);
        if(status==ERROR_INSUFFICIENT_BUFFER) continue;
        if(status) return;
        const auto *table=reinterpret_cast<const Table*>(data.data());
        std::set<DWORD> cores,others;
        for(DWORD i=0;i<table->dwNumEntries;++i) {
            DWORD pid=table->table[i].dwOwningPid;
            if(!cores.count(pid) && !others.count(pid)) (knownCore(pid)?cores:others).insert(pid);
            if(cores.count(pid)) out.insert(ntohs(static_cast<u_short>(table->table[i].dwLocalPort)));
        }
        return;
    }
}
// A protected program that talks to the ordinary proxy port would follow the
// shared rules, including Direct mode. Those ports are closed to it.
inline std::set<UINT16> proxyPorts() {
    std::set<UINT16> out;
    collect<MIB_TCPTABLE_OWNER_PID>(AF_INET,out);
    collect<MIB_TCP6TABLE_OWNER_PID>(AF_INET6,out);
    return out;
}

}
