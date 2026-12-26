// Finds the virtual adapter of the running proxy core. Observation only: the
// adapter, its routes and the proxy settings are never changed.
#pragma once
#include <winsock2.h>
#include <windows.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#pragma comment(lib,"Iphlpapi.lib")

namespace tunnel {

// Mihomo gives its adapters this description, whatever name the user picked. Only
// administrators can create a network adapter, while any program can occupy a
// loopback port, so the adapter is the thing worth trusting.
inline constexpr wchar_t Description[]=L"Meta Tunnel";

struct Freed { void *p; ~Freed() { if(p) FreeMibTable(p); } };

// The interface LUID when exactly one such adapter is up, otherwise 0.
inline UINT64 find() {
    MIB_IF_TABLE2 *table=nullptr;
    if(GetIfTable2(&table)) return 0;
    Freed owner{table};
    UINT64 found=0;
    for(ULONG i=0;i<table->NumEntries;++i) {
        const MIB_IF_ROW2 &row=table->Table[i];
        if(wcsncmp(row.Description,Description,wcslen(Description)) || row.Type!=IF_TYPE_PROP_VIRTUAL ||
           row.InterfaceAndOperStatusFlags.HardwareInterface || row.OperStatus!=IfOperStatusUp) continue;
        if(found) return 0;
        found=row.InterfaceLuid.Value;
    }
    return found;
}

}
