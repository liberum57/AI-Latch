// Disposable CI only. An independent look at the product's own filters, by provider key.
//  count  how many exist
//  drop   delete every second one, as another program might
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <fwpmu.h>
#include <iostream>
#include <string>
#pragma comment(lib,"Fwpuclnt.lib")

int wmain(int argc,wchar_t **argv) {
    wchar_t runner[64]={};
    if(argc!=2 || !GetEnvironmentVariableW(L"RUNNER_ENVIRONMENT",runner,64) ||
       std::wstring(runner)!=L"github-hosted") return 2;
    const bool drop=std::wstring(argv[1])==L"drop";
    const bool persistent=std::wstring(argv[1])==L"persistent";
    const GUID provider={0x6d1c1f0a,0x53a7,0x4c0e,{0x8b,0x5e,0x21,0xd7,0x90,0x4e,0x3c,0x01}};
    HANDLE engine=nullptr,cursor=nullptr;
    FWPM_FILTER0 **rows=nullptr;
    UINT32 n=0;
    if(FwpmEngineOpen0(nullptr,RPC_C_AUTHN_WINNT,nullptr,nullptr,&engine) ||
       FwpmFilterCreateEnumHandle0(engine,nullptr,&cursor) ||
       FwpmFilterEnum0(engine,cursor,100000,&rows,&n)) return 1;
    int count=0;
    for(UINT32 i=0;i<n;++i) {
        if(!rows[i]->providerKey || !(*rows[i]->providerKey==provider)) continue;
        if(persistent && !(rows[i]->flags&FWPM_FILTER_FLAG_PERSISTENT)) continue;
        if(++count%2 && drop && FwpmFilterDeleteByKey0(engine,&rows[i]->filterKey)) return 1;
    }
    FwpmFreeMemory0(reinterpret_cast<void**>(&rows));
    FwpmFilterDestroyEnumHandle0(engine,cursor);
    FwpmEngineClose0(engine);
    std::cout << count << std::endl;
    return 0;
}
