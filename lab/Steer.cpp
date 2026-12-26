// Disposable CI only. Answers one question per command about in-box WFP features:
//  deny   directory-range match on the ALE application id, loopback included
//  steer  per-application next-hop interface, no driver and no route changes
//  fence  block unless the connection leaves through the chosen interface
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <initguid.h>
#include <fwpmu.h>
#include <iostream>
#include <stdexcept>
#include <string>
#pragma comment(lib,"Fwpuclnt.lib")
#pragma comment(lib,"Iphlpapi.lib")
#pragma comment(lib,"User32.lib")
#pragma comment(lib,"Ws2_32.lib")

static void check(DWORD status,const char *what) {
    if(status) throw std::runtime_error(std::string(what)+" error "+std::to_string(status));
}
static GUID key(unsigned char slot) {
    return GUID{0x5b0c93d4,0x2f0e,0x4b7e,{0x9d,0x31,0x6c,0x0f,0x18,0xe2,0x77,slot}};
}
struct Range {
    std::wstring low,high;
    FWP_BYTE_BLOB a={},b={};
    FWP_RANGE0 range={};
    // [ "\dir\" , "\dir]" ) holds every image below dir, whatever its name or version.
    explicit Range(const wchar_t *dir) {
        HANDLE h=CreateFileW(dir,0,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,nullptr,
                             OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS,nullptr);
        if(h==INVALID_HANDLE_VALUE) check(GetLastError(),"open directory");
        wchar_t path[2048]={};
        DWORD n=GetFinalPathNameByHandleW(h,path,2048,FILE_NAME_NORMALIZED|VOLUME_NAME_NT);
        CloseHandle(h);
        if(!n || n>=2048) throw std::runtime_error("directory name");
        CharLowerBuffW(path,n);
        low=std::wstring(path)+L"\\";
        high=std::wstring(path)+L"]";
        a.size=static_cast<UINT32>(low.size()*2); a.data=reinterpret_cast<UINT8*>(&low[0]);
        b.size=static_cast<UINT32>(high.size()*2); b.data=reinterpret_cast<UINT8*>(&high[0]);
        range.valueLow.type=range.valueHigh.type=FWP_BYTE_BLOB_TYPE;
        range.valueLow.byteBlob=&a;
        range.valueHigh.byteBlob=&b;
    }
    void set(FWPM_FILTER_CONDITION0 &c) {
        c.fieldKey=FWPM_CONDITION_ALE_APP_ID;
        c.matchType=FWP_MATCH_RANGE;
        c.conditionValue.type=FWP_RANGE_TYPE;
        c.conditionValue.rangeValue=&range;
    }
};
static void notLoopback(FWPM_FILTER_CONDITION0 &c) {
    c.fieldKey=FWPM_CONDITION_FLAGS;
    c.matchType=FWP_MATCH_FLAGS_NONE_SET;
    c.conditionValue.type=FWP_UINT32;
    c.conditionValue.uint32=FWP_CONDITION_FLAG_IS_LOOPBACK;
}
int wmain(int argc,wchar_t **argv) {
    wchar_t runner[64]={};
    if(argc!=4 || !GetEnvironmentVariableW(L"RUNNER_ENVIRONMENT",runner,64) ||
       std::wstring(runner)!=L"github-hosted") return 2;
    HANDLE engine=nullptr;
    try {
        const std::wstring kind(argv[1]);
        check(FwpmEngineOpen0(nullptr,RPC_C_AUTHN_WINNT,nullptr,nullptr,&engine),"engine");
        if(kind==L"cleanup" || kind==L"cleanup-steer") {
            for(unsigned char i=kind==L"cleanup"?0:6;i<9;++i) {
                GUID k=key(i);
                DWORD s=i<6?FwpmFilterDeleteByKey0(engine,&k):FwpmConnectionPolicyDeleteByKey0(engine,&k);
                if(s && s!=static_cast<DWORD>(FWP_E_FILTER_NOT_FOUND) && s!=static_cast<DWORD>(FWP_E_NOT_FOUND) &&
                   s!=static_cast<DWORD>(FWP_E_PROVIDER_CONTEXT_NOT_FOUND)) check(s,"cleanup");
            }
            FwpmEngineClose0(engine);
            return 0;
        }
        if(kind==L"drop-product" || kind==L"expect-none") {
            // Independent check of the product's own objects, by provider key.
            const GUID provider={0x6d1c1f0a,0x53a7,0x4c0e,{0x8b,0x5e,0x21,0xd7,0x90,0x4e,0x3c,0x01}};
            int count=0;
            HANDLE cursor=nullptr;
            FWPM_FILTER0 **rows=nullptr;
            UINT32 n=0;
            check(FwpmFilterCreateEnumHandle0(engine,nullptr,&cursor),"enumerate");
            check(FwpmFilterEnum0(engine,cursor,100000,&rows,&n),"enumerate");
            for(UINT32 i=0;i<n;++i) if(rows[i]->providerKey && *rows[i]->providerKey==provider) {
                ++count;
                if(kind==L"drop-product" && count%2) check(FwpmFilterDeleteByKey0(engine,&rows[i]->filterKey),"drop");
            }
            FwpmFreeMemory0(reinterpret_cast<void**>(&rows));
            FwpmFilterDestroyEnumHandle0(engine,cursor);
            FwpmEngineClose0(engine);
            std::cout << "product filters " << count << std::endl;
            return kind==L"expect-none"?(count?1:0):(count?0:1);
        }
        Range app(argv[2]);
        NET_LUID luid={};
        if(_wtoi(argv[3])) check(ConvertInterfaceIndexToLuid(_wtoi(argv[3]),&luid),"interface");
        std::cout << "luid " << luid.Value << std::endl;
        if(kind==L"steer") {
            // Everything but loopback. One policy accepts a single range per field.
            for(int part=0;part<3;++part) {
                const bool v6=part==2;
                FWPM_NETWORK_CONNECTION_POLICY_SETTING0 hop={};
                hop.type=FWP_NETWORK_CONNECTION_POLICY_NEXT_HOP_INTERFACE;
                hop.value.type=FWP_UINT64;
                hop.value.uint64=&luid.Value;
                FWPM_NETWORK_CONNECTION_POLICY_SETTINGS0 all={1,&hop};
                wchar_t name[]=L"Guard isolated steering test";
                FWPM_PROVIDER_CONTEXT3 context={};
                context.providerContextKey=key(static_cast<unsigned char>(6+part));
                context.displayData.name=name;
                context.flags=FWPM_PROVIDER_CONTEXT_FLAG_PERSISTENT;
                context.type=FWPM_NETWORK_CONNECTION_POLICY_CONTEXT;
                context.networkConnectionPolicy=&all;
                FWP_BYTE_ARRAY16 first6={},last6={};
                first6.byteArray16[15]=2;
                memset(&last6,0xff,sizeof last6);
                FWP_RANGE0 range={};
                range.valueLow.type=range.valueHigh.type=v6?FWP_BYTE_ARRAY16_TYPE:FWP_UINT32;
                if(v6) { range.valueLow.byteArray16=&first6; range.valueHigh.byteArray16=&last6; }
                else { range.valueLow.uint32=part?0x80000000:0; range.valueHigh.uint32=part?0xffffffff:0x7effffff; }
                FWPM_FILTER_CONDITION0 c[2]={};
                app.set(c[0]);
                c[1].fieldKey=FWPM_CONDITION_IP_REMOTE_ADDRESS;
                c[1].matchType=FWP_MATCH_RANGE;
                c[1].conditionValue.type=FWP_RANGE_TYPE;
                c[1].conditionValue.rangeValue=&range;
                check(FwpmConnectionPolicyAdd0(engine,&context,v6?FWP_IP_VERSION_V6:FWP_IP_VERSION_V4,
                                               1000,2,c,nullptr),"steer");
            }
        } else if(kind==L"fence" || kind==L"deny") {
            check(FwpmTransactionBegin0(engine,0),"begin");
            for(int n=0;n<(kind==L"deny"?2:4);++n) {
                const int v6=n&1;
                FWPM_FILTER_CONDITION0 c[3]={};
                app.set(c[0]);
                notLoopback(c[1]);
                c[2].fieldKey=n<2?FWPM_CONDITION_IP_LOCAL_INTERFACE:FWPM_CONDITION_IP_NEXTHOP_INTERFACE;
                c[2].matchType=FWP_MATCH_NOT_EQUAL;
                c[2].conditionValue.type=FWP_UINT64;
                c[2].conditionValue.uint64=&luid.Value;
                FWPM_FILTER0 f={};
                wchar_t name[]=L"Guard isolated fence test";
                f.displayData.name=name;
                f.filterKey=key(static_cast<unsigned char>((kind==L"deny"?0:2)+n));
                f.flags=FWPM_FILTER_FLAG_PERSISTENT;
                f.layerKey=v6?FWPM_LAYER_ALE_AUTH_CONNECT_V6:FWPM_LAYER_ALE_AUTH_CONNECT_V4;
                f.subLayerKey=FWPM_SUBLAYER_UNIVERSAL;
                f.action.type=FWP_ACTION_BLOCK;
                f.weight.type=FWP_EMPTY;
                f.numFilterConditions=kind==L"deny"?1:3;
                f.filterCondition=c;
                check(FwpmFilterAdd0(engine,&f,nullptr,nullptr),"filter");
            }
            check(FwpmTransactionCommit0(engine),"commit");
        } else return 2;
        FwpmEngineClose0(engine);
        return 0;
    } catch(const std::exception &e) {
        std::cerr << e.what() << std::endl;
        if(engine) FwpmEngineClose0(engine);
        return 1;
    }
}
