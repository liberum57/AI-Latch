// Windows Filtering Platform objects owned by this product, and nothing else.
// The wanted state is computed first and applied as one transaction, so there is
// never a moment with the old restriction removed and the new one missing.
#pragma once
#include "Catalog.h"
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <fwpmu.h>
#include <map>
#include <stdexcept>
#pragma comment(lib,"Fwpuclnt.lib")

namespace filters {

struct Failure : std::runtime_error {
    DWORD code;
    Failure(const char *what,DWORD status):std::runtime_error(what),code(status) {}
};
inline void require(DWORD status,const char *what) { if(status) throw Failure(what,status); }

inline const GUID Provider={0x6d1c1f0a,0x53a7,0x4c0e,{0x8b,0x5e,0x21,0xd7,0x90,0x4e,0x3c,0x01}};
inline const GUID Sublayer={0x6d1c1f0a,0x53a7,0x4c0e,{0x8b,0x5e,0x21,0xd7,0x90,0x4e,0x3c,0x02}};

struct Less {
    bool operator()(const GUID &a,const GUID &b) const { return memcmp(&a,&b,sizeof a)<0; }
};
// The key is derived from the content. A changed rule is therefore a new object,
// and an object that is already right is left alone.
inline GUID identity(const std::wstring &content) {
    UINT64 part[2]={14695981039346656037ull,1099511628211ull};
    for(int i=0;i<2;++i) for(wchar_t c:content) {
        part[i]=(part[i]^c)*1099511628211ull;
        part[i]^=part[i]>>29;
    }
    GUID key;
    memcpy(&key,part,sizeof key);
    return key;
}

struct Blob {
    FWP_BYTE_BLOB value;
    explicit Blob(const std::wstring &s) {
        value.size=static_cast<UINT32>(s.size()*sizeof(wchar_t));
        value.data=reinterpret_cast<UINT8*>(const_cast<wchar_t*>(s.data()));
    }
};
struct Image {
    Blob low,high;
    FWP_RANGE0 range={};
    explicit Image(const catalog::Span &s):low(s.low),high(s.high) {
        range.valueLow.type=range.valueHigh.type=FWP_BYTE_BLOB_TYPE;
        range.valueLow.byteBlob=&low.value;
        range.valueHigh.byteBlob=&high.value;
    }
    Image(const Image&)=delete;
    void set(FWPM_FILTER_CONDITION0 &c) {
        c.fieldKey=FWPM_CONDITION_ALE_APP_ID;
        c.matchType=FWP_MATCH_RANGE;
        c.conditionValue.type=FWP_RANGE_TYPE;
        c.conditionValue.rangeValue=&range;
    }
};

struct Change { int added=0,removed=0,total=0; };

class Engine {
    HANDLE handle=nullptr;
    // Fence: everything except the tunnel adapter and loopback. Path repeats it for the
    // real next hop, because "local interface" only means the owner of the source
    // address: the core enables forwarding on its adapter, which can then send elsewhere.
    enum Kind { Fence, Path };
    struct Rule { GUID layer; const catalog::Span *span; Kind kind; };

    struct Transaction {
        HANDLE engine;
        bool done=false;
        explicit Transaction(HANDLE h):engine(h) { require(FwpmTransactionBegin0(h,0),"begin"); }
        void commit() { require(FwpmTransactionCommit0(engine),"commit"); done=true; }
        ~Transaction() { if(!done) FwpmTransactionAbort0(engine); }
    };
    static const GUID *layers() {
        static const GUID all[]={FWPM_LAYER_ALE_AUTH_CONNECT_V4,FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                                 FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6};
        return all;
    }
    std::map<GUID,bool,Less> existing(bool persistent=true) {
        std::map<GUID,bool,Less> out;
        for(int i=0;i<4;++i) {
            FWPM_FILTER_ENUM_TEMPLATE0 mine={};
            mine.providerKey=const_cast<GUID*>(&Provider);
            mine.layerKey=layers()[i];
            mine.enumType=FWP_FILTER_ENUM_OVERLAPPING;
            mine.actionMask=0xffffffff;
            HANDLE cursor=nullptr;
            require(FwpmFilterCreateEnumHandle0(handle,&mine,&cursor),"enumerate");
            for(;;) {
                FWPM_FILTER0 **rows=nullptr;
                UINT32 count=0;
                DWORD status=FwpmFilterEnum0(handle,cursor,256,&rows,&count);
                if(status || !count) {
                    if(rows) FwpmFreeMemory0(reinterpret_cast<void**>(&rows));
                    if(status) { FwpmFilterDestroyEnumHandle0(handle,cursor); require(status,"enumerate"); }
                    break;
                }
                for(UINT32 n=0;n<count;++n)
                    out[rows[n]->filterKey]=rows[n]->subLayerKey==Sublayer &&
                        ((rows[n]->flags&FWPM_FILTER_FLAG_PERSISTENT)!=0)==persistent &&
                        !(rows[n]->flags&FWPM_FILTER_FLAG_DISABLED);
                FwpmFreeMemory0(reinterpret_cast<void**>(&rows));
            }
            FwpmFilterDestroyEnumHandle0(handle,cursor);
        }
        return out;
    }
    void insert(const GUID &key,const Rule &rule,UINT64 luid,bool persistent) {
        Image image(*rule.span);
        FWPM_FILTER_CONDITION0 c[3]={};
        UINT32 n=0;
        image.set(c[n++]);
        c[n].fieldKey=FWPM_CONDITION_FLAGS;
        c[n].matchType=FWP_MATCH_FLAGS_NONE_SET;
        c[n].conditionValue.type=FWP_UINT32;
        c[n++].conditionValue.uint32=FWP_CONDITION_FLAG_IS_LOOPBACK;
        if(luid) {
            c[n].fieldKey=rule.kind==Path?FWPM_CONDITION_IP_NEXTHOP_INTERFACE:FWPM_CONDITION_IP_LOCAL_INTERFACE;
            c[n].matchType=FWP_MATCH_NOT_EQUAL;
            c[n].conditionValue.type=FWP_UINT64;
            c[n++].conditionValue.uint64=&luid;
        }
        wchar_t name[]=L"AI-TUN-Guard";
        FWPM_FILTER0 f={};
        f.filterKey=key;
        f.displayData.name=name;
        f.providerKey=const_cast<GUID*>(&Provider);
        f.layerKey=rule.layer;
        f.subLayerKey=Sublayer;
        // A hard block: no permit from another product can override it.
        // Manual startup uses static (not dynamic) rules. They survive a service
        // crash, but Windows does not reload them on the next boot.
        f.flags=FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT;
        if(persistent) f.flags|=FWPM_FILTER_FLAG_PERSISTENT;
        f.action.type=FWP_ACTION_BLOCK;
        f.weight.type=FWP_UINT8;
        f.weight.uint8=8;
        f.numFilterConditions=n;
        f.filterCondition=c;
        require(FwpmFilterAdd0(handle,&f,nullptr,nullptr),"add filter");
    }
    void owner() {
        wchar_t name[]=L"AI-TUN-Guard";
        // No service name here. Windows ignores the persistent objects of a provider
        // whose service is disabled, which would turn a broken service into a leak.
        FWPM_PROVIDER0 provider={};
        provider.providerKey=Provider;
        provider.displayData.name=name;
        provider.flags=FWPM_PROVIDER_FLAG_PERSISTENT;
        DWORD status=FwpmProviderAdd0(handle,&provider,nullptr);
        if(status!=static_cast<DWORD>(FWP_E_ALREADY_EXISTS)) require(status,"provider");
        FWPM_SUBLAYER0 layer={};
        layer.subLayerKey=Sublayer;
        layer.displayData.name=name;
        layer.providerKey=const_cast<GUID*>(&Provider);
        layer.flags=FWPM_SUBLAYER_FLAG_PERSISTENT;
        layer.weight=0xffff;
        status=FwpmSubLayerAdd0(handle,&layer,nullptr);
        if(status!=static_cast<DWORD>(FWP_E_ALREADY_EXISTS)) require(status,"sublayer");
    }

public:
    Engine() {
        FWPM_SESSION0 options={};
        options.txnWaitTimeoutInMSec=3000;
        require(FwpmEngineOpen0(nullptr,RPC_C_AUTHN_WINNT,nullptr,&options,&handle),"open engine");
    }
    ~Engine() { if(handle) FwpmEngineClose0(handle); }
    Engine(const Engine&)=delete;
    Engine &operator=(const Engine&)=delete;
    HANDLE raw() const { return handle; }

    // luid 0 means the proxy core has no adapter: only loopback stays reachable.
    Change apply(const std::vector<catalog::Span> &spans,UINT64 luid,bool persistent) {
        std::map<GUID,Rule,Less> wanted;
        for(const auto &span:spans) for(int i=0;i<4;++i) {
            std::wstring base=std::to_wstring(i)+L"|"+span.low+L"|";
            if(!persistent) base+=L"manual|";
            wanted[identity(base+std::to_wstring(luid))]={layers()[i],&span,Fence};
            if(i<2 && luid) wanted[identity(base+L"path "+std::to_wstring(luid))]={layers()[i],&span,Path};
        }
        Transaction transaction(handle);
        owner();
        auto present=existing(persistent);
        Change change;
        change.total=static_cast<int>(wanted.size());
        for(const auto &item:present) {
            auto match=wanted.find(item.first);
            if(match!=wanted.end() && item.second) { wanted.erase(match); continue; }
            require(FwpmFilterDeleteByKey0(handle,&item.first),"remove filter");
            ++change.removed;
        }
        for(const auto &item:wanted) { insert(item.first,item.second,luid,persistent); ++change.added; }
        transaction.commit();
        return change;
    }
    // Explicit pause or uninstall only. Everything carries our provider key.
    void remove() {
        Transaction transaction(handle);
        for(const auto &item:existing()) require(FwpmFilterDeleteByKey0(handle,&item.first),"remove filter");
        for(DWORD status:{FwpmSubLayerDeleteByKey0(handle,&Sublayer),FwpmProviderDeleteByKey0(handle,&Provider)})
            if(status!=static_cast<DWORD>(FWP_E_SUBLAYER_NOT_FOUND) &&
               status!=static_cast<DWORD>(FWP_E_PROVIDER_NOT_FOUND)) require(status,"remove owner");
        transaction.commit();
    }
};

}
