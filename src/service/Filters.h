// Windows Filtering Platform objects owned by this product, and nothing else.
// The wanted state is computed first and applied as one transaction, so there is
// never a moment with the old restriction removed and the new one missing.
#pragma once
#include "Catalog.h"
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <fwpmu.h>
#include <cstdlib>
#include <deque>
#include <map>
#include <optional>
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
    bool exact;
    FWP_RANGE0 range={};
    explicit Image(const catalog::Span &s):low(s.low),high(s.high),exact(s.exact()) {
        range.valueLow.type=range.valueHigh.type=FWP_BYTE_BLOB_TYPE;
        range.valueLow.byteBlob=&low.value;
        range.valueHigh.byteBlob=&high.value;
    }
    Image(const Image&)=delete;
    void set(FWPM_FILTER_CONDITION0 &c) {
        c.fieldKey=FWPM_CONDITION_ALE_APP_ID;
        if(exact) {
            c.matchType=FWP_MATCH_EQUAL;
            c.conditionValue.type=FWP_BYTE_BLOB_TYPE;
            c.conditionValue.byteBlob=&low.value;
            return;
        }
        c.matchType=FWP_MATCH_RANGE;
        c.conditionValue.type=FWP_RANGE_TYPE;
        c.conditionValue.rangeValue=&range;
    }
};

// Fixed, version-independent package families. No publisher-wide or executable-name
// match. These are also the only identities the window can receive from this service.
inline constexpr const wchar_t *Families[]={
    L"OpenAI.Codex_2p2nqsd0c76g0",
    L"OpenAI.ChatGPT-Desktop_2p2nqsd0c76g0",
    L"Claude_pzs8sxrjxfjjc"
};

// ALE_PACKAGE_FAMILY_NAME takes a self-relative security descriptor. Match one
// complete value of the process's multi-valued SYSAPPID claim. Without that claim
// the conditional ACE grants no match. Never substitute an unconditional ACE.
struct FamilyMatch {
    FWP_BYTE_BLOB value={};
    explicit FamilyMatch(const wchar_t *family) {
        static_assert(FWP_ACTRL_MATCH_FILTER==1,"match access mask");
        const auto rule=std::wstring(L"O:SYG:SYD:(XA;;0x1;;;WD;(WIN://SYSAPPID Contains \"")+family+L"\"))";
        PSECURITY_DESCRIPTOR sd=nullptr;
        ULONG size=0;
        if(!ConvertStringSecurityDescriptorToSecurityDescriptorW(rule.c_str(),SDDL_REVISION_1,&sd,&size))
            throw Failure("package condition",GetLastError());
        BOOL present=FALSE,defaulted=FALSE;
        PACL acl=nullptr;
        void *ace=nullptr;
        if(!GetSecurityDescriptorDacl(sd,&present,&acl,&defaulted) || !present || !acl || acl->AceCount!=1 ||
           !GetAce(acl,0,&ace) || static_cast<ACE_HEADER*>(ace)->AceType!=ACCESS_ALLOWED_CALLBACK_ACE_TYPE) {
            LocalFree(sd);
            throw Failure("invalid package condition",ERROR_INVALID_ACL);
        }
        value.size=size;
        value.data=static_cast<UINT8*>(sd);
    }
    FamilyMatch(const FamilyMatch &)=delete;
    FamilyMatch &operator=(const FamilyMatch &)=delete;
    ~FamilyMatch() { LocalFree(value.data); }
    void set(FWPM_FILTER_CONDITION0 &c) {
        c.fieldKey=FWPM_CONDITION_ALE_PACKAGE_FAMILY_NAME;
        c.matchType=FWP_MATCH_EQUAL;
        c.conditionValue.type=FWP_SECURITY_DESCRIPTOR_TYPE;
        c.conditionValue.sd=&value;
    }
};

// Windows before 11 24H2 does not know this condition. The folder rules work the same without it.
inline int build() {
    wchar_t text[16]={};
    DWORD size=sizeof text;
    return RegGetValueW(HKEY_LOCAL_MACHINE,L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion",L"CurrentBuildNumber",
                        RRF_RT_REG_SZ,nullptr,text,&size)?0:_wtoi(text);
}

struct Change { int added=0,removed=0,total=0; DWORD familyError=0; };

// How often Windows refused something, by filter. Only while the local history is on. Windows calls
// from a thread of its own. Nothing but the number of the filter is taken from its event.
class Drops {
    HANDLE session=nullptr,subscription=nullptr;
    SRWLOCK lock=SRWLOCK_INIT;
    std::map<UINT64,unsigned> seen;
    static void CALLBACK dropped(void *context,const FWPM_NET_EVENT1 *event) {
        if(!context || !event || event->type!=FWPM_NET_EVENT_TYPE_CLASSIFY_DROP || !event->classifyDrop) return;
        auto &self=*static_cast<Drops*>(context);
        const UINT64 id=event->classifyDrop->filterId;
        AcquireSRWLockExclusive(&self.lock);
        try {
            const auto known=self.seen.find(id);
            if(known!=self.seen.end()) ++known->second;
            else if(self.seen.size()<4096) self.seen.emplace(id,1u);
        } catch(const std::bad_alloc &) { } // a number is missing, nothing else
        ReleaseSRWLockExclusive(&self.lock);
    }
public:
    struct Count { unsigned out=0,in=0; };
    Drops()=default;
    Drops(const Drops&)=delete;
    Drops &operator=(const Drops&)=delete;
    ~Drops() { close(); }
    bool live() const { return subscription!=nullptr; }
    // Uses what Windows collects anyway and changes no setting of it.
    DWORD open() {
        if(subscription) return ERROR_SUCCESS;
        DWORD error=session?ERROR_SUCCESS:FwpmEngineOpen0(nullptr,RPC_C_AUTHN_WINNT,nullptr,nullptr,&session);
        if(error) { session=nullptr; return error; }
        // Someone may have turned the collection off. Then a zero would be a false statement.
        FWP_VALUE0 *collected=nullptr;
        error=FwpmEngineGetOption0(session,FWPM_ENGINE_COLLECT_NET_EVENTS,&collected);
        const bool off=!error && collected && collected->type==FWP_UINT32 && !collected->uint32;
        if(collected) FwpmFreeMemory0(reinterpret_cast<void**>(&collected));
        if(off) error=ERROR_NOT_SUPPORTED;
        if(error) { close(); return error; }
        FWPM_NET_EVENT_SUBSCRIPTION0 all={};
        error=FwpmNetEventSubscribe0(session,&all,dropped,this,&subscription);
        if(error) { subscription=nullptr; close(); }
        return error;
    }
    void close() {
        if(subscription) FwpmNetEventUnsubscribe0(session,subscription);
        if(session) FwpmEngineClose0(session);
        subscription=session=nullptr;
        AcquireSRWLockExclusive(&lock);
        seen.clear();
        ReleaseSRWLockExclusive(&lock);
    }
    // ours: filter number, and whether it is about outgoing connections
    Count take(const std::map<UINT64,bool> &ours) {
        std::map<UINT64,unsigned> now;
        AcquireSRWLockExclusive(&lock);
        now.swap(seen);
        ReleaseSRWLockExclusive(&lock);
        Count sum;
        for(const auto &item:now) {
            const auto mine=ours.find(item.first);
            if(mine!=ours.end()) (mine->second?sum.out:sum.in)+=item.second;
        }
        return sum;
    }
};

class Engine {
    HANDLE handle=nullptr;
    std::map<UINT64,bool> numbers; // of our filters, replaced ones included for a while
    void number(UINT64 id,bool out) {
        if(numbers.size()>=8192) numbers.clear(); // the next pass finds those in force again
        numbers[id]=out;
    }
    // Fence: everything except the tunnel adapter and loopback. Path repeats it for the
    // real next hop, because "local interface" only means the owner of the source
    // address: the core enables forwarding on its adapter, which can then send elsewhere.
    // Port: a known local proxy port of the core while TUN is unavailable or routing is direct.
    enum Kind { Fence, Path, Port };
    struct Rule { GUID layer; const catalog::Span *span; const wchar_t *family; Kind kind; UINT16 port; };

    struct Transaction {
        HANDLE engine;
        bool done=false;
        explicit Transaction(HANDLE h):engine(h) { require(FwpmTransactionBegin0(h,0),"begin"); }
        void commit() { require(FwpmTransactionCommit0(engine),"commit"); done=true; }
        ~Transaction() { if(!done) FwpmTransactionAbort0(engine); }
    };
public:
    static constexpr int Layers=4;
    static const GUID *layers() {
        static const GUID all[]={FWPM_LAYER_ALE_AUTH_CONNECT_V4,FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                                 FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6};
        return all;
    }
private:
    // Calls use(filter) for every filter of ours in one layer.
    template<class Use> void each(const GUID &layer,Use use) {
        FWPM_FILTER_ENUM_TEMPLATE0 mine={};
        mine.providerKey=const_cast<GUID*>(&Provider);
        mine.layerKey=layer;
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
            for(UINT32 n=0;n<count;++n) use(*rows[n]);
            FwpmFreeMemory0(reinterpret_cast<void**>(&rows));
        }
        FwpmFilterDestroyEnumHandle0(handle,cursor);
    }
    std::map<GUID,bool,Less> existing(bool persistent=true,bool *hasFamilies=nullptr) {
        std::map<GUID,bool,Less> out;
        for(int i=0;i<4;++i) each(layers()[i],[&](const FWPM_FILTER0 &f) {
            if(hasFamilies && !*hasFamilies) for(UINT32 j=0;j<f.numFilterConditions;++j)
                if(f.filterCondition[j].fieldKey==FWPM_CONDITION_ALE_PACKAGE_FAMILY_NAME) { *hasFamilies=true; break; }
            number(f.filterId,i<2);
            out[f.filterKey]=f.subLayerKey==Sublayer && ((f.flags&FWPM_FILTER_FLAG_PERSISTENT)!=0)==persistent &&
                !(f.flags&FWPM_FILTER_FLAG_DISABLED);
        });
        return out;
    }
    void insert(const GUID &key,const Rule &rule,UINT64 luid,bool persistent) {
        std::optional<Image> image;
        std::optional<FamilyMatch> package;
        FWPM_FILTER_CONDITION0 c[3]={};
        UINT32 n=0;
        // Separate filters implement "folder OR package", never "folder AND package".
        if(rule.family) package.emplace(rule.family).set(c[n++]);
        else image.emplace(*rule.span).set(c[n++]);
        c[n].fieldKey=FWPM_CONDITION_FLAGS;
        c[n].matchType=rule.kind==Port?FWP_MATCH_FLAGS_ANY_SET:FWP_MATCH_FLAGS_NONE_SET;
        c[n].conditionValue.type=FWP_UINT32;
        c[n++].conditionValue.uint32=FWP_CONDITION_FLAG_IS_LOOPBACK;
        if(rule.kind==Port) {
            c[n].fieldKey=FWPM_CONDITION_IP_REMOTE_PORT;
            c[n].matchType=FWP_MATCH_EQUAL;
            c[n].conditionValue.type=FWP_UINT16;
            c[n++].conditionValue.uint16=rule.port;
        } else if(luid) {
            c[n].fieldKey=rule.kind==Path?FWPM_CONDITION_IP_NEXTHOP_INTERFACE:FWPM_CONDITION_IP_LOCAL_INTERFACE;
            c[n].matchType=FWP_MATCH_NOT_EQUAL;
            c[n].conditionValue.type=FWP_UINT64;
            c[n++].conditionValue.uint64=&luid;
        }
        put(key,rule.layer,rule.family?rule.family:rule.span->app!=catalog::Unassigned?catalog::Names[rule.span->app]:nullptr,c,n,persistent);
    }
    void put(const GUID &key,const GUID &layer,const wchar_t *about,FWPM_FILTER_CONDITION0 *c,UINT32 n,bool persistent) {
        wchar_t name[]=L"AI Latch";
        FWPM_FILTER0 f={};
        f.filterKey=key;
        f.displayData.name=name;
        f.displayData.description=const_cast<wchar_t*>(about);
        f.providerKey=const_cast<GUID*>(&Provider);
        f.layerKey=layer;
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
        UINT64 id=0;
        require(FwpmFilterAdd0(handle,&f,nullptr,&id),"add filter");
        number(id,layer==layers()[0] || layer==layers()[1]);
    }
    void owner() {
        wchar_t name[]=L"AI Latch";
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
    const std::map<UINT64,bool> &ours() const { return numbers; }

    // The ranges of the rules already in force. Read once after a start, so that folders which
    // cannot be found yet, for example before their user signs in, stay protected.
    std::vector<catalog::Span> remembered() {
        std::vector<catalog::Span> out;
        // A single damaged layer must not erase our only record of a signed-out user's path.
        for(int layer=0;layer<4;++layer) each(layers()[layer],[&](const FWPM_FILTER0 &f) {
            if(!(f.subLayerKey==Sublayer) || f.action.type!=FWP_ACTION_BLOCK) return;
            int app=catalog::Unassigned;
            if(f.displayData.description) for(int i=0;i<catalog::AppCount;++i)
                if(!wcscmp(f.displayData.description,catalog::Names[i])) { app=i; break; }
            for(UINT32 i=0;i<f.numFilterConditions;++i) {
                const FWPM_FILTER_CONDITION0 &c=f.filterCondition[i];
                if(!(c.fieldKey==FWPM_CONDITION_ALE_APP_ID)) continue;
                if(c.matchType==FWP_MATCH_EQUAL && c.conditionValue.type==FWP_BYTE_BLOB_TYPE) {
                    const auto *blob=c.conditionValue.byteBlob;
                    if(!blob || !blob->data || blob->size<2*sizeof(wchar_t) || blob->size%sizeof(wchar_t)) continue;
                    std::wstring path(blob->size/sizeof(wchar_t),L'\0');
                    memcpy(&path[0],blob->data,blob->size);
                    if(path.find(L'\0')==path.size()-1 && catalog::acceptable(path,false))
                        out.push_back(catalog::span(app,path));
                    continue;
                }
                if(c.matchType!=FWP_MATCH_RANGE ||
                   c.conditionValue.type!=FWP_RANGE_TYPE) continue;
                const auto *range=c.conditionValue.rangeValue;
                if(!range || range->valueLow.type!=FWP_BYTE_BLOB_TYPE || range->valueHigh.type!=FWP_BYTE_BLOB_TYPE) continue;
                const auto *low=range->valueLow.byteBlob,*high=range->valueHigh.byteBlob;
                if(!low || !low->data || !low->size || low->size%sizeof(wchar_t) ||
                   !high || !high->data || high->size!=low->size) continue;
                std::wstring path(low->size/sizeof(wchar_t),L'\0');
                memcpy(&path[0],low->data,low->size);
                auto saved=catalog::span(app,path);
                if(saved.low==path && catalog::acceptable(path,false) &&
                   !memcmp(saved.high.data(),high->data,high->size)) {
                    // Migrate the single-file prefix rules of 1.2.0 in the same transaction.
                    if(path.size()>=4 && !path.compare(path.size()-4,4,L".exe")) saved=catalog::image(app,path);
                    out.push_back(saved);
                }
            }
        });
        return out;
    }
private:
    static std::map<GUID,Rule,Less> desired(const std::vector<catalog::Span> &spans,UINT64 luid,
                                            const std::vector<UINT16> &ports,bool persistent,bool packages) {
        std::map<GUID,Rule,Less> wanted;
        const auto add=[&](const std::wstring &target,const catalog::Span *span,const wchar_t *family) {
            for(int i=0;i<4;++i) {
                std::wstring base=std::to_wstring(i)+L"|"+target+L"|";
                if(!persistent) base+=L"manual|";
                wanted[identity(base+std::to_wstring(luid))]={layers()[i],span,family,Fence,0};
                if(i<2 && luid) wanted[identity(base+L"path "+std::to_wstring(luid))]={layers()[i],span,family,Path,0};
                if(i<2) for(const UINT16 port:ports) wanted[identity(base+L"port "+std::to_wstring(port))]={layers()[i],span,family,Port,port};
            }
        };
        for(const auto &span:spans) add(std::to_wstring(span.app)+L"|"+span.low,&span,nullptr);
        if(packages) for(const auto *family:Families) add(std::wstring(L"package-v1|")+family,nullptr,family);
        return wanted;
    }
    Change sync(const std::vector<catalog::Span> &spans,UINT64 luid,const std::vector<UINT16> &ports,bool persistent,DWORD &familyError) {
        auto wanted=desired(spans,luid,ports,persistent,!familyError);
        Transaction transaction(handle);
        owner();
        bool hadFamilies=false;
        auto present=existing(persistent,&hadFamilies);
        if(familyError && hadFamilies) throw Failure("keep existing package rules",familyError);
        Change change;
        change.familyError=familyError;
        change.total=static_cast<int>(wanted.size());
        for(const auto &item:present) {
            auto match=wanted.find(item.first);
            if(match!=wanted.end() && item.second) { wanted.erase(match); continue; }
            require(FwpmFilterDeleteByKey0(handle,&item.first),"remove filter");
            ++change.removed;
        }
        for(const auto &item:wanted) {
            try { insert(item.first,item.second,luid,persistent); }
            catch(const Failure &e) {
                if(item.second.family && !hadFamilies) familyError=e.code;
                throw;
            }
            ++change.added;
        }
        transaction.commit();
        return change;
    }
public:
    // The first step from an open tunnel to a block: at most four filters for all folders at once,
    // for new outgoing connections. Windows joins conditions on the same field with OR. They only
    // add a block and are not persistent, which spares the disk. The full pass that always follows
    // replaces them within its own transaction. False: nothing was added.
    bool gate(const std::vector<catalog::Span> &spans,const std::vector<UINT16> &ports) {
        if(spans.empty()) return false;
        try {
            std::deque<Image> images;
            std::vector<FWPM_FILTER_CONDITION0> programs;
            for(const auto &span:spans) { programs.emplace_back(); images.emplace_back(span).set(programs.back()); }
            Transaction transaction(handle);
            for(int layer=0;layer<2;++layer) for(int local=0;local<(ports.empty()?1:2);++local) {
                auto c=programs;
                FWPM_FILTER_CONDITION0 one={};
                one.fieldKey=FWPM_CONDITION_FLAGS;
                one.matchType=local?FWP_MATCH_FLAGS_ANY_SET:FWP_MATCH_FLAGS_NONE_SET;
                one.conditionValue.type=FWP_UINT32;
                one.conditionValue.uint32=FWP_CONDITION_FLAG_IS_LOOPBACK;
                c.push_back(one);
                if(local) for(const UINT16 port:ports) {
                    one={};
                    one.fieldKey=FWPM_CONDITION_IP_REMOTE_PORT;
                    one.matchType=FWP_MATCH_EQUAL;
                    one.conditionValue.type=FWP_UINT16;
                    one.conditionValue.uint16=port;
                    c.push_back(one);
                }
                const GUID key=identity(L"gate|"+std::to_wstring(layer)+L"|"+std::to_wstring(local));
                const DWORD status=FwpmFilterDeleteByKey0(handle,&key); // of a pass that did not finish
                if(status!=static_cast<DWORD>(FWP_E_FILTER_NOT_FOUND)) require(status,"remove gate");
                put(key,layers()[layer],nullptr,c.data(),static_cast<UINT32>(c.size()),false);
            }
            transaction.commit();
            return true;
        } catch(const Failure &) { return false; }
    }
    // Without that gate, protect live programs
    // first. Add only the final block rules, without withdrawing a single old
    // filter. The full transaction below reuses their keys and always follows,
    // including after a process exit, a duplicate key or an aborted early pass.
    bool closeLive(const std::set<catalog::Span> &live,const std::vector<UINT16> &ports,bool persistent) {
        if(live.empty()) return false;
        const std::vector<catalog::Span> active(live.begin(),live.end());
        const auto priority=desired(active,0,ports,persistent,false);
        try {
            Transaction transaction(handle);
            for(const auto &item:priority) insert(item.first,item.second,0,persistent);
            transaction.commit();
            return true;
        } catch(const Failure &) { return false; } // full pass still required
    }
    // A rejected first package installation must not prevent the directory rules.
    // Abort the whole transaction before retrying. Never withdraw working package
    // rules on a later failure. The next service pass retries the full set.
    Change apply(const std::vector<catalog::Span> &spans,UINT64 luid,const std::vector<UINT16> &ports,bool persistent) {
        static const DWORD unsupported=static_cast<DWORD>(build()<26100?ERROR_NOT_SUPPORTED:ERROR_SUCCESS);
        DWORD familyError=unsupported;
        try { return sync(spans,luid,ports,persistent,familyError); }
        catch(const Failure &) { if(familyError==unsupported) throw; }
        return sync(spans,luid,ports,persistent,familyError);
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
