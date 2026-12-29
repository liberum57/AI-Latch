// Asks the proxy core whether it still uses a node. The rules end at its adapter, so only the
// core knows. Asked over its local pipe: no network, no password, read only. The answer can
// close the way out, never open it. A core without such a pipe is treated as before.
#pragma once
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <algorithm>
#include "Catalog.h"
#include <winrt/Windows.Foundation.h>
#include <winrt/Windows.Foundation.Collections.h>
#include <winrt/Windows.Data.Json.h>
#pragma comment(lib,"windowsapp.lib")
#include <functional>
#include <map>
#include <set>
#include <string>
#include <vector>

namespace clash {

struct Way {
    bool observed=false;       // fresh evidence from the active core
    bool direct=false;         // the protected applications must be offline
    bool rule=false;           // a matching direct connection needs explicit acknowledgement
    bool inspected=false;      // a readable connections snapshot or a whole-core decision
    bool withdrawn=false;      // the last active owner switched off TUN before Windows noticed
    bool rules=false;          // answered in Rule mode. Not a change by itself
    std::vector<UINT16> listeners; // last reported local proxy ports, kept in memory
    std::vector<UINT16> ports;     // ports to block, while offline or direct
    bool operator==(const Way &o) const {
        return observed==o.observed && direct==o.direct && rule==o.rule && inspected==o.inspected &&
               withdrawn==o.withdrawn && ports==o.ports;
    }
    // The interface table and the owner can change in either order. Neither a
    // missing adapter nor a disabled owner can release a previously confirmed block.
    void settle(const Way &previous,bool present,bool evidence) {
        if(!present) withdrawn=false;
        if(!present || withdrawn || !observed) {
            direct|=previous.direct;
            rule|=previous.rule;
        }
        if(evidence) direct=rule=true;
        if(!direct && present && !withdrawn) ports.clear();
        else if(!listeners.empty()) ports=listeners;
        else if(!observed || !inspected) ports=previous.ports.empty()?previous.listeners:previous.ports;
    }
};

inline std::string escape(const std::string &name) {
    static const char hex[]="0123456789ABCDEF";
    std::string out;
    for(const char c:name) {
        const auto b=static_cast<unsigned char>(c);
        if((b>='0' && b<='9') || (b>='A' && b<='Z') || (b>='a' && b<='z')) out+=c;
        else { out+='%'; out+=hex[b>>4]; out+=hex[b&15]; }
    }
    return out;
}
// A connection must belong to an AI process AND to its service. Never act on
// unrelated DIRECT traffic, including sites opened by an ordinary browser.
inline bool service(int app,std::wstring host) {
    host=catalog::lower(host);
    while(!host.empty() && host.back()==L'.') host.pop_back();
    const auto matches=[&](const std::wstring &domain) {
        return host==domain || (host.size()>domain.size() && host[host.size()-domain.size()-1]==L'.' &&
                    host.compare(host.size()-domain.size(),domain.size(),domain)==0);
    };
    switch(app) {
    case catalog::ChatGPT: return matches(L"openai.com") || matches(L"chatgpt.com") || matches(L"oaistatic.com") || matches(L"oaiusercontent.com");
    case catalog::Claude: return matches(L"anthropic.com") || matches(L"claude.ai") || matches(L"claude.com") || matches(L"claudeusercontent.com");
    case catalog::Gemini: return matches(L"gemini.google.com") || matches(L"accounts.google.com") || matches(L"generativelanguage.googleapis.com");
    case catalog::Antigravity: return matches(L"antigravity.google") || matches(L"accounts.google.com") ||
                                  matches(L"generativelanguage.googleapis.com") || matches(L"cloudcode-pa.googleapis.com");
    default: return false;
    }
}

// Exits of the core that never use a node. COMPATIBLE stands in for a group without any node.
template<class Text> bool plain(const Text &exit) { return exit==L"DIRECT" || exit==L"COMPATIBLE"; }
// A direct exit can have any name, so the type counts. Asked only for an exit that an AI program
// uses for its own service, and remembered for a while. Kept in memory only.
struct Facts {
    std::function<int(const std::wstring&)> owner; // application whose folder holds this program, or -1
    std::map<std::wstring,std::pair<bool,ULONGLONG>,std::less<>> exits; // direct or not, valid until
    std::set<std::wstring> custom;                 // direct exits with a name of their own
    void forget() { exits.clear(); custom.clear(); }
    bool node(std::wstring_view name) const { // known to use a node
        const auto one=exits.find(name);
        return one!=exits.end() && !one->second.first && GetTickCount64()<one->second.second;
    }
    template<class Ask> bool direct(const std::wstring &name,Ask &ask) {
        const ULONGLONG now=GetTickCount64();
        const auto one=exits.find(name);
        if(one!=exits.end() && now<one->second.second) return one->second.first;
        bool found=false,known=false;
        try {
            const auto body=ask("/proxies/"+escape(winrt::to_string(name)));
            if(!body.empty()) {
                const auto type=winrt::Windows::Data::Json::JsonObject::Parse(winrt::to_hstring(body)).GetNamedString(L"type");
                found=type==L"Direct" || type==L"Compatible";
                known=true;
            }
        } catch(const winrt::hresult_error &) { } // unknown is not reported as direct
        if(exits.size()>=256) forget();
        exits[name]={found,now+(known && !found?60000:5000)};
        if(found) custom.insert(name); else custom.erase(name);
        return found;
    }
};

// -1 means unavailable. Parsing is transient. No addresses, program names or
// connection identifiers are copied to the report or written to disk.
template<class Ask> int connections(const std::string &body,Ask &ask,Facts *facts) {
    using namespace winrt::Windows::Data::Json;
    if(body.empty()) return -1;
    try {
        const auto root=JsonObject::Parse(winrt::to_hstring(body));
        const auto entries=root.GetNamedValue(L"connections");
        if(entries.ValueType()==JsonValueType::Null) return 0; // empty Go slice
        const auto list=entries.GetArray();
        bool invalid=false;
        for(const auto &value:list) {
            bool certain=true; // a broken row matters unless it names another exit
            try {
            const auto row=value.GetObject();
            const auto chain=row.GetNamedArray(L"chains");
            if(!chain.Size()) { invalid=true; continue; }
            const auto exit=chain.GetStringAt(0);
            if(exit.empty()) { invalid=true; continue; }
            certain=plain(exit);
            if(!certain && (!facts || facts->node(exit))) continue;
            const auto meta=row.GetNamedObject(L"metadata");
            const std::wstring host(meta.GetNamedString(L"host",L"").c_str()),sniffed(meta.GetNamedString(L"sniffHost",L"").c_str());
            const auto matches=[&](int app) { return service(app,host) || service(app,sniffed); };
            bool any=false;
            for(int i=0;i<catalog::AppCount && !any;++i) any=matches(i);
            if(!any) continue;
            std::wstring process(meta.GetNamedString(L"process",L"").c_str());
            if(process.empty()) {
                process=meta.GetNamedString(L"processPath",L"").c_str();
                process=process.substr(process.find_last_of(L"\\/")+1);
            }
            int app=catalog::named(process);
            if(app<0 && !process.empty()) app=catalog::named(process+L".exe");
            // A helper has a name of its own, but lies in a protected folder.
            if(app<0 && facts && facts->owner) app=facts->owner(meta.GetNamedString(L"processPath",L"").c_str());
            if(app<0 || !matches(app)) continue;
            if(certain || facts->direct(std::wstring(exit.c_str()),ask)) return 1;
            } catch(const winrt::hresult_error &) { invalid|=certain; }
        }
        return invalid?-1:0;
    } catch(const winrt::hresult_error &) { return -1; }
}

// ask(path) returns the body of a successful answer, or nothing. False: no usable answer.
// way.direct on entry is the previous decision. A Rule answer alone cannot clear it.
template<class Ask> bool read(Ask ask,Way &way,bool &adapter,bool inspect=false,bool held=false,bool confirm=false,
                               Facts *facts=nullptr) {
    // The built-in JSON reader understands reordered properties, whitespace, escapes and UTF-8.
    // Missing or invalid evidence must not silently become a non-direct decision.
    try {
        using namespace winrt::Windows::Data::Json;
        struct Apartment {
            Apartment() { winrt::init_apartment(winrt::apartment_type::multi_threaded); }
            ~Apartment() { winrt::uninit_apartment(); }
        };
        static thread_local Apartment apartment;
        (void)apartment;
        const auto parse=[&](const std::string &path) {
            return JsonObject::Parse(winrt::to_hstring(ask(path)));
        };
        // Asked ten times a second and nearly always the same: parse it only when it changed.
        static thread_local std::string seen;
        static thread_local JsonObject kept{nullptr};
        const std::string body=ask("/configs");
        if(!kept || body!=seen) { kept=JsonObject::Parse(winrt::to_hstring(body)); seen=body; }
        const auto settings=kept;
        const auto mode=settings.GetNamedString(L"mode");
        adapter=settings.GetNamedObject(L"tun").GetNamedBoolean(L"enable");
        Way now;
        now.observed=true;
        now.direct=mode==L"direct";
        now.rules=mode==L"rule";
        if(mode==L"global") {
            std::vector<std::string> visited;
            std::string name="GLOBAL";
            for(;;) {
                if(visited.size()>=12 || std::find(visited.begin(),visited.end(),name)!=visited.end()) return false;
                visited.push_back(name);
                const auto one=parse("/proxies/"+escape(name));
                const auto type=one.GetNamedString(L"type");
                if(type.empty()) return false;
                if(one.HasKey(L"now")) {
                    name=winrt::to_string(one.GetNamedString(L"now"));
                    if(name.empty()) return false;
                    continue;
                }
                if(type==L"Selector" || one.HasKey(L"all")) return false;
                now.direct=type==L"Direct" || type==L"Compatible";
                break;
            }
        } else if(!now.direct && mode!=L"rule") return false;
        now.inspected=now.direct || mode==L"global";
        now.rule=held;
        if(inspect && adapter && mode==L"rule") {
            const int evidence=connections(ask("/connections"),ask,facts);
            now.inspected=evidence>=0;
            if(evidence>0) now.rule=true;
            // Never release merely because blocking made the connections disappear.
            if(confirm && evidence==0) now.rule=false;
        }
        now.direct|=now.rule || (way.direct && !now.inspected);
        for(const wchar_t *key:{L"port",L"socks-port",L"mixed-port"}) {
            if(!settings.HasKey(key)) continue;
            const double port=settings.GetNamedNumber(key);
            if(!(port>=0 && port<=65535) || port!=static_cast<UINT16>(port)) return false;
            if(port!=0) now.listeners.push_back(static_cast<UINT16>(port));
        }
        std::sort(now.listeners.begin(),now.listeners.end());
        now.listeners.erase(std::unique(now.listeners.begin(),now.listeners.end()),now.listeners.end());
        if(now.direct || !adapter) now.ports=now.listeners;
        way=now;
        return true;
    } catch(const winrt::hresult_error &) { return false; }
}

// Whoever made the pipe learns who asks, but cannot act as this service. Between two clients
// the pipe is busy for a moment. That is no missing answer.
inline HANDLE open(const std::wstring &name,ULONGLONG end) {
    const auto path=L"\\\\.\\pipe\\"+name;
    for(;;) {
        const HANDLE pipe=CreateFileW(path.c_str(),GENERIC_READ|GENERIC_WRITE,0,nullptr,OPEN_EXISTING,
            FILE_FLAG_OVERLAPPED|SECURITY_SQOS_PRESENT|SECURITY_IDENTIFICATION,nullptr);
        if(pipe!=INVALID_HANDLE_VALUE || GetLastError()!=ERROR_PIPE_BUSY) return pipe;
        const ULONGLONG now=GetTickCount64();
        if(now>=end || !WaitNamedPipeW(path.c_str(),static_cast<DWORD>(end-now))) return INVALID_HANDLE_VALUE;
    }
}
// One request. Everything together ends at the given time, also when the other side hangs.
inline std::string request(const std::wstring &name,const std::string &what,ULONGLONG end) {
    if(GetTickCount64()>=end) return "";
    const HANDLE pipe=open(name,end);
    if(pipe==INVALID_HANDLE_VALUE) return "";
    std::string all;
    bool whole=false;
    const HANDLE done=CreateEventW(nullptr,TRUE,FALSE,nullptr);
    if(done) {
        const auto finish=[&](OVERLAPPED &work,BOOL started,DWORD &size) {
            size=0;
            if(!started && GetLastError()!=ERROR_IO_PENDING) return false;
            const ULONGLONG now=GetTickCount64();
            if(WaitForSingleObject(done,now<end?static_cast<DWORD>(end-now):0)!=WAIT_OBJECT_0) CancelIoEx(pipe,&work);
            return GetOverlappedResult(pipe,&work,&size,TRUE)!=0; // the buffer is free again in any case
        };
        const std::string ask="GET "+what+" HTTP/1.0\r\nHost: localhost\r\n\r\n";
        OVERLAPPED work={};
        work.hEvent=done;
        DWORD size=0;
        BOOL started=WriteFile(pipe,ask.data(),static_cast<DWORD>(ask.size()),nullptr,&work);
        bool ok=finish(work,started,size) && size==ask.size();
        std::vector<char> part(16384);
        while(ok && all.size()<(what=="/connections" ? (8u<<20) : (1u<<20))) {
            work={};
            work.hEvent=done;
            ResetEvent(done);
            started=ReadFile(pipe,part.data(),static_cast<DWORD>(part.size()),nullptr,&work);
            ok=finish(work,started,size);
            if(ok && size) { all.append(part.data(),size); continue; }
            whole=ok || GetLastError()==ERROR_BROKEN_PIPE;
            break;
        }
        CloseHandle(done);
    }
    CloseHandle(pipe);
    const size_t body=all.find("\r\n\r\n");
    if(!whole || body==std::string::npos || (all.compare(0,12,"HTTP/1.0 200") && all.compare(0,12,"HTTP/1.1 200"))) return "";
    return all.substr(body+4);
}

// Numbers for the local history, never a reason to block or to open. A core that does not look up
// programs in Direct mode leaves the name out. Such a connection is counted as what it is: unknown.
struct Exits {
    unsigned own=0;     // an AI process to its own service, without a node
    unsigned other=0;   // an AI process to anything else, which includes the local network
    unsigned foreign=0; // another program to an AI service: a browser, a script
    unsigned unnamed=0; // an AI service, program unknown
    bool any() const { return own || other || foreign || unnamed; }
    void add(const Exits &o) { own+=o.own; other+=o.other; foreign+=o.foreign; unnamed+=o.unnamed; }
};
// What the core reports about new connections, right after they were made.
struct Hint {
    bool mode=false;   // no rule was used, so the mode has to be asked for
    bool direct=false; // a rule sent an AI process to its own service without a node
    bool look=false;   // perhaps so: a helper, or an exit with a name of its own. The list decides
    Exits exits;
};
// One line of its log: "[TCP] address(process) --> host:port match Rule(..) using Group[Exit]".
// Without a rule the mode decided. Nothing of the text is kept.
inline void hear(const std::string &line,Hint &hint,const std::set<std::wstring> *custom=nullptr) {
    if(line.find("DIRECT")==std::string::npos && line.find("GLOBAL")==std::string::npos && line.find("COMPATIBLE")==std::string::npos &&
       (!custom || std::none_of(custom->begin(),custom->end(),[&](const std::wstring &name) { return line.find(winrt::to_string(name))!=std::string::npos; }))) return; // nearly all of them
    using namespace winrt::Windows::Data::Json;
    try {
        const std::wstring text(JsonObject::Parse(winrt::to_hstring(line)).GetNamedString(L"payload").c_str());
        if(!catalog::starts(text,L"[TCP] ") && !catalog::starts(text,L"[UDP] ")) return;
        const size_t arrow=text.find(L" --> "),by=text.rfind(L" using ");
        if(arrow==std::wstring::npos || by==std::wstring::npos || by<arrow+5) return;
        const auto exit=text.substr(by+7);
        auto host=text.substr(arrow+5,by-arrow-5);
        const size_t space=host.find(L' ');
        const bool ruled=space!=std::wstring::npos;
        if(!ruled) hint.mode|=exit==L"DIRECT" || exit==L"GLOBAL";
        const auto ends=[&](const std::wstring &name) { // alone, or as "Group[name]"
            const std::wstring last=L"["+name+L"]";
            return exit==name || (exit.size()>=last.size() && !exit.compare(exit.size()-last.size(),last.size(),last));
        };
        const bool sure=ends(L"DIRECT") || ends(L"COMPATIBLE");
        if(!sure && (!custom || std::none_of(custom->begin(),custom->end(),ends))) return;
        const auto from=text.substr(0,arrow);
        const size_t open=from.find(L'('),close=from.rfind(L')');
        std::wstring process;
        if(open!=std::wstring::npos && close!=std::wstring::npos && close>open) process=from.substr(open+1,close-open-1);
        process=process.substr(0,process.rfind(L", uid="));
        int app=process.empty()?-1:catalog::named(process);
        if(app<0 && !process.empty()) app=catalog::named(process+L".exe");
        host=host.substr(0,space);
        host=host.substr(0,host.rfind(L':'));
        if(app>=0) {
            const bool own=service(app,host);
            ++(own?hint.exits.own:hint.exits.other);
            hint.direct|=own && ruled && sure;
            hint.look|=own && ruled && !sure;
            return;
        }
        // Everyone signs in to Google there, so without an AI process it says nothing.
        if(catalog::lower(host)==L"accounts.google.com") return;
        for(int i=0;i<catalog::AppCount;++i) if(service(i,host)) {
            ++(process.empty()?hint.exits.unnamed:hint.exits.foreign);
            hint.look|=ruled && !process.empty();
            break;
        }
    } catch(const winrt::hresult_error &) { } // the regular checks remain
}
// The log as the core sends it, whatever level it writes itself. One open pipe and no thread. It
// makes a check come earlier and replaces none: a lost line or a silent core changes nothing.
class Feed {
    std::wstring name;
    HANDLE pipe=INVALID_HANDLE_VALUE,ready=CreateEventW(nullptr,TRUE,FALSE,nullptr);
    OVERLAPPED work={};
    std::vector<char> part;
    std::string rest;
    bool headed=false;
    ULONGLONG retry=0;
    bool listen() {
        work={};
        work.hEvent=ready;
        ResetEvent(ready);
        return ReadFile(pipe,part.data(),static_cast<DWORD>(part.size()),nullptr,&work) || GetLastError()==ERROR_IO_PENDING;
    }
    void shut() { CloseHandle(pipe); pipe=INVALID_HANDLE_VALUE; headed=false; rest.clear(); }
public:
    unsigned long long heard=0;
    const std::set<std::wstring> *custom=nullptr;
    Feed()=default;
    Feed(const Feed&)=delete;
    Feed &operator=(const Feed&)=delete;
    ~Feed() { close(); if(ready) CloseHandle(ready); }
    void close() {
        if(pipe==INVALID_HANDLE_VALUE) return;
        DWORD size=0;
        CancelIoEx(pipe,&work);
        GetOverlappedResult(pipe,&work,&size,TRUE); // the buffer is free again
        shut();
    }
    bool live() const { return pipe!=INVALID_HANDLE_VALUE && headed; }
    HANDLE signal() const { return pipe==INVALID_HANDLE_VALUE?nullptr:ready; }
    // Follow the core that owns the adapter. An empty name is a moment without an answer.
    void follow(const std::wstring &core) {
        const ULONGLONG now=GetTickCount64();
        if(core.empty() || !ready || (pipe!=INVALID_HANDLE_VALUE && core==name) || now<retry) return;
        close();
        retry=now+5000;
        name=core;
        part.resize(16384);
        pipe=open(name,now+100);
        if(pipe==INVALID_HANDLE_VALUE) return;
        const std::string ask="GET /logs?level=info HTTP/1.0\r\nHost: localhost\r\n\r\n";
        work={};
        work.hEvent=ready;
        ResetEvent(ready);
        DWORD size=0;
        const BOOL started=WriteFile(pipe,ask.data(),static_cast<DWORD>(ask.size()),nullptr,&work);
        if(!started && GetLastError()!=ERROR_IO_PENDING) { shut(); return; }
        if(WaitForSingleObject(ready,100)!=WAIT_OBJECT_0) CancelIoEx(pipe,&work);
        if(!GetOverlappedResult(pipe,&work,&size,TRUE) || size!=ask.size() || !listen()) shut();
    }
    // Only after the signal. An ended or strange stream is closed and tried again later.
    Hint take() {
        Hint hint;
        DWORD size=0;
        const bool ok=GetOverlappedResult(pipe,&work,&size,FALSE)!=0;
        if(!ok && GetLastError()==ERROR_IO_INCOMPLETE) return hint;
        if(!ok || !size) { shut(); return hint; }
        rest.append(part.data(),size);
        if(!headed) {
            const size_t body=rest.find("\r\n\r\n");
            if(body!=std::string::npos) {
                if(rest.compare(0,12,"HTTP/1.0 200") && rest.compare(0,12,"HTTP/1.1 200")) { shut(); retry=GetTickCount64()+60000; return hint; }
                rest.erase(0,body+4);
                headed=true;
            }
        }
        if(headed) {
            size_t from=0;
            for(size_t end;(end=rest.find('\n',from))!=std::string::npos;from=end+1) { ++heard; hear(rest.substr(from,end-from),hint,custom); }
            rest.erase(0,from);
        }
        if(rest.size()>(1u<<20) || !listen()) shut();
        return hint;
    }
};

class Core {
    std::wstring known; // the pipe that answered last
    bool missed=false;   // one silent moment, not reported yet
    ULONGLONG nextInspect=0,quiet=0;
    bool spoke=false;    // a pipe of a core exists, or did since the adapter came up
    // The list of connections is by far the largest answer. While the core reports every new
    // connection by itself, the list only confirms that nothing was missed.
    template<class Query> bool ask(Query &query,const std::wstring &name,Way &answer,bool &adapter,ULONGLONG end,bool confirm,bool evidence) {
        answer.direct=way.direct;
        const bool inspect=name!=known || !pushed || confirm || evidence || (way.direct && !way.rule) || !way.observed || !way.inspected || !way.rules || GetTickCount64()>=nextInspect;
        if(!read([&](const std::string &what) { return query(name,what,end); },answer,adapter,inspect,way.rule || evidence,confirm && !evidence,&facts)) return false;
        if(!answer.rules) return true;
        if(inspect) nextInspect=GetTickCount64()+Inspect;
        else if(adapter) answer.inspected=true; // by the last list, and by every line since
        return true;
    }
public:
    static constexpr ULONGLONG Inspect=2000;
    bool pushed=false; // a feed of new connections is open
    Facts facts;
    // Some clients give their core no pipe. Then nobody can ask it, which is a limit and no fault.
    bool absent=false;
    void look() { nextInspect=0; } // read the list with the next question
    const std::wstring &name() const { return known; }
    static std::vector<std::wstring> pipes() {
        std::vector<std::wstring> out;
        WIN32_FIND_DATAW item;
        const HANDLE list=FindFirstFileW(L"\\\\.\\pipe\\*",&item);
        if(list==INVALID_HANDLE_VALUE) return out;
        do {
            std::wstring name=item.cFileName,folded=name;
            CharLowerBuffW(&folded[0],static_cast<DWORD>(folded.size()));
            if(folded.find(L"mihomo")!=std::wstring::npos) out.push_back(name);
        } while(out.size()<8 && FindNextFileW(list,&item));
        FindClose(list);
        return out;
    }
    Way way;
    // A matching rule report is already positive evidence. Do not wait for another pipe
    // round trip before the first block. The full refresh will update the port list.
    void latch() {
        way.rule=way.direct=true;
        if(!way.listeners.empty()) way.ports=way.listeners;
    }
    // Losing a pipe is not evidence that the core stopped using Direct.
    // Only a fresh answer from the TUN owner can lift a previous Direct decision.
    // Every pipe has its own share of the time, so one that hangs cannot hide the others.
    // With a tunnel up, ignore disabled cores unless the last owner just withdrew it.
    // evidence: the core reported a direct connection of an AI application. It counts even when
    // that connection is over or the core does not answer now.
    bool refresh(bool present,bool adapterChanged=false,bool confirm=false,bool evidence=false) {
        return refreshFrom(request,pipes,present,adapterChanged,confirm,evidence);
    }
    template<class Query,class List> bool refreshFrom(Query query,List list,bool present,bool adapterChanged=false,
                                                     bool confirm=false,bool evidence=false) {
        const ULONGLONG begin=GetTickCount64(),end=begin+800;
        Way now=way,other;
        now.observed=false;
        bool adapter=false;
        const std::wstring previous=known;
        if(adapterChanged || !present) { spoke=false; quiet=begin; facts.forget(); }
        const bool answered=!known.empty() && ask(query,known,other,adapter,begin+500,confirm,evidence);
        bool heard=answered;
        spoke|=answered;
        if(answered && adapter) now=other;
        else {
            // Keep asking a silent owner by name. A disabled neighbour must not
            // replace its known ports. An enabled owner always takes precedence.
            if(adapterChanged) now.withdrawn=false;
            const auto disabled=[&](const std::wstring &name) {
                const bool owner=name==previous && !adapterChanged && (way.observed || way.withdrawn);
                if((present && !owner) || (!known.empty() && name!=known)) return;
                now=other;
                now.withdrawn=present;
                now.observed=false;
                known=name;
            };
            if(answered) disabled(previous);
            const auto names=list();
            spoke|=!names.empty();
            for(const auto &name:names) {
                if(name==previous || GetTickCount64()>=end) continue;
                if(!ask(query,name,other,adapter,std::min(end,GetTickCount64()+250),confirm,evidence)) continue;
                heard|=adapter || !present;
                if(!adapter) { disabled(name); continue; }
                now=other;
                known=name;
                break;
            }
        }
        now.settle(way,present,evidence);
        // A core that is busy for a moment is asked again before anyone is alarmed. This
        // concerns the report only: the decision itself stays as it was in either case.
        if(!now.observed) now.inspected=false;
        if(heard || adapterChanged) missed=false;
        else if(way.observed && !missed) { missed=true; now.observed=true; now.inspected=way.inspected; }
        const bool silent=present && !spoke && begin-quiet>=10000; // a pipe can come later than the adapter
        const bool changed=!(now==way) || silent!=absent;
        way=now;
        absent=silent;
        return changed;
    }
};

}
