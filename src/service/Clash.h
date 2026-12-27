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
#include <string>
#include <vector>

namespace clash {

struct Way {
    bool observed=false;       // fresh evidence from the active core
    bool direct=false;         // the protected applications must be offline
    bool rule=false;           // a matching direct connection needs explicit acknowledgement
    bool inspected=false;      // a readable connections snapshot or a whole-core decision
    std::vector<UINT16> ports; // the local proxy ports, which lead the same way. Only while direct
    bool operator==(const Way &o) const { return observed==o.observed && direct==o.direct && rule==o.rule && inspected==o.inspected && ports==o.ports; }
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

// -1 means unavailable. Parsing is transient. No addresses, program names or
// connection identifiers are copied to the report or written to disk.
inline int connections(const std::string &body) {
    using namespace winrt::Windows::Data::Json;
    if(body.empty()) return -1;
    try {
        const auto root=JsonObject::Parse(winrt::to_hstring(body));
        const auto entries=root.GetNamedValue(L"connections");
        if(entries.ValueType()==JsonValueType::Null) return 0; // empty Go slice
        const auto list=entries.GetArray();
        bool invalid=false;
        for(const auto &value:list) try {
            const auto row=value.GetObject();
            const auto chain=row.GetNamedArray(L"chains");
            if(!chain.Size() || chain.GetStringAt(0)!=L"DIRECT") continue;
            const auto meta=row.GetNamedObject(L"metadata");
            std::wstring process(meta.GetNamedString(L"process",L"").c_str());
            if(process.empty()) {
                process=meta.GetNamedString(L"processPath",L"").c_str();
                process=process.substr(process.find_last_of(L"\\/")+1);
            }
            int app=catalog::named(process);
            if(app<0 && !process.empty()) app=catalog::named(process+L".exe");
            if(app<0) continue;
            if(service(app,meta.GetNamedString(L"host",L"").c_str()) ||
               service(app,meta.GetNamedString(L"sniffHost",L"").c_str())) return 1;
        } catch(const winrt::hresult_error &) { invalid=true; }
        return invalid?-1:0;
    } catch(const winrt::hresult_error &) { return -1; }
}

// ask(path) returns the body of a successful answer, or nothing. False: no usable answer.
template<class Ask> bool read(Ask ask,Way &way,bool &adapter,bool inspect=false,bool held=false,bool confirm=false) {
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
        const auto settings=parse("/configs");
        const auto mode=settings.GetNamedString(L"mode");
        adapter=settings.GetNamedObject(L"tun").GetNamedBoolean(L"enable");
        Way now;
        now.observed=true;
        now.direct=mode==L"direct";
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
                now.direct=type==L"Direct";
                break;
            }
        } else if(!now.direct && mode!=L"rule") return false;
        now.inspected=now.direct || mode==L"global";
        now.rule=held;
        if(inspect && adapter && mode==L"rule") {
            const int evidence=connections(ask("/connections"));
            now.inspected=evidence>=0;
            if(evidence>0) now.rule=true;
            // Never release merely because blocking made the connections disappear.
            if(confirm && evidence==0) now.rule=false;
        }
        now.direct|=now.rule;
        if(now.direct) for(const wchar_t *key:{L"port",L"socks-port",L"mixed-port"}) {
            if(!settings.HasKey(key)) continue;
            const double port=settings.GetNamedNumber(key);
            if(!(port>=0 && port<=65535) || port!=static_cast<UINT16>(port)) return false;
            if(port!=0) now.ports.push_back(static_cast<UINT16>(port));
        }
        std::sort(now.ports.begin(),now.ports.end());
        now.ports.erase(std::unique(now.ports.begin(),now.ports.end()),now.ports.end());
        way=now;
        return true;
    } catch(const winrt::hresult_error &) { return false; }
}

// One request. Everything together ends at the given time, also when the other side hangs.
inline std::string request(const std::wstring &name,const std::string &what,ULONGLONG end) {
    if(GetTickCount64()>=end) return "";
    // Whoever made the pipe learns who asks, but cannot act as this service.
    const HANDLE pipe=CreateFileW((L"\\\\.\\pipe\\"+name).c_str(),GENERIC_READ|GENERIC_WRITE,0,nullptr,OPEN_EXISTING,
        FILE_FLAG_OVERLAPPED|SECURITY_SQOS_PRESENT|SECURITY_IDENTIFICATION,nullptr);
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

class Core {
    std::wstring known; // the pipe that answered last
    bool missed=false;   // one silent moment, not reported yet
    bool ask(const std::wstring &name,Way &answer,bool &adapter,ULONGLONG end,bool confirm) {
        return read([&](const std::string &what) { return request(name,what,end); },answer,adapter,true,way.rule,confirm);
    }
public:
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
    // Losing a pipe is not evidence that the core stopped using Direct.
    // Only a fresh answer from the TUN owner can lift a previous Direct decision.
    // Every pipe has its own share of the time, so one that hangs cannot hide the others.
    // present: a tunnel is up. Then a core without one has no say, however it is set itself.
    bool refresh(bool present,bool adapterChanged=false,bool confirm=false) {
        const ULONGLONG begin=GetTickCount64(),end=begin+800;
        Way now=way,other;
        now.observed=false;
        bool adapter=false;
        const std::wstring previous=known;
        const bool answered=!known.empty() && ask(known,other,adapter,begin+500,confirm);
        bool heard=answered;
        if(answered && adapter) now=other;
        else {
            known.clear();
            // With TUN disabled, a Direct core may still expose a local proxy.
            // Keep its port block unless a TUN owner answers authoritatively.
            if(answered && other.direct && !way.rule) { now=other; now.observed=false; }
            for(const auto &name:pipes()) {
                if(name==previous || GetTickCount64()>=end) continue;
                if(!ask(name,other,adapter,std::min(end,GetTickCount64()+250),confirm)) continue;
                heard|=adapter || !present;
                if(!adapter) {
                    if(!present && other.direct && !now.direct) { now=other; now.observed=false; }
                    continue;
                }
                now=other;
                known=name;
                break;
            }
        }
        // A core that is busy for a moment is asked again before anyone is alarmed. This
        // concerns the report only: the decision itself stays as it was in either case.
        if(!now.observed) now.inspected=false;
        if(heard || adapterChanged) missed=false;
        else if(way.observed && !missed) { missed=true; now.observed=true; now.inspected=way.inspected; }
        const bool changed=!(now==way);
        way=now;
        return changed;
    }
};

}
