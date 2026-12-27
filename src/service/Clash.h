// Asks the proxy core whether it still uses a node. The rules end at its adapter, so only the
// core knows. Asked over its local pipe: no network, no password, read only. The answer can
// close the way out, never open it. A core without such a pipe is treated as before.
#pragma once
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <algorithm>
#include <winrt/Windows.Foundation.h>
#include <winrt/Windows.Foundation.Collections.h>
#include <winrt/Windows.Data.Json.h>
#pragma comment(lib,"windowsapp.lib")
#include <string>
#include <vector>

namespace clash {

struct Way {
    bool observed=false;       // fresh evidence from the active core
    bool direct=false;         // everything leaves without a node
    std::vector<UINT16> ports; // the local proxy ports, which lead the same way. Only while direct
    bool operator==(const Way &o) const { return observed==o.observed && direct==o.direct && ports==o.ports; }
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
// ask(path) returns the body of a successful answer, or nothing. False: no usable answer.
template<class Ask> bool read(Ask ask,Way &way,bool &adapter) {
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
        while(ok && all.size()<(1u<<20)) {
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
    static bool ask(const std::wstring &name,Way &way,bool &adapter,ULONGLONG end) {
        return read([&](const std::string &what) { return request(name,what,end); },way,adapter);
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
    bool refresh(bool present,bool adapterChanged=false) {
        const ULONGLONG begin=GetTickCount64(),end=begin+800;
        Way now=way,other;
        now.observed=false;
        bool adapter=false;
        const std::wstring previous=known;
        const bool answered=!known.empty() && ask(known,other,adapter,begin+500);
        bool heard=answered;
        if(answered && adapter) now=other;
        else {
            known.clear();
            // With TUN disabled, a Direct core may still expose a local proxy.
            // Keep its port block unless a TUN owner answers authoritatively.
            if(answered && other.direct) { now=other; now.observed=false; }
            for(const auto &name:pipes()) {
                if(name==previous || GetTickCount64()>=end) continue;
                if(!ask(name,other,adapter,std::min(end,GetTickCount64()+250))) continue;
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
        if(heard || adapterChanged) missed=false;
        else if(way.observed && !missed) { missed=true; now.observed=true; }
        const bool changed=!(now==way);
        way=now;
        return changed;
    }
};

}
