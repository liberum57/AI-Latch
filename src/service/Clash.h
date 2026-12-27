// Asks the proxy core whether it still uses a node. The rules end at its adapter, so only the
// core knows. Asked over its local pipe: no network, no password, read only. The answer can
// close the way out, never open it. A core without such a pipe is treated as before.
#pragma once
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <algorithm>
#include <cstdlib>
#include <string>
#include <vector>

namespace clash {

struct Way {
    bool direct=false;         // everything leaves without a node
    std::vector<UINT16> ports; // the local proxy ports, which lead the same way. Only while direct
    bool operator==(const Way &o) const { return direct==o.direct && ports==o.ports; }
};

// The core writes compact JSON. These read one plain value and need no parser.
inline std::string text(const std::string &json,const std::string &key) {
    const std::string start="\""+key+"\":\"";
    size_t from=json.find(start);
    if(from==std::string::npos) return "";
    from+=start.size();
    const size_t end=json.find('"',from);
    if(end==std::string::npos) return "";
    const std::string value=json.substr(from,end-from);
    return value.find('\\')==std::string::npos?value:""; // an escaped name cannot be followed
}
inline UINT16 port(const std::string &json,const std::string &key) {
    const std::string start="\""+key+"\":";
    const size_t from=json.find(start);
    const unsigned long value=from==std::string::npos?0:strtoul(json.c_str()+from+start.size(),nullptr,10);
    return value<65536?static_cast<UINT16>(value):0;
}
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
    const std::string settings=ask("/configs"),mode=text(settings,"mode");
    if(mode.empty()) return false;
    adapter=settings.find("\"tun\":{\"enable\":true")!=std::string::npos;
    Way now;
    now.direct=mode=="direct";
    if(mode=="global") {
        // Follow the choice of the one group that counts, through groups inside groups.
        std::string name="GLOBAL";
        for(int i=0;i<6 && !name.empty();++i) {
            const std::string one=ask("/proxies/"+escape(name));
            if(one.empty()) return false;
            name=text(one,"now");
            if(name.empty()) now.direct=text(one,"type")=="Direct";
        }
    }
    if(now.direct) for(const char *key:{"port","socks-port","mixed-port"})
        if(const UINT16 p=port(settings,key)) now.ports.push_back(p);
    std::sort(now.ports.begin(),now.ports.end());
    now.ports.erase(std::unique(now.ports.begin(),now.ports.end()),now.ports.end());
    way=now;
    return true;
}

// One request. Everything together ends at the given time, also when the other side hangs.
inline std::string request(const std::wstring &name,const std::string &what,ULONGLONG end) {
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
    static bool ask(const std::wstring &name,Way &way,bool &adapter,ULONGLONG end) {
        return read([&](const std::string &what) { return request(name,what,end); },way,adapter);
    }
    static std::vector<std::wstring> pipes() {
        std::vector<std::wstring> out;
        WIN32_FIND_DATAW item;
        const HANDLE list=FindFirstFileW(L"\\\\.\\pipe\\*",&item);
        if(list==INVALID_HANDLE_VALUE) return out;
        do {
            std::wstring name=item.cFileName,folded=name;
            CharLowerBuffW(&folded[0],static_cast<DWORD>(folded.size()));
            if(folded.find(L"mihomo")!=std::wstring::npos) out.push_back(name);
        } while(out.size()<4 && FindNextFileW(list,&item));
        FindClose(list);
        return out;
    }
public:
    Way way;
    // True when the answer changed. No answer keeps the last one, no pipe forgets it.
    bool refresh() {
        const ULONGLONG end=GetTickCount64()+800;
        Way now=way,other;
        bool adapter=false,found=!known.empty() && ask(known,now,adapter,end) && adapter;
        if(!found) {
            const auto all=pipes();
            known.clear();
            if(all.empty()) now=Way();
            // The core with the adapter counts. Without one, any core that answers.
            for(const auto &name:all) {
                if(!ask(name,other,adapter,end)) continue;
                if(adapter || known.empty()) { now=other; known=name; }
                if(adapter) break;
            }
        }
        const bool changed=!(now==way);
        way=now;
        return changed;
    }
};

}
