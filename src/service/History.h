// Only counters, UTC and fixed event names. No paths, addresses, hostnames,
// pipe replies, application names or identifiers are accepted as event data.
#pragma once
#include <windows.h>
#include <string>
#include <cstdio>
#include <ctime>

namespace history {
inline constexpr wchar_t Key[]=LR"(SYSTEM\CurrentControlSet\Services\AILatch)";
inline bool enabled() {
    DWORD value=0,size=sizeof value;
    return !RegGetValueW(HKEY_LOCAL_MACHINE,Key,L"LocalHistory",RRF_RT_REG_DWORD,nullptr,&value,&size) && value==1;
}
class Log {
    std::wstring dir;
    long long day=-1;
    std::string last;
    std::wstring path(long long date) const {
        return dir+L"events-"+std::to_wstring(date%7)+L".log";
    }
    void rotate(long long today) {
        for(int i=0;i<7;++i) {
            const auto name=path(today-i);
            WIN32_FILE_ATTRIBUTE_DATA a={};
            if(!GetFileAttributesExW(name.c_str(),GetFileExInfoStandard,&a)) continue;
            const auto fileDay=static_cast<long long>((static_cast<ULONGLONG>(a.ftLastWriteTime.dwHighDateTime)<<32 |
                a.ftLastWriteTime.dwLowDateTime)/864000000000ULL)-134774;
            if(fileDay!=today-i) DeleteFileW(name.c_str());
        }
        day=today;
    }
public:
    explicit Log(const std::wstring &folder):dir(folder) {}
    void update(const char *state,int filters,int repairs,bool seen,bool watching,bool incomplete,
                bool catalogsChanged,bool adapterChanged,LONG events) {
        const long long today=static_cast<long long>(time(nullptr))/86400;
        if(day!=today) rotate(today);
        if(!enabled()) { last.clear(); return; }
        char body[192]={};
        snprintf(body,sizeof body,"%s filters=%d repairs=%d observed=%d watching=%d incomplete=%d",
                 state,filters,repairs,seen,watching,incomplete);
        if(last==body && !catalogsChanged && !adapterChanged && !events) return;
        SYSTEMTIME t={};
        GetSystemTime(&t);
        char line[384]={};
        int size=snprintf(line,sizeof line,"%04d-%02d-%02dT%02d:%02d:%02dZ %s%s%s%s%s%s%s%s%s\r\n",
            t.wYear,t.wMonth,t.wDay,t.wHour,t.wMinute,t.wSecond,body,
            catalogsChanged?" coverage-change":"",adapterChanged?" adapter-change":"",
            events&1?" sleep":"",events&2?" wake":"",events&4?" session-change":"",
            events&8?" network-change":"",events&16?" clock-change":"",events&32?" history-on":"");
        if(size<=0 || size>=static_cast<int>(sizeof line)) return;
        HANDLE file=CreateFileW(path(today).c_str(),FILE_APPEND_DATA|FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_DELETE,
                                 nullptr,OPEN_ALWAYS,FILE_ATTRIBUTE_NORMAL|FILE_FLAG_OPEN_REPARSE_POINT,nullptr);
        if(file==INVALID_HANDLE_VALUE) return;
        LARGE_INTEGER length={};
        DWORD bytes=0;
        if(GetFileSizeEx(file,&length) && length.QuadPart+size<=65536 &&
           WriteFile(file,line,static_cast<DWORD>(size),&bytes,nullptr) && bytes==static_cast<DWORD>(size)) last=body;
        CloseHandle(file);
    }
};
}
