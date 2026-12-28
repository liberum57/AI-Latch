// Only counters, UTC and fixed event names. No paths, addresses, hostnames,
// pipe replies, application names or identifiers are accepted as event data.
#pragma once
#include <windows.h>
#include <string>
#include <cstdio>
#include <ctime>
#include <utility>

namespace history {
inline constexpr wchar_t Key[]=LR"(SYSTEM\CurrentControlSet\Services\AILatch)";
inline bool enabled() {
    DWORD value=0,size=sizeof value;
    return !RegGetValueW(HKEY_LOCAL_MACHINE,Key,L"LocalHistory",RRF_RT_REG_DWORD,nullptr,&value,&size) && value==1;
}
// Enough for a day with many changes. Seven days stay below 7 MiB.
inline constexpr long long Most=1024*1024;
class Log {
    std::wstring dir;
    long long full=-1; // the day whose file ends with the mark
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
        if(last==body && !catalogsChanged && !adapterChanged && !(events&~8)) {
            // Windows reports hundreds a day while nothing changes for us. Only their number is of use.
            if(events) ++network;
            return;
        }
        char line[320]={};
        const int size=snprintf(line,sizeof line,"%s%s%s%s%s%s%s%s%s",body,
            catalogsChanged?" coverage-change":"",adapterChanged?" adapter-change":"",
            events&1?" sleep":"",events&2?" wake":"",events&4?" session-change":"",
            events&8?" network-change":"",events&16?" clock-change":"",events&32?" history-on":"");
        if(size>0 && size<static_cast<int>(sizeof line) && write(line)) last=body;
    }
    // Times and counters of the service itself, in words of its own.
    void note(const char *text) {
        const long long today=static_cast<long long>(time(nullptr))/86400;
        if(day!=today) rotate(today);
        if(enabled()) write(text);
    }
    unsigned quiet() { return std::exchange(network,0u); } // network changes without a line
    // A full file says so in its last line. Without it, silence would look like a quiet day.
    bool write(const char *text) {
        const long long today=static_cast<long long>(time(nullptr))/86400;
        if(full==today) return false;
        if(append(today,text,Most-128)) return true;
        const auto name=path(today);
        WIN32_FILE_ATTRIBUTE_DATA a={};
        if(GetFileAttributesExW(name.c_str(),GetFileExInfoStandard,&a) && !a.nFileSizeHigh && a.nFileSizeLow>Most-128-384) {
            full=today;
            append(today,"full, nothing more until the next UTC day",Most);
        }
        return false;
    }
private:
    unsigned network=0;
    bool append(long long today,const char *text,long long limit) {
        SYSTEMTIME t={};
        GetSystemTime(&t);
        char line[384]={};
        const int size=snprintf(line,sizeof line,"%04d-%02d-%02dT%02d:%02d:%02d.%03dZ %s\r\n",
            t.wYear,t.wMonth,t.wDay,t.wHour,t.wMinute,t.wSecond,t.wMilliseconds,text);
        if(size<=0 || size>=static_cast<int>(sizeof line)) return false;
        HANDLE file=CreateFileW(path(today).c_str(),FILE_APPEND_DATA|FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_DELETE,
                                 nullptr,OPEN_ALWAYS,FILE_ATTRIBUTE_NORMAL|FILE_FLAG_OPEN_REPARSE_POINT,nullptr);
        if(file==INVALID_HANDLE_VALUE) return false;
        LARGE_INTEGER length={};
        DWORD bytes=0;
        const bool ok=GetFileSizeEx(file,&length) && length.QuadPart+size<=limit &&
           WriteFile(file,line,static_cast<DWORD>(size),&bytes,nullptr) && bytes==static_cast<DWORD>(size);
        CloseHandle(file);
        return ok;
    }
};
}
