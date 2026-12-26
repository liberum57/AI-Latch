// Pure path decisions plus temporary directories. No WFP handle is opened.
#include "Catalog.h"
#include <cstdio>
static int failures=0;
static void expect(bool ok,const char *what) { if(!ok) { ++failures; printf("FAIL %s\n",what); } }
int wmain() {
    using namespace catalog;
    const std::wstring v=L"\\device\\harddiskvolume3\\";
    expect(acceptable(v+L"program files\\windowsapps\\openai.",false),"package prefix");
    expect(acceptable(v+L"windowsapps\\claude_",false),"package on another volume");
    expect(acceptable(v+L"users\\a\\appdata\\local\\google\\gemini\\",true),"user application");
    expect(acceptable(v+L"apps\\antigravity\\",false),"custom location");
    expect(acceptable(v+L"users\\a\\appdata\\local\\microsoft\\winget\\packages\\openai.",true),"winget package");
    expect(acceptable(v+L"users\\a\\.local\\bin\\claude.exe",true),"single program");
    for(const wchar_t *bad:{L"windows\\system32\\",L"windows\\",L"program files\\",L"program files\\windowsapps\\",
            L"windowsapps\\",L"apps\\",L"x",L"",L"users\\a\\",L"users\\a\\appdata\\local\\",L"users\\a\\appdata\\local\\programs\\",
            L"users\\a\\.local\\bin\\",L"users\\a\\documents\\",L"apps\\..\\windows\\"})
        expect(!acceptable(v+bad,false),"shared location rejected");
    expect(!acceptable(v+L"program files\\google\\chrome\\",true),"user entry cannot name a machine program");
    expect(!acceptable(L"c:\\apps\\claude\\",false),"native path required");
    auto s=span(Claude,v+L"Apps\\Claude\\");
    expect(s.low==v+L"apps\\claude\\" && s.high==v+L"apps\\claude]","half open range");
    std::set<Span> all{span(Claude,v+L"a\\claude"),span(Claude,v+L"a\\claude\\x\\"),span(Gemini,v+L"a\\gemini\\")};
    auto small=reduce(all);
    expect(small.size()==2,"nested range removed");
    expect(find(small,v+L"A\\Claude-2\\New Helper.exe")==Claude,"unseen version");
    expect(find(small,v+L"a\\claud\\x.exe")<0 && find(small,v+L"b\\gemini\\x.exe")<0,"other programs");
    expect(owner(L"Claude")==Claude && owner(L"ChatGPT 1.2")==ChatGPT && owner(L"Google Gemini")==Gemini &&
           owner(L"Antigravity (User)")==Antigravity && owner(L"Claudette")<0 && owner(L"Visual Studio Code")<0,"names");

    wchar_t temp[MAX_PATH]={};
    GetTempPathW(MAX_PATH,temp);
    std::wstring base=std::wstring(temp)+L"GuardCatalog"+std::to_wstring(GetCurrentProcessId());
    CreateDirectoryW(base.c_str(),nullptr);
    CreateDirectoryW((base+L"\\one").c_str(),nullptr);
    std::set<Span> found;
    add(found,Claude,base+L"\\*\\claude-code",false);
    expect(!found.empty(),"wildcard directory");
    auto native=resolve(base+L"\\one\\claude-code\\9\\new.exe");
    expect(find(reduce(found),native)==Claude,"file that does not exist yet");
    RemoveDirectoryW((base+L"\\one").c_str());
    RemoveDirectoryW(base.c_str());

    auto live=discover();
    expect(!live.empty() && live.size()<400,"live catalog size");
    for(const auto &x:live) expect(acceptable(x.low,false) && x.low<x.high,"live range");
    printf("Catalog checks: %d failures, %zu live ranges\n",failures,live.size());
    return failures?1:0;
}
