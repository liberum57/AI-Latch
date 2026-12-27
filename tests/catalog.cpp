// Pure path decisions plus temporary directories and a volatile registry key. No WFP handle is opened.
#include "Catalog.h"
#include "Clash.h"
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

    expect(named(L"Codex.exe")==ChatGPT && named(L"CLAUDE.EXE")==Claude && named(L"Antigravity IDE.exe")==Antigravity &&
           named(L"claude.dll")<0 && named(L"claude-helper.exe")<0 && named(L"antigravity")<0,"program names");

    const auto binary=v+L"tools\\claude.exe";
    const auto exact=image(Claude,binary);
    expect(exact.exact() && find({exact},binary)==Claude && find({exact},binary+L".helper.exe")==-1,
           "a discovered executable never matches a longer name");
    expect(reduce({exact,span(Claude,v+L"tools\\")}).size()==1,"directory supersedes exact file");

    // What the core says, without a core.
    const std::string rule=R"({"port":0,"socks-port":7891,"mixed-port":7890,"tun":{"enable":true,"device":"x"},"mode":"rule","find-process-mode":"strict"})";
    std::string mode=rule,first=R"({"all":["DIRECT"],"name":"GLOBAL","now":"Group A","type":"Selector"})",second=R"({"name":"Group A","type":"Direct"})";
    const auto answer=[&](const std::string &what)->std::string { return what=="/configs"?mode:what=="/proxies/GLOBAL"?first:what=="/proxies/Group%20A"?second:""; };
    const auto now=[&](const char *is) { mode=rule; mode.replace(mode.find("\"rule\""),6,std::string("\"")+is+"\""); };
    clash::Way way;
    bool adapter=false;
    expect(clash::read(answer,way,adapter) && adapter && !way.direct && way.ports.empty(),"rule mode");
    now("direct");
    expect(clash::read(answer,way,adapter) && way.direct && way.ports==std::vector<UINT16>{7890,7891},"direct mode and its ports");
    now("global");
    expect(clash::read(answer,way,adapter) && way.direct,"global mode that ends in a direct exit");
    second=R"({"name":"Group A","type":"Trojan"})";
    expect(clash::read(answer,way,adapter) && !way.direct,"global mode with a node");
    way.direct=true; second="";
    expect(!clash::read(answer,way,adapter) && way.direct,"no answer changes nothing");
    mode="";
    expect(!clash::read(answer,way,adapter),"no core");

    mode=R"({"tun": { "device":"lab","enable" : true }, "mode" : "direct", "port":7890,"mixed-port":7890})";
    expect(clash::read(answer,way,adapter) && adapter && way.observed && way.direct && way.ports.size()==1,"JSON order and port deduplication");
    for(const char *invalid:{"{",R"({"mode":"other","tun":{"enable":true}})",R"({"mode":"direct","port":65536,"tun":{"enable":true}})"}) {
        mode=invalid;
        expect(!clash::read(answer,way,adapter) && way.direct,"invalid answer retains the last decision");
    }
    now("global");
    first=R"({"type":"Selector","now":"Group\u0020A"})"; second=R"({"type":"Direct"})";
    expect(clash::read(answer,way,adapter) && way.direct,"escaped group name");
    second=R"({"type":"Selector","now":"GLOBAL"})";
    expect(!clash::read(answer,way,adapter) && way.direct,"group loop cannot clear Direct");
    second=R"({"type":"Selector"})";
    expect(!clash::read(answer,way,adapter) && way.direct,"incomplete group cannot clear Direct");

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
    // A scan that misses a folder keeps its range as long as the folder exists.
    CreateDirectoryW((base+L"\\custom").c_str(),nullptr);
    const auto custom=span(Antigravity,resolve(base+L"\\custom\\"));
    const std::vector<Span> partial{span(Gemini,v+L"a\\gemini\\")};
    bool limited=false;
    constexpr ULONGLONG start=100,deadline=start+UpdateGrace;
    const auto missing=merge(partial,{custom},limited,start);
    expect(!gone(custom.low) && find(merge(partial,missing,limited,deadline),custom.low+L"app.exe")==Antigravity,"incomplete scan");
    expect(merge({custom},{custom},limited,start).size()==1,"no duplicates");
    const auto old=span(Unassigned,custom.low);
    expect(find(merge(partial,{old,old},limited,start),custom.low+L"app.exe")==Unassigned,"legacy path without a label");
    expect(find(merge({custom},{old},limited,start),custom.low+L"app.exe")==Antigravity,"rediscovered legacy path");
    RemoveDirectoryW((base+L"\\custom").c_str());
    const auto replacement=span(Antigravity,v+L"a\\replacement\\");
    const auto during=merge({replacement},{custom},limited,start);
    expect(gone(custom.low) && find(during,custom.low+L"app.exe")==Antigravity &&
           find(during,replacement.low+L"v2\\new.exe")==Antigravity,"old and new locations overlap");
    const auto repeated=merge({replacement},during,limited,deadline-1);
    expect(repeated.size()==2 && merge({replacement},repeated,limited,deadline).size()==1,"writes do not reset the grace period");
    const auto restored=merge({replacement,custom},repeated,limited,deadline-1);
    expect(merge({replacement},restored,limited,deadline+1).size()==2,"rediscovery cancels retirement");
    const auto locked=span(Claude,L"\\device\\guardtestnovolume\\apps\\claude\\");
    const auto offline=merge(partial,{locked},limited,start);
    expect(!gone(locked.low) && merge(partial,offline,limited,deadline).size()==2,"volume that does not answer");
    std::vector<Span> many;
    for(int i=0;i<64;++i) {
        const auto path=span(Claude,L"\\device\\guardtestnovolume\\apps\\n"+std::to_wstring(i)+L"\\");
        many.insert(many.end(),6,path);
    }
    expect(merge(partial,many,limited,start).size()==65 && !limited,"six filters count as one range");
    many.push_back(locked);
    const auto kept=merge(partial,many,limited,start);
    expect(limited && kept.size()==66 && find(kept,locked.low+L"app.exe")==Claude &&
           find(kept,partial[0].low+L"new.exe")==Gemini,"many missing paths do not hide a new one");
    for(const auto &entry:many) expect(find(kept,entry.low+L"app.exe")==Claude,"no old path silently dropped");
    expect(merge(partial,{locked},limited,deadline).size()==2 && !limited,"normal scan resumes");
    expect(stamp(L"ab")==0x089c4407b545986aull,"stamp");
    bool early=false;
    for(const auto &root:UserRoots) early|=!wcscmp(root.path,LR"(AppData\Local\Claude-Data\Claude_pzs8sxrjxfjjc\claude-code)");
    expect(early,"new package folder is covered before it exists");
    RemoveDirectoryW((base+L"\\one").c_str());
    RemoveDirectoryW(base.c_str());

    // A change between two subscriptions is not lost.
    const std::wstring lab=L"Software\\GuardCatalog"+std::to_wstring(GetCurrentProcessId());
    HKEY lists[2]={};
    for(int i=0;i<2;++i) RegCreateKeyExW(HKEY_CURRENT_USER,(lab+L"\\"+std::to_wstring(i)).c_str(),0,nullptr,
                                         REG_OPTION_VOLATILE,KEY_ALL_ACCESS,nullptr,&lists[i],nullptr);
    {
        InstallWatch watch;
        watch.reset();
        watch.listen(HKEY_CURRENT_USER,lab+L"\\0",0);
        expect(lists[0] && lists[1] && !watch.pending(),"quiet before a change");
        RegSetValueExW(lists[0],L"InstallLocation",0,REG_SZ,reinterpret_cast<const BYTE*>(L"x"),4);
        watch.listen(HKEY_CURRENT_USER,lab+L"\\1",0);
        expect(watch.pending(),"change between two subscriptions");
        watch.reset();
        expect(!watch.pending(),"a new generation starts quiet");
    }
    for(HKEY key:lists) if(key) RegCloseKey(key);
    RegDeleteTreeW(HKEY_CURRENT_USER,lab.c_str());

    auto live=discover();
    expect(!live.empty() && live.size()<400,"live catalog size");
    for(const auto &x:live) expect(acceptable(x.low,false) && x.low<x.high,"live range");
    printf("Catalog checks: %d failures, %zu live ranges\n",failures,live.size());
    return failures?1:0;
}
