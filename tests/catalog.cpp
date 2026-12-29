// Pure path decisions plus temporary directories and a volatile registry key. No WFP handle is opened.
#include "Catalog.h"
#include "Clash.h"
#include "History.h"
#include <atomic>
#include <cstdio>
#include <thread>
static int failures=0;
static void expect(bool ok,const char *what) { if(!ok) { ++failures; printf("FAIL %s\n",what); } }

// A stand-in for the pipe of a proxy core. It answers with the given settings, or never.
class Pipe {
    std::wstring path;
    std::string settings;
    std::atomic<bool> stop{false};
    std::vector<std::thread> threads;
    void serve() {
        while(!stop) {
            const HANDLE h=CreateNamedPipeW(path.c_str(),PIPE_ACCESS_DUPLEX,PIPE_TYPE_BYTE|PIPE_WAIT,
                                            PIPE_UNLIMITED_INSTANCES,4096,4096,0,nullptr);
            if(h==INVALID_HANDLE_VALUE) return;
            if(ConnectNamedPipe(h,nullptr) || GetLastError()==ERROR_PIPE_CONNECTED) {
                char ask[1024];
                DWORD size=0;
                if(settings.empty()) while(!stop) Sleep(20);
                else if(ReadFile(h,ask,sizeof ask,&size,nullptr) && size) {
                    const std::string answer="HTTP/1.0 200 OK\r\n\r\n"+settings;
                    WriteFile(h,answer.data(),static_cast<DWORD>(answer.size()),&size,nullptr);
                    FlushFileBuffers(h);
                }
            }
            CloseHandle(h); // like the core, which closes its end instead of disconnecting
        }
    }
public:
    Pipe(const std::wstring &name,const std::string &answer,int count=2):path(L"\\\\.\\pipe\\"+name),settings(answer) {
        for(int i=0;i<count;++i) threads.emplace_back([this] { serve(); });
        Sleep(100);
    }
    ~Pipe() {
        stop=true;
        for(size_t i=0;i<threads.size();++i) { // wake whoever still waits for a client
            const HANDLE h=CreateFileW(path.c_str(),GENERIC_READ|GENERIC_WRITE,0,nullptr,OPEN_EXISTING,0,nullptr);
            if(h!=INVALID_HANDLE_VALUE) CloseHandle(h);
            Sleep(30);
        }
        for(auto &thread:threads) thread.join();
    }
};

// The search for the core among real pipes. Only where no real core is running.
static void search() {
    const std::string rule=R"({"mode":"rule","mixed-port":7890,"tun":{"enable":true},"connections":[]})";
    const std::string direct=R"({"mode":"direct","mixed-port":7890,"tun":{"enable":true}})";
    const std::string aside=R"({"mode":"direct","mixed-port":7999,"tun":{"enable":false}})";
    clash::Core core;
    const Pipe stuck(L"a-mihomo-stuck",""),garbage(L"b-mihomo-garbage","{not json"),other(L"c-mihomo-other",aside);
    core.refresh(true);
    expect(!core.way.observed && !core.way.direct,"a core without an adapter has no say beside one");
    core.refresh(false);
    expect(!core.way.observed && core.way.direct && core.way.ports==std::vector<UINT16>{7999},"a direct core without an adapter");
    {
        const Pipe pipe(L"d-mihomo-lab",rule);
        const auto begin=GetTickCount64();
        core.refresh(true);
        expect(core.way.observed && !core.way.direct && core.way.ports.empty(),"found beside pipes that hang or lie");
        expect(GetTickCount64()-begin<1000,"the search has a limit");
        core.refresh(true);
        expect(core.way.observed,"asked again by name");
    }
    core.refresh(true);
    core.refresh(true);
    expect(!core.way.observed && !core.way.direct,"the other core does not take over from a silent one");
}
static void silence() {
    const std::string rule=R"({"mode":"rule","tun":{"enable":true},"connections":[]})",direct=R"({"mode":"direct","mixed-port":7890,"tun":{"enable":true}})";
    clash::Core core;
    { const Pipe pipe(L"mihomo-lab",rule); core.refresh(true); }
    expect(core.way.observed,"observed");
    expect(!core.refresh(true) && core.way.observed,"one silent moment alarms nobody");
    expect(core.refresh(true) && !core.way.observed && !core.way.direct,"a second one is reported");
    { const Pipe pipe(L"mihomo-lab",direct); expect(core.refresh(true) && core.way.observed && core.way.direct,"back in direct mode"); }
    for(int i=0;i<4;++i) core.refresh(true);
    expect(!core.way.observed && core.way.direct && core.way.ports.size()==1,"silence never lifts a direct decision");
    { const Pipe pipe(L"mihomo-lab",rule); expect(core.refresh(true) && core.way.observed && !core.way.direct,"only an answer lifts it"); }
    expect(core.refresh(true,true) && !core.way.observed,"no patience after the adapter changed");
}
// A log line as the core writes it. The arrow is escaped there.
static clash::Hint hear(const std::string &payload,const char *type="info") {
    clash::Hint hint;
    clash::hear(std::string(R"({"type":")")+type+R"(","payload":")"+payload+"\"}",hint);
    return hint;
}
static void lines() {
    const std::string to=R"( --\u003e )";
    const auto rule=hear("[TCP] 198.18.0.1:5000(claude.exe)"+to+"api.anthropic.com:443 match DomainSuffix(anthropic.com) using DIRECT");
    expect(rule.direct && !rule.mode,"a rule without a node");
    expect(hear("[UDP] 198.18.0.1:5000(Codex.exe)"+to+"chatgpt.com:443 match Match using Main[DIRECT]").direct,"a group that ends without a node");
    expect(hear("[TCP] 198.18.0.1:5000(claude)"+to+"claude.ai:443 doesn't match any rule using DIRECT").direct,"no rule at all");
    expect(hear("[TCP] 198.18.0.1:5000(claude.exe, uid=1000)"+to+"claude.ai:443 match Match using DIRECT").direct,"with a user number");
    expect(!hear("[TCP] 198.18.0.1:5000(claude.exe)"+to+"claude.ai:443 match Match using Main[Node]").direct,"a node");
    expect(!hear("[TCP] 198.18.0.1:5000(claude.exe)"+to+"claude.ai:443 match Match using DIRECT[Node]").direct,"a group with that name");
    expect(!hear("[TCP] 198.18.0.1:5000(chrome.exe)"+to+"claude.ai:443 match Match using DIRECT").direct,"another program");
    expect(!hear("[TCP] 198.18.0.1:5000(claude.exe)"+to+"claude.ai.example.cn:443 match Match using DIRECT").direct,"another host");
    expect(!hear("[TCP] 198.18.0.1:5000"+to+"claude.ai:443 match Match using DIRECT").direct,"no program named");
    for(const char *exit:{"DIRECT","GLOBAL"}) {
        const auto whole=hear("[TCP] 198.18.0.1:5000(chrome.exe)"+to+"example.com:443 using "+exit);
        expect(whole.mode && !whole.direct,"the mode decided");
    }
    expect(!hear("[TCP] 198.18.0.1:5000(chrome.exe)"+to+"example.com:443 using Node").mode,"an entry with a node of its own");
    for(const char *odd:{"","DIRECT","[TCP] using DIRECT","[TCP]  using DIRECT","[TCP] ( --> :  using DIRECT","[TCP] a)( --> b:1 match x using DIRECT"}) {
        const auto none=hear(odd);
        expect(!none.direct && !none.mode,"odd line");
    }
    // Counted for the local history. A name that the core left out stays unknown.
    const auto count=[&](const char *from,const char *host,const char *by) {
        const auto e=hear(std::string("[TCP] ")+from+to+host+" "+by).exits;
        return e.own*1000+e.other*100+e.foreign*10+e.unnamed;
    };
    expect(count("198.18.0.1:5000(claude.exe)","claude.ai:443","using DIRECT")==1000,"own service in Direct mode");
    expect(!hear("[TCP] 198.18.0.1:5000(claude.exe)"+to+"claude.ai:443 using DIRECT").direct,"the mode is no rule");
    expect(count("198.18.0.1:5000(claude.exe)","example.com:443","match Match using DIRECT")==100,"something else");
    expect(count("198.18.0.1:5000(python.exe)","api.openai.com:443","using DIRECT")==10,"a script");
    expect(count("198.18.0.1:5000","api.openai.com:443","using DIRECT")==1 && count("[fdfe::1]:5000","claude.ai:443","using DIRECT")==1,"no name");
    expect(count("198.18.0.1:5000(chrome.exe)","accounts.google.com:443","using DIRECT")==0 && count("198.18.0.1:5000","example.com:443","using DIRECT")==0,"says nothing");
    expect(count("198.18.0.1:5000(claude.exe)","claude.ai:443","match Match using Main[Node]")==0 && count("198.18.0.1:5000(claude.exe)","claude.ai:443","using GLOBAL")==0,"a node, or not known");
    clash::Hint broken;
    clash::hear("{\"payload\":\"DIRECT",broken);
    expect(!broken.direct && !broken.mode,"half a line");
}
// A full file ends with one mark and stays below its limit.
static void fullness() {
    wchar_t temp[MAX_PATH]={},dir[MAX_PATH]={};
    GetTempPathW(MAX_PATH,temp);
    if(!GetTempFileNameW(temp,L"lat",0,dir)) { expect(false,"temporary name"); return; }
    DeleteFileW(dir);
    CreateDirectoryW(dir,nullptr);
    const std::wstring file=std::wstring(dir)+L"\\events-"+std::to_wstring(static_cast<long long>(time(nullptr))/86400%7)+L".log";
    {
        const std::string old(static_cast<size_t>(history::Most)-1000,'x');
        const HANDLE h=CreateFileW(file.c_str(),GENERIC_WRITE,0,nullptr,CREATE_NEW,0,nullptr);
        DWORD size=0;
        WriteFile(h,old.data(),static_cast<DWORD>(old.size()),&size,nullptr);
        CloseHandle(h);
    }
    history::Log log(std::wstring(dir)+L"\\");
    int written=0;
    for(int i=0;i<60;++i) written+=log.write("health checks=1 unanswered=0");
    std::string all(static_cast<size_t>(history::Most)+1000,0);
    DWORD size=0;
    const HANDLE h=CreateFileW(file.c_str(),GENERIC_READ,0,nullptr,OPEN_EXISTING,0,nullptr);
    if(h!=INVALID_HANDLE_VALUE) { ReadFile(h,all.data(),static_cast<DWORD>(all.size()),&size,nullptr); CloseHandle(h); }
    all.resize(size);
    const size_t mark=all.find("full, nothing more");
    expect(written>5 && written<60 && size<=history::Most && mark!=std::string::npos && all.find("full, nothing more",mark+1)==std::string::npos && all.find("health",mark)==std::string::npos,"a full file says so once, at its end");
    DeleteFileW(file.c_str());
    RemoveDirectoryW(dir);
}
// The stream over a real pipe, with a name that no core uses. Lines arrive cut into pieces.
static void stream() {
    const std::wstring name=L"latch-feed-"+std::to_wstring(GetCurrentProcessId());
    const auto serve=[&](std::vector<std::string> pieces) {
        const HANDLE h=CreateNamedPipeW((L"\\\\.\\pipe\\"+name).c_str(),PIPE_ACCESS_DUPLEX,PIPE_TYPE_BYTE|PIPE_WAIT,1,4096,4096,0,nullptr);
        return std::thread([h,pieces] {
            char ask[512];
            DWORD size=0;
            if(ConnectNamedPipe(h,nullptr) || GetLastError()==ERROR_PIPE_CONNECTED) {
                ReadFile(h,ask,sizeof ask,&size,nullptr);
                for(const auto &piece:pieces) { WriteFile(h,piece.data(),static_cast<DWORD>(piece.size()),&size,nullptr); Sleep(20); }
                FlushFileBuffers(h);
            }
            CloseHandle(h);
        });
    };
    const auto run=[](clash::Feed &feed) { // until the other side ends it
        clash::Hint all;
        while(feed.signal() && WaitForSingleObject(feed.signal(),3000)==WAIT_OBJECT_0) {
            const auto one=feed.take();
            all.mode|=one.mode; all.direct|=one.direct;
        }
        return all;
    };
    const std::string line=R"({"type":"info","payload":"[TCP] 198.18.0.1:1(claude.exe) --\u003e claude.ai:443 match Match using DIRECT"})""\n";
    {
        auto server=serve({"HTTP/1.0 200 OK\r\nA: b\r\n","\r\n"+line.substr(0,40),line.substr(40)+"{}\n"});
        clash::Feed feed;
        feed.follow(L"");
        expect(!feed.signal(),"nobody to follow");
        feed.follow(name);
        expect(feed.signal() && !feed.live(),"not in use before its first answer");
        const auto hint=run(feed);
        expect(hint.direct && !hint.mode && feed.heard==2,"a line in pieces");
        expect(!feed.live() && !feed.signal(),"the end is noticed");
        server.join();
    }
    {
        auto server=serve({"HTTP/1.0 401 Unauthorized\r\n\r\n"+line});
        clash::Feed feed;
        feed.follow(name);
        expect(!run(feed).direct && !feed.live(),"a refusal is no report");
        server.join();
    }
    {
        clash::Feed feed;
        feed.follow(name);
        expect(!feed.signal(),"no such pipe");
    }
}
// Run the real controller selection and recovery logic with no machine pipes.
static void transitions() {
    const std::string enabled=R"({"mode":"rule","mixed-port":7890,"tun":{"enable":true}})";
    const std::string disabled=R"({"mode":"rule","mixed-port":7890,"tun":{"enable":false}})";
    const std::string direct=R"({"mode":"direct","mixed-port":7890,"tun":{"enable":true}})";
    const std::string idle=R"({"mode":"direct","mixed-port":7999,"tun":{"enable":false}})";
    const std::string clean=R"({"connections":[]})";
    const std::vector<UINT16> proxy{7890};
    std::string mode=enabled,rows=clean;
    const auto query=[&](const std::wstring &name,const std::string &path,ULONGLONG) {
        if(name==L"idle") return idle;
        return path=="/configs"?mode:rows;
    };
    const auto list=[] { return std::vector<std::wstring>{L"idle",L"active"}; };
    clash::Core core;
    const auto poll=[&](bool up,bool moved=false,bool confirm=false,bool evidence=false) {
        core.refreshFrom(query,list,up,moved,confirm,evidence);
        return core.way;
    };
    const auto online=poll(true,true);
    expect(online.observed && !online.direct && online.ports.empty() && online.listeners==proxy,"skip disabled neighbour");
    core.pushed=true;
    mode=disabled;
    const auto withdrawn=poll(true);
    expect(withdrawn.withdrawn && !withdrawn.direct && withdrawn.ports==proxy,"owner disables TUN first");
    expect(poll(false,true).ports==proxy && !core.way.withdrawn,"Windows catches up");
    mode=enabled;
    expect(poll(true,true).ports.empty() && core.way.observed && !core.way.direct,"first recovery");
    mode="";
    expect(poll(false,true).ports==proxy && !core.way.direct,"OS loses TUN first and owner is silent");
    expect(poll(false).ports==proxy && !core.way.direct,"disabled neighbour cannot displace a silent owner");
    mode=enabled;
    expect(poll(true,true).ports.empty() && core.way.observed,"second recovery");
    mode=direct;
    expect(poll(true).direct && core.way.ports==proxy,"whole mode trip");
    mode=enabled;
    rows="";
    expect(poll(true).direct && !core.way.inspected,"no connection list while feed is live");
    rows=clean;
    expect(!poll(true).direct && core.way.ports.empty(),"fresh clean list releases whole mode trip");
    core.latch();
    expect(poll(true,false,true,true).rule,"report wins over simultaneous user retry");
    expect(poll(true).rule,"blocking does not release itself");
    rows="{";
    expect(poll(true,false,true).rule,"malformed retry does not clear");
    rows=clean;
    expect(!poll(true,false,true).direct && core.way.ports.empty(),"user retry with fresh evidence");

    // An unavailable node can leave the same mode and an empty connection
    // list as a healthy idle node. We cannot infer a direct exit from either.
    core.pushed=false;
    expect(!poll(true).direct && core.way.inspected,"no route evidence is not a node health test");
    rows=R"({"connections":[{"metadata":{"host":"antigravity.google"},"chains":["DIRECT"]}]})";
    expect(!poll(true).direct,"a domain without an identified AI process is not enough");
    rows=R"({"connections":[{"metadata":{"process":"Antigravity.exe","host":"unlisted.example"},"chains":["DIRECT"]}]})";
    expect(!poll(true).direct,"unlisted service is outside the domain match");
    rows=R"({"connections":[{"metadata":{"process":"Antigravity.exe","host":"antigravity.google"},"chains":["DIRECT"]}]})";
    expect(poll(true).rule && core.way.direct && core.way.ports==proxy,"a missed rule with a matching direct flow blocks all apps");
    rows=clean;
    expect(poll(true).rule && poll(true,false,true).ports.empty(),"disappearing flow still requires user retry");
}
static void routing() {
    transitions();
    using namespace catalog;
    // What the core says, without a core.
    const std::string rule=R"({"port":0,"socks-port":7891,"mixed-port":7890,"tun":{"enable":true,"device":"x"},"mode":"rule","find-process-mode":"strict"})";
    std::string mode=rule,first=R"({"all":["DIRECT"],"name":"GLOBAL","now":"Group A","type":"Selector"})",second=R"({"name":"Group A","type":"Direct"})";
    const auto answer=[&](const std::string &what)->std::string { return what=="/configs"?mode:what=="/proxies/GLOBAL"?first:what=="/proxies/Group%20A"?second:""; };
    const auto now=[&](const char *is) { mode=rule; mode.replace(mode.find("\"rule\""),6,std::string("\"")+is+"\""); };
    clash::Way way;
    bool adapter=false;
    expect(clash::read(answer,way,adapter) && adapter && !way.direct && way.ports.empty(),"rule mode");
    std::string rows=R"({"connections":[{"metadata":{"host":"API.ANTHROPIC.COM.","process":"Claude.exe"},"chains":["DIRECT","Group"]}]})";
    const auto snapshot=[&](const std::string &path)->std::string { return path=="/connections"?rows:answer(path); };
    expect(clash::read(snapshot,way,adapter,true) && way.direct && way.rule && way.inspected && way.ports.size()==2,"rule trip");
    expect(clash::read(snapshot,way,adapter,true,true,true) && way.rule,"still direct on acknowledgement");
    rows=R"({"connections":[{"metadata":{"process":"chrome.exe","host":"chatgpt.com"},"chains":["DIRECT"]},{"metadata":{"process":"Codex.exe","host":"notopenai.com"},"chains":["DIRECT"]},{"metadata":{"process":"Claude.exe","host":"claude.ai"},"chains":["Node"]}]})";
    expect(clash::read(snapshot,way,adapter,true,true) && way.rule && way.inspected,"quiet does not release the latch");
    expect(clash::read(snapshot,way,adapter,true,true,true) && !way.direct && way.inspected,"explicit release");
    rows="{";
    expect(clash::read(snapshot,way,adapter,true,true,true) && way.rule && !way.inspected,"invalid snapshot cannot release");
    rows=R"({"connections":[{"metadata":{"processPath":"C:\\AI\\codex.exe","sniffHost":"chatgpt.com"},"chains":["DIRECT"]}]})";
    expect(clash::read(snapshot,way,adapter,true) && way.rule,"sniffed host and path fallback");
    expect(clash::service(Gemini,L"gemini.google.com") && clash::service(Antigravity,L"cloudcode-pa.googleapis.com") &&
           !clash::service(Claude,L"chatgpt.com"),"domains belong to the application");
    {
        clash::Facts facts;
        facts.owner=[](const std::wstring &path) { return path==L"C:\\AI\\helper.exe"?static_cast<int>(Antigravity):-1; };
        std::string type="Direct";
        const auto named=[&](const std::string &path)->std::string { return path=="/proxies/Home"?R"({"type":")"+type+"\"}":snapshot(path); };
        const auto trips=[&](const char *program,const char *host,const char *exit) {
            rows=std::string(R"({"connections":[{"metadata":{)")+program+R"(,"host":")"+host+R"("},"chains":[")"+exit+"\"]}]}";
            clash::Way fresh;
            return clash::read(named,fresh,adapter,true,false,false,&facts) && fresh.inspected && fresh.rule;
        };
        const char *claude=R"("process":"claude.exe")",*helper=R"("process":"helper.exe","processPath":"C:\\AI\\helper.exe")";
        expect(trips(claude,"claude.ai","COMPATIBLE"),"a group without nodes");
        expect(trips(claude,"claude.ai","Home") && facts.custom.count(L"Home"),"a direct exit with a name of its own");
        type="Trojan"; facts.forget();
        expect(!trips(claude,"claude.ai","Home") && facts.node(L"Home") && !trips(claude,"claude.ai","Unknown"),"a node, or not known");
        expect(trips(helper,"cloudcode-pa.googleapis.com","DIRECT") && !trips(helper,"claude.ai","DIRECT"),"a helper by its folder, only for its own service");
    }
    now("global");
    expect(clash::read(snapshot,way,adapter,true,true,true) && way.rule,"global cannot reset a rule incident");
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
    way={};
    mode=R"({"mode":"rule","tun":{"enable":false},"mixed-port":7890})";
    expect(clash::read(snapshot,way,adapter,true) && !adapter && !way.direct && way.ports==std::vector<UINT16>{7890},"TUN off closes the reported proxy without claiming Direct");
    now("direct");
    expect(clash::read(snapshot,way,adapter,true) && way.direct,"start in Direct");
    now("rule");
    rows="";
    expect(clash::read(snapshot,way,adapter,true) && way.direct && !way.rule && !way.inspected && way.ports.size()==2,"a missing list must not release a Direct block");
    rows="{";
    expect(clash::read(snapshot,way,adapter,true) && way.direct && !way.inspected,"a bad list must not release it either");
    rows=R"({"connections":[{"chains":[]}]})";
    expect(clash::read(snapshot,way,adapter,true) && way.direct && !way.inspected,"a partial route is not a clean list");
    rows=R"({"connections":[]})";
    expect(clash::read(snapshot,way,adapter,true) && !way.direct && way.inspected && way.ports.empty(),"a fresh list allows recovery");
    const auto expected=way.listeners;
    auto gone=way;
    gone.settle(way,false,false);
    expect(gone.ports==expected && !gone.direct,"interface lost before the controller notices");
    auto quiet=clash::Way{};
    quiet.settle(way,false,false);
    expect(quiet.ports==expected,"last proxy ports when the core stops answering");
    auto disabled=way;
    disabled.observed=false;
    disabled.withdrawn=true;
    disabled.settle(way,true,false);
    expect(disabled.withdrawn && disabled.ports==expected && !disabled.direct,"owner withdrew TUN before Windows noticed");
    auto back=way;
    back.settle(disabled,true,false);
    expect(!back.withdrawn && back.ports.empty() && !back.direct,"the owner is back");
    clash::Core core;
    core.way=way;
    core.latch();
    expect(core.way.rule && core.way.direct && core.way.ports==std::vector<UINT16>{7890,7891},"immediate block uses known proxy ports");
    auto absent=way;
    absent.settle(core.way,false,false);
    expect(absent.rule && absent.direct && absent.ports==expected,"an inactive adapter cannot release a rule block");
    clash::Way partial;
    partial.observed=partial.direct=true;
    partial.settle(core.way,true,true);
    expect(partial.rule && partial.ports==expected,"an incomplete response cannot drop the proxy block");
    rows="";
    expect(clash::read(snapshot,core.way,adapter,true,true,true) && core.way.rule && core.way.direct,"manual retry also needs a valid list");
}
int wmain(int argc,wchar_t **argv) {
    routing();
    if(argc==2 && !wcscmp(argv[1],L"--routing-only")) {
        lines();
        printf("Offline routing checks: %d failures\n",failures);
        return failures?1:0;
    }
    using namespace catalog;
    lines();
    fullness();
    stream();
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

    if(clash::Core::pipes().empty()) { search(); silence(); }
    else puts("A real core is running, pipe checks skipped");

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
