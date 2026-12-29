// AI Latch (first named AI-TUN-Guard) background service. One small process, driven by Windows events.
#include "Filters.h"
#include "Tunnel.h"
#include "Clash.h"
#include "History.h"
#include <cstdio>
#include <cstring>
#include <ctime>
#include <memory>
#pragma comment(lib,"Advapi32.lib")

namespace {
constexpr wchar_t Service[]=L"AILatch";
constexpr wchar_t Former[]=L"AITunGuard"; // service and folder up to the first builds of 1.2.0
constexpr wchar_t Title[]=L"AI Latch";
constexpr char Version[]="1.7.1";
SERVICE_STATUS_HANDLE registration=nullptr;
HANDLE wake=nullptr;
volatile LONG stopping=0;
volatile LONG rescan=0; // 1: session or power change, 2: release profile handles on logoff
constexpr DWORD RefreshStartup=128,PrepareImage=129,ConfirmRules=130,HistoryChanged=131;
volatile LONG acknowledge=0,events=0;
// Keep the decision, never the evidence. A restart cannot turn loss of
// the controller into permission to route a previously blocked application.
struct Decision {
    UINT16 flags=0,ports[3]={};
    void load(clash::Way &way) {
        DWORD size=sizeof *this;
        LONG result=RegGetValueW(HKEY_LOCAL_MACHINE,history::Key,L"DirectBlock",RRF_RT_REG_BINARY,nullptr,this,&size);
        if(result==ERROR_FILE_NOT_FOUND) return;
        if(result || size!=sizeof *this || flags>2) { way.direct=way.rule=true; return; }
        way.direct=flags!=0;
        way.rule=flags==2;
        for(auto p:ports) if(p) way.ports.push_back(p);
    }
    bool remember(const clash::Way &way) {
        Decision next;
        next.flags=way.rule?2:way.direct?1:0;
        for(size_t i=0;i<way.ports.size() && i<3;++i) next.ports[i]=way.ports[i];
        if(flags==next.flags && std::equal(ports,ports+3,next.ports)) return true;
        if(RegSetKeyValueW(HKEY_LOCAL_MACHINE,history::Key,L"DirectBlock",REG_BINARY,&next,sizeof next)) return false;
        *this=next;
        return true;
    }
};
volatile LONG requested=0;
// This volatile key is below the administrator-controlled service. One serialized
// maintenance command, no installed path list, and no persistent request file.
constexpr wchar_t RequestKey[]=LR"(SYSTEM\CurrentControlSet\Services\AILatch\Prepare)";
struct Request {
    HKEY key=nullptr;
    DWORD result=ERROR_GEN_FAILURE;
    bool sender=false;
    Request()=default;
    Request(const Request&)=delete;
    Request &operator=(const Request&)=delete;
    ~Request() {
        if(!key) return;
        if(sender) RegDeleteKeyW(HKEY_LOCAL_MACHINE,RequestKey);
        else RegSetValueExW(key,L"Result",0,REG_DWORD,reinterpret_cast<const BYTE*>(&result),sizeof result);
        RegCloseKey(key);
    }
    void receive(std::vector<catalog::Span> &spans,bool &grown) {
        if(!InterlockedExchange(&requested,0)) return;
        if(RegOpenKeyExW(HKEY_LOCAL_MACHINE,RequestKey,0,KEY_QUERY_VALUE|KEY_SET_VALUE,&key)) return;
        std::vector<wchar_t> path(32768);
        DWORD bytes=static_cast<DWORD>(path.size()*sizeof(wchar_t));
        if(RegGetValueW(key,nullptr,L"Image",RRF_RT_REG_SZ,nullptr,path.data(),&bytes)) return;
        const auto file=catalog::lower(path.data());
        const int app=catalog::named(file.substr(file.find_last_of(L'\\')+1));
        if(app<0 || !catalog::acceptable(file,false)) { result=ERROR_INVALID_NAME; return; }
        if(catalog::find(spans,file)<0) {
            if(spans.size()>=catalog::DiscoveryLimit) { result=ERROR_TOO_MANY_NAMES; return; }
            spans.push_back(catalog::image(app,file));
            std::sort(spans.begin(),spans.end());
            grown=true;
        }
        result=ERROR_IO_PENDING;
    }
};

// Only an explicit manual start setting opts out of persistent filters.
bool automatic(const wchar_t *name=Service) {
    DWORD mode=0,size=sizeof mode;
    LONG err=RegGetValueW(HKEY_LOCAL_MACHINE,(std::wstring(L"SYSTEM\\CurrentControlSet\\Services\\")+name).c_str(),
                          L"Start",RRF_RT_REG_DWORD,nullptr,&mode,&size);
    return err!=ERROR_SUCCESS || mode!=SERVICE_DEMAND_START;
}

std::wstring self() {
    std::vector<wchar_t> path(32768);
    DWORD n=GetModuleFileNameW(nullptr,path.data(),static_cast<DWORD>(path.size()));
    if(!n || n>=path.size()) throw filters::Failure("own path",ERROR_BAD_PATHNAME);
    return std::wstring(path.data(),n);
}
std::wstring folder(const std::wstring &file) { return file.substr(0,file.find_last_of(L'\\')+1); }

struct Report {
    std::string state="starting",problem;
    int filters=0,repairs=0,spans[catalog::AppCount+1]={}; // last slot: legacy ranges
    bool limited=false,incomplete=false,watching=false;
    DWORD familyError=0,watchError=0;
    clash::Way way; // of the core itself
    bool absent=false; // the core offers no pipe
    long long changed=0;
    UINT64 blockedSince=0; // UTC FILETIME, same time base as process creation
    bool persistent=true;
    std::string ranges; // stamps of the active ranges, 16 digits each
};
UINT64 wallTime() {
    FILETIME now;
    GetSystemTimePreciseAsFileTime(&now);
    return (static_cast<UINT64>(now.dwHighDateTime)<<32) | now.dwLowDateTime;
}
constexpr int Interval=60; // seconds between two confirmations
// The core reports new connections by itself, and with that the long list of connections is needed
// rarely, so the mode can be asked for more often at less cost. Without it, in Global mode and while
// already blocked the slower pace remains. Never slower while no AI application seems to run: one
// that was just opened is not known yet.
constexpr DWORD ModeCheck=100,FullCheck=250,ProcessCheck=2000,HintGap=25;
double clockNow() { // milliseconds
    static const double rate=[] { LARGE_INTEGER f; QueryPerformanceFrequency(&f); return 1000.0/static_cast<double>(f.QuadPart); }();
    LARGE_INTEGER now;
    QueryPerformanceCounter(&now);
    return static_cast<double>(now.QuadPart)*rate;
}
void WINAPI networkChanged(void*,MIB_IPINTERFACE_ROW*,MIB_NOTIFICATION_TYPE) { InterlockedOr(&events,8); SetEvent(wake); }
bool touch(const std::wstring &file) {
    HANDLE h=CreateFileW(file.c_str(),FILE_WRITE_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,
                         nullptr,OPEN_EXISTING,0,nullptr);
    if(h==INVALID_HANDLE_VALUE) return false;
    FILETIME now;
    GetSystemTimeAsFileTime(&now);
    const bool ok=SetFileTime(h,nullptr,nullptr,&now)!=0;
    CloseHandle(h);
    return ok;
}
// Readable by everyone, writable only by administrators and the service.
// It never contains paths, addresses or user names. Its time tells when the rules were last
// confirmed, so a window can notice a service that is running but no longer working.
bool publish(const Report &r,const std::wstring &dir=folder(self())) {
    static std::string last;
    // Only the fixed public identifiers of committed rules, never installed app data.
    static const std::string families=[] {
        std::string names="[";
        for(const auto *name:filters::Families) {
            if(names.size()>1) names+=',';
            names+='"';
            for(;*name;++name) names+=static_cast<char>(*name);
            names+='"';
        }
        return names+"]";
    }();
    const bool active=r.state=="protected" || r.state=="waiting";
    char head[768]; // readReport needs the state within the first 640 bytes
    int n=snprintf(head,sizeof head,
        "{\"version\":\"%s\",\"state\":\"%s\",\"filters\":%d,\"repairs\":%d,"
        "\"apps\":[%d,%d,%d,%d],\"changed\":%lld,\"blockedSince\":%llu,\"problem\":\"%s\",\"persistent\":%s,"
        "\"interval\":%d,\"unassigned\":%d,\"limited\":%s,\"families\":%s,\"familyError\":%lu,\"direct\":%s,\"ports\":%d,\"ruleBlock\":%s,\"inspected\":%s,"
        "\"observed\":%s,\"incomplete\":%s,\"watching\":%s,\"controller\":%s,\"watchError\":%lu,\"ranges\":\"",
        Version,r.state.c_str(),r.filters,r.repairs,r.spans[0],r.spans[1],r.spans[2],r.spans[3],
        r.changed,r.state=="waiting"?r.blockedSince:0,r.problem.c_str(),r.persistent?"true":"false",Interval,
        r.spans[catalog::Unassigned],r.limited?"true":"false",
        active && !r.familyError?families.c_str():"[]",r.familyError,
        active && r.way.direct?"true":"false",active?static_cast<int>(r.way.ports.size()):0,
        active && r.way.rule?"true":"false",r.way.inspected?"true":"false",
        r.way.observed?"true":"false",r.incomplete?"true":"false",r.watching?"true":"false",r.absent?"false":"true",r.watchError);
    if(n<=0 || n>=static_cast<int>(sizeof head)) return false;
    const std::string body=std::string(head,static_cast<size_t>(n))+r.ranges+"\"}\n";
    const std::wstring file=dir+L"status.json",fresh=file+L".new";
    if(last==body && touch(file)) return true;
    HANDLE h=CreateFileW(fresh.c_str(),GENERIC_WRITE,0,nullptr,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,nullptr);
    bool ok=h!=INVALID_HANDLE_VALUE;
    if(ok) {
        const DWORD size=static_cast<DWORD>(body.size());
        DWORD written=0;
        ok=WriteFile(h,body.data(),size,&written,nullptr) && written==size;
        CloseHandle(h);
    }
    if(ok) ok=MoveFileExW(fresh.c_str(),file.c_str(),MOVEFILE_REPLACE_EXISTING)!=0;
    if(!ok) { DeleteFileW(file.c_str()); last.clear(); return false; } // an old report must not speak for now
    last=body;
    return true;
}

class Worker {
    std::unique_ptr<filters::Engine> engine;
    catalog::InstallWatch installs;
    std::vector<catalog::Span> spans;
    clash::Core core;
    clash::Feed feed;
    std::set<catalog::Span> active; // folders of the AI programs that run, at most two seconds old
    bool evidence=false;
    const char *source="check"; // what led to the last question
    double clear=0,rushBegin=0,closed=0; // last answer without a direct exit, and the first block after it
    const char *first=nullptr; // how that first block was made, until the full pass is done
    struct { unsigned checks=0,missed=0,lost=0; double slowest=0,gap=0,cpu=0; unsigned long long heard=0; } tally;
    double asked=0,held=0; // begin of the last check, and of the last one that named a direct exit
    bool paced=false,fed=false;
    clash::Exits exits,recent; // since the last line, and since the last answer without a direct exit
    filters::Drops drops;
    filters::Drops::Count refused;
    DWORD dropError=0,watchError=0;
    int burst=0;
    std::string failure; // the last one written down
    ULONGLONG nextHealth=0,nextTraffic=0,nextDrops=0,nextLine=0,since=0;
    Decision saved;
    history::Log log{folder(self())};
    template<class... Values> void note(const char *format,Values... values) {
        char text[320]={};
        const int size=snprintf(text,sizeof text,format,values...);
        if(size>0 && size<static_cast<int>(sizeof text)) log.note(text);
    }
    void about() { note("service version=%s windows=%d",Version,filters::build()); }
    void record(bool paths=false,bool moved=false) {
        const LONG happened=InterlockedExchange(&events,0);
        if(happened&32) about(); // the history was just turned on
        const char *label=report.state=="waiting" && report.way.direct?
            (report.way.rule?"rule-block":"direct-block"):report.state.c_str();
        log.update(label,report.filters,report.repairs,report.way.observed,report.watching,report.incomplete,
                   paths,moved,happened);
    }
    UINT64 current=0,adapter=0; // the adapter that may be used, and the one that is there
    ULONGLONG nextScan=0,nextInstall=0,nextNetwork=0,nextGlance=0,nextProcess=0,nextSubscribe=0,nextHint=0,nextLook=0;
    bool settled=false,told=false,grown=false;
    HANDLE changes[filters::Engine::Layers]={},network=nullptr;
    Report report;

    static void CALLBACK removed(void*,const FWPM_FILTER_CHANGE0*) { SetEvent(wake); }
    void subscribe(ULONGLONG now) {
        if(now<nextSubscribe) return;
        nextSubscribe=now+15000;
        report.watchError=0;
        if(!network) {
            const DWORD error=NotifyIpInterfaceChange(AF_UNSPEC,networkChanged,nullptr,FALSE,&network);
            if(error) { network=nullptr; report.watchError=error; }
        }
        // Wake immediately when someone deletes one of our filters. A template always names one
        // layer: Windows refuses one without, so every layer has its own subscription.
        FWPM_FILTER_SUBSCRIPTION0 want={};
        FWPM_FILTER_ENUM_TEMPLATE0 mine={};
        mine.providerKey=const_cast<GUID*>(&filters::Provider);
        mine.enumType=FWP_FILTER_ENUM_OVERLAPPING;
        mine.actionMask=0xffffffff;
        want.enumTemplate=&mine;
        want.flags=FWPM_SUBSCRIPTION_FLAG_NOTIFY_ON_DELETE;
        for(int i=0;i<filters::Engine::Layers;++i) {
            if(changes[i]) continue;
            mine.layerKey=filters::Engine::layers()[i];
            const DWORD error=FwpmFilterSubscribeChanges0(engine->raw(),&want,removed,nullptr,&changes[i]);
            if(error) { changes[i]=nullptr; report.watchError=error; }
        }
        report.watching=!report.watchError;
        if(report.watchError!=watchError) note("watch error=%lu",watchError=report.watchError);
    }
    // Neither timer depends on how many network events fired during the last interval.
    bool glance(bool adapterChanged=false) {
        const auto now=GetTickCount64();
        bool changed=false;
        const bool confirm=InterlockedExchange(&acknowledge,0)!=0;
        if(adapterChanged || confirm || now>=nextGlance) {
            core.pushed=feed.live();
            const double begin=clockNow();
            changed=core.refresh(adapter!=0,adapterChanged,confirm && adapter!=0,std::exchange(evidence,false));
            const double cost=clockNow()-begin;
            // Close before following a new feed or walking the process list.
            if(core.way.direct) rush();
            if(core.way.observed) feed.follow(core.name());
            // Each was true at some time after this.
            if(core.way.observed && core.way.direct) held=begin;
            if(core.way.observed && !core.way.direct) { clear=begin; recent={}; }
            ++tally.checks;
            if(!core.way.observed) ++tally.missed;
            tally.slowest=std::max(tally.slowest,cost);
            if(paced) tally.gap=std::max(tally.gap,begin-asked);
            asked=begin;
            if(fed && !feed.live()) ++tally.lost;
            fed=feed.live();
            paced=!adapterChanged && core.way.observed && fed && core.way.rules && !core.way.direct;
            nextGlance=GetTickCount64()+(adapterChanged?FullCheck:!core.way.observed?ProcessCheck:paced?ModeCheck:FullCheck);
        }
        if(!spans.empty() && now>=nextProcess) {
            nextProcess=now+ProcessCheck;
            const bool previous=report.incomplete;
            std::set<catalog::Span> live;
            if(catalog::running(spans,report.incomplete,&live)) changed=grown=true;
            active.swap(live);
            if(previous!=report.incomplete) changed=true;
        }
        return changed;
    }
    // Only a block that is not in force yet is urgent. Close first, everything else can wait.
    bool rush() {
        if(!settled || !current || report.way.direct || !core.way.direct) return false;
        if(first) return true;
        rushBegin=clockNow();
        if(engine->gate(spans,core.way.ports)) first="gate";
        else if(engine->closeLive(active,core.way.ports,automatic())) first="programs";
        else {
            first="full";
            closed=0; // timestamp the full transaction only after it commits
            return true;
        }
        closed=clockNow();
        return true;
    }
    // One line in ten minutes shows whether the checks keep their pace on this computer, and what they
    // cost. longest-gap: between two checks that should follow within ModeCheck.
    void health(ULONGLONG now) {
        if(now<nextHealth) return;
        FILETIME made,ended,kernel,user;
        double cpu=0;
        if(GetProcessTimes(GetCurrentProcess(),&made,&ended,&kernel,&user))
            for(const auto &t:{kernel,user}) cpu+=(static_cast<double>(t.dwHighDateTime)*4294967296.0+t.dwLowDateTime)/10000;
        if(nextHealth) note("health checks=%u unanswered=%u slowest=%.1fms longest-gap=%.0fms feed=%d feed-lost=%u reported=%llu network-changes=%u cpu=%.0fms",
            tally.checks,tally.missed,tally.slowest,tally.gap,feed.live(),tally.lost,feed.heard-tally.heard,log.quiet(),cpu-tally.cpu);
        tally={};
        tally.heard=feed.heard;
        tally.cpu=cpu;
        nextHealth=now+600000;
    }
    // What our filters refused, and what the core sent out without a node. A line only when there is
    // something to tell: soon after a change, otherwise once a minute. within: seconds it took at most.
    void traffic(ULONGLONG now) {
        if(now<nextTraffic) return;
        nextTraffic=now+2000;
        if(!history::enabled()) { drops.close(); refused={}; exits={}; since=now; dropError=0; nextDrops=0; return; }
        if(!drops.live() && engine && now>=nextDrops) {
            nextDrops=now+60000;
            const DWORD error=drops.open();
            if(error!=dropError) note(error?"refusals are not counted, error=%lu":"refusals are counted again",error);
            dropError=error;
        }
        if(engine) {
            const auto more=drops.take(engine->ours());
            refused.out+=more.out;
            refused.in+=more.in;
        }
        if(!exits.any() && !refused.out && !refused.in) { since=now; return; }
        if(now<nextLine) return;
        note("traffic refused-out=%u refused-in=%u direct-own=%u direct-other=%u direct-foreign=%u direct-unnamed=%u within=%llus",
             refused.out,refused.in,exits.own,exits.other,exits.foreign,exits.unnamed,(now-since+999)/1000);
        refused={}; exits={};
        since=now;
        if(burst) --burst;
        nextLine=now+(burst?0:60000);
    }
    void count() {
        for(int &n:report.spans) n=0;
        report.ranges.clear();
        for(const auto &s:spans) {
            ++report.spans[s.app];
            char text[17];
            snprintf(text,sizeof text,"%016llx",static_cast<unsigned long long>(catalog::stamp(s.low)));
            report.ranges+=text;
        }
    }
public:
    Worker() {
        saved.load(core.way);
        core.facts.owner=[this](const std::wstring &path) { return path.empty()?-1:catalog::find(spans,catalog::device(path)); };
        feed.custom=&core.facts.custom;
        about();
    }
    ~Worker() { if(network) CancelMibChangeNotify2(network); }
    // Use the existing service thread. Registry bursts have a separate cooldown so
    // a change to the tunnel, a stop request or rule repair can always interrupt it.
    void wait() { while(!due()) {} }
    bool due() {
        const auto now=GetTickCount64();
        traffic(now);
        auto next=std::min({nextGlance,nextScan,nextProcess});
        if(!report.watching) next=std::min(next,nextSubscribe);
        if(nextNetwork) next=std::min(next,nextNetwork);
        // Leave installation events signalled during cooldown. They must never
        // hold up a mode deadline, a connection report or a service command.
        const bool cooling=now<nextInstall;
        if(cooling) next=std::min(next,nextInstall);
        const DWORD timeout=!healthy()?3000:now>=next?0:static_cast<DWORD>(next-now);
        std::vector<HANDLE> signals{wake};
        const HANDLE news=healthy()?feed.signal():nullptr;
        if(news) signals.push_back(news);
        if(healthy() && !cooling) installs.events(signals);
        const DWORD count=static_cast<DWORD>(signals.size());
        const DWORD reason=WaitForMultipleObjects(count,signals.data(),FALSE,timeout);
        if(reason==WAIT_OBJECT_0) {
            // Check now, then once more after the interface table has settled.
            if(InterlockedCompareExchange(&events,0,0)&8) nextNetwork=GetTickCount64()+150;
            return true;
        }
        if(news && reason==WAIT_OBJECT_0+1) {
            const auto hint=feed.take();
            exits.add(hint.exits);
            recent.add(hint.exits);
            const auto tick=GetTickCount64();
            source="check";
            if(hint.direct && !core.way.rule) {
                core.latch();
                evidence=true;
                nextGlance=0;
                source="rule-report";
                return true; // pass() begins with rush(), before the next pipe query
            }
            // A connection without a rule while we believe in rules: the mode has changed.
            else if(hint.mode && core.way.rules && !core.way.direct && tick>=nextHint) { nextHint=tick+HintGap; nextGlance=0; source="mode-report"; }
            // Only the list knows the folder of that program and the type of that exit.
            if(hint.look && core.way.rules && !core.way.direct && tick>=nextLook) { nextLook=tick+500; core.look(); nextGlance=0; source="route-report"; }
            // Many reports must not hold up what is due anyway.
            if(tick>=nextScan || (nextNetwork && tick>=nextNetwork) || (!report.watching && tick>=nextSubscribe) || (tick>=nextInstall && installs.pending())) return true;
            return tick>=std::min(nextGlance,nextProcess) && glance();
        }
        if(reason==WAIT_FAILED) WaitForSingleObject(wake,3000);
        else if(reason==WAIT_TIMEOUT && healthy()) {
            const auto tick=GetTickCount64();
            if(tick<nextScan && (!nextNetwork || tick<nextNetwork) && (report.watching || tick<nextSubscribe) &&
               !(cooling && tick>=nextInstall && installs.pending())) {
                source="check";
                return glance();
            }
        }
        return true;
    }
    // One idempotent pass. Rules that are already right stay, so open connections survive.
    void pass() {
        Request request;
        bool paths=false,adapterMoved=false;
        try {
            if(!engine) { engine.reset(new filters::Engine); nextSubscribe=0; }
            const double begin=clockNow();
            rush();
            subscribe(GetTickCount64());
            bool rescanned=false;
            const auto now=GetTickCount64();
            const LONG session=InterlockedExchange(&rescan,0);
            if(now>=nextNetwork) nextNetwork=0;
            const bool update=installs.pending();
            const bool periodic=now>=nextScan;
            if(session || spans.empty() || periodic || (update && now>=nextInstall)) {
                // Notice the first write immediately. Keep the event signalled for
                // subsequent writes until a follow-up scan reads the completed entry.
                if(update) nextInstall=now+1000;
                auto fresh=catalog::discover(&installs,session!=2);
                if(spans.empty()) {
                    auto prior=engine->remembered();
                    if(fresh.empty()) {
                        if(prior.empty()) throw filters::Failure("empty catalog",ERROR_NOT_FOUND);
                        fresh=catalog::reduce(std::set<catalog::Span>(prior.begin(),prior.end()));
                        report.limited=true;
                    } else fresh=catalog::merge(fresh,prior,report.limited,now);
                } else if(fresh.empty()) { fresh=spans; report.limited=true; }
                else fresh=catalog::merge(fresh,spans,report.limited,now);
                rescanned=fresh.size()!=spans.size() || !std::equal(fresh.begin(),fresh.end(),spans.begin(),
                    [](const catalog::Span &a,const catalog::Span &b) { return a.low==b.low && a.app==b.app; });
                spans.swap(fresh); // keep new removal deadlines even when the rules did not change
                nextScan=GetTickCount64()+Interval*1000;
                for(const auto &s:spans)
                    if(s.checkRemovalAt>now && s.checkRemovalAt<nextScan) nextScan=s.checkRemovalAt;
            }
            // Ask a core that just started at once, and again after a moment: its pipe may come later.
            const UINT64 there=tunnel::find();
            // Record the observation before a slow pipe query or filter commit.
            // Do not publish it until the rules have actually been applied.
            const bool entering=report.state!="waiting";
            UINT64 blockedAt=entering && (!there || core.way.withdrawn || core.way.direct)?wallTime():0;
            const bool moved=there!=adapter;
            adapter=there;
            // The existing adapter restriction already covers other interfaces. Cover
            // the known local proxy before a disappearing core can stall the query.
            if(moved && !there && settled && current && !core.way.direct && !core.way.listeners.empty())
                engine->gate(spans,core.way.listeners);
            glance(moved);
            const UINT64 luid=core.way.direct || core.way.withdrawn?0:there;
            if(!luid && entering && !blockedAt) blockedAt=wallTime();
            const bool urgent=rush();
            if(urgent && catalog::running(spans,report.incomplete)) grown=true;
            request.receive(spans,grown);
            rescanned|=grown;
            grown=false;
            if(rescanned) count();
            const bool keep=automatic(),same=core.way==report.way;
            // Close even if persistence failed. Never report a healthy pass in that case.
            const bool stored=!core.way.direct || saved.remember(core.way);
            const auto change=engine->apply(spans,luid,core.way.ports,keep);
            const bool released=settled && report.way.direct && !core.way.direct;
            if(urgent || moved || released) {
                // window: at most this long after the last answer that still said otherwise. Not a proof
                // that anything was sent in it. heard: direct connections to AI services, or by AI
                // programs, that the core has reported since that answer.
                const double done=clockNow();
                if(urgent && !closed) closed=done;
                if(urgent) note("timing block cause=%s by=%s window=%.0fms first=%.1fms(%s) complete=%.0fms running=%zu heard=%u",
                    core.way.rule?"rule":"mode",source,clear>0?closed-clear:-1.0,closed-rushBegin,first,done-rushBegin,active.size(),
                    recent.own+recent.other+recent.foreign+recent.unnamed);
                else if(moved) note("timing adapter=%s complete=%.0fms added=%d removed=%d running=%zu",
                    there?"up":"gone",done-begin,change.added,change.removed,active.size());
                if(released) note("timing release cause=%s usable=%d window=%.0fms complete=%.0fms offline=%llds",
                    report.way.rule?"rule":"mode",luid!=0,held>0?done-held:-1.0,done-begin,
                    std::max(0LL,static_cast<long long>(time(nullptr))-report.changed));
                burst=10;
                nextLine=0;
            }
            first=nullptr;
            health(GetTickCount64());
            if(!stored || !saved.remember(core.way)) throw filters::Failure("save block state",ERROR_WRITE_FAULT);
            paths=rescanned;
            adapterMoved=moved;
            // Anything we had to restore after a settled pass was changed by someone else.
            if(settled && !rescanned && same && luid==current && report.persistent==keep &&
               report.familyError==change.familyError && change.added) ++report.repairs;
            report.persistent=keep;
            report.way=core.way;
            report.absent=core.absent;
            current=luid;
            settled=true;
            report.filters=change.total;
            report.familyError=change.familyError;
            std::string state=luid?"protected":"waiting";
            if(state!=report.state) {
                report.state=state;
                report.changed=static_cast<long long>(time(nullptr));
                report.blockedSince=luid?0:blockedAt;
            }
            report.problem.clear();
            failure.clear();
        } catch(const filters::Failure &e) {
            // Persistent filters stay as they are. Start over with a new connection.
            settled=false;
            first=nullptr;
            engine.reset();
            drops.close();
            nextDrops=0;
            for(HANDLE &change:changes) change=nullptr; // they ended with the connection
            report.watching=false;
            report.state="error";
            report.problem=std::string(e.what())+" "+std::to_string(e.code);
            if(report.problem!=failure) note("error %s",(failure=report.problem).c_str());
        }
        told=publish(report);
        record(paths,adapterMoved);
        if(request.result==ERROR_IO_PENDING) request.result=healthy()?ERROR_SUCCESS:ERROR_GEN_FAILURE;
    }
    bool healthy() const { return told && report.problem.empty(); }
    // A report must never outlive the process it describes.
    void mark(const char *state) { report.state=state; report.changed=static_cast<long long>(time(nullptr)); publish(report); record(); }
};

void report(DWORD state,DWORD error=NO_ERROR) {
    SERVICE_STATUS s={};
    s.dwServiceType=SERVICE_WIN32_OWN_PROCESS;
    s.dwCurrentState=state;
    s.dwWin32ExitCode=error;
    if(state==SERVICE_RUNNING) s.dwControlsAccepted=SERVICE_ACCEPT_STOP|SERVICE_ACCEPT_SHUTDOWN|
        SERVICE_ACCEPT_POWEREVENT|SERVICE_ACCEPT_SESSIONCHANGE|SERVICE_ACCEPT_TIMECHANGE;
    if(state==SERVICE_START_PENDING || state==SERVICE_STOP_PENDING) { s.dwCheckPoint=1; s.dwWaitHint=30000; }
    SetServiceStatus(registration,&s);
}
DWORD WINAPI control(DWORD code,DWORD eventType,void*,void*) {
    if(code==SERVICE_CONTROL_STOP || code==SERVICE_CONTROL_SHUTDOWN) InterlockedExchange(&stopping,1);
    else if(code==ConfirmRules) InterlockedExchange(&acknowledge,1);
    else if(code==HistoryChanged) InterlockedOr(&events,32);
    else if(code==PrepareImage) InterlockedExchange(&requested,1);
    else if(code==SERVICE_CONTROL_INTERROGATE) return NO_ERROR;
    else if(code==SERVICE_CONTROL_SESSIONCHANGE && eventType==WTS_SESSION_LOGOFF) InterlockedExchange(&rescan,2);
    else if(code==SERVICE_CONTROL_POWEREVENT || code==SERVICE_CONTROL_SESSIONCHANGE) InterlockedCompareExchange(&rescan,1,0);
    else if(code!=RefreshStartup && code!=SERVICE_CONTROL_TIMECHANGE) return ERROR_CALL_NOT_IMPLEMENTED;
    if(code==SERVICE_CONTROL_POWEREVENT) {
        if(eventType==PBT_APMSUSPEND) InterlockedOr(&events,1);
        if(eventType==PBT_APMRESUMEAUTOMATIC || eventType==PBT_APMRESUMESUSPEND) InterlockedOr(&events,2);
    }
    if(code==SERVICE_CONTROL_SESSIONCHANGE) InterlockedOr(&events,4);
    if(code==SERVICE_CONTROL_TIMECHANGE) InterlockedOr(&events,16);
    SetEvent(wake);
    return NO_ERROR;
}
void WINAPI run(DWORD,LPWSTR*) {
    wake=CreateEventW(nullptr,FALSE,FALSE,nullptr);
    registration=RegisterServiceCtrlHandlerExW(Service,control,nullptr);
    if(!wake || !registration) return;
    report(SERVICE_START_PENDING);
    {
        Worker worker;
        worker.mark("starting");
        worker.pass();
        report(SERVICE_RUNNING);
        SetProcessWorkingSetSize(GetCurrentProcess(),static_cast<SIZE_T>(-1),static_cast<SIZE_T>(-1));
        while(!stopping) {
            worker.wait();
            if(stopping) break;
            worker.pass();
        }
        report(SERVICE_STOP_PENDING);
        // Stopping is not a request for direct access. The filters remain.
        worker.mark("stopped");
    }
    report(SERVICE_STOPPED);
}

struct Handle {
    SC_HANDLE h;
    explicit Handle(SC_HANDLE v):h(v) {}
    ~Handle() { if(h) CloseServiceHandle(h); }
    operator SC_HANDLE() const { return h; }
};
void last(bool ok,const char *what) { if(!ok) throw filters::Failure(what,GetLastError()); }
constexpr wchar_t Windows[]=L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion";
// Not from the environment: a user can change that before an elevated start.
std::wstring setting(const std::wstring &key,const wchar_t *name) {
    wchar_t value[MAX_PATH]={};
    DWORD size=sizeof value;
    filters::require(static_cast<DWORD>(RegGetValueW(HKEY_LOCAL_MACHINE,key.c_str(),name,RRF_RT_REG_SZ|RRF_SUBKEY_WOW6464KEY,
                                                     nullptr,value,&size)),"system folder");
    return value;
}
std::wstring target(const wchar_t *name=Service) { return setting(Windows,L"ProgramFilesDir")+L"\\"+name+L"\\"; }

void halt(SC_HANDLE service) {
    SERVICE_STATUS s={};
    // A service that is still starting refuses the request, so keep asking.
    for(int i=0;i<250;++i) {
        last(QueryServiceStatus(service,&s)!=0,"query service");
        if(s.dwCurrentState==SERVICE_STOPPED) return;
        if(s.dwCurrentState!=SERVICE_STOP_PENDING) ControlService(service,SERVICE_CONTROL_STOP,&s);
        Sleep(100);
    }
    throw filters::Failure("stop service",ERROR_SERVICE_REQUEST_TIMEOUT);
}
std::string readReport(const std::wstring &dir) {
    char body[640]={};
    DWORD size=0;
    HANDLE h=CreateFileW((dir+L"status.json").c_str(),GENERIC_READ,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,
                         nullptr,OPEN_EXISTING,0,nullptr);
    if(h==INVALID_HANDLE_VALUE) return {};
    if(!ReadFile(h,body,sizeof body-1,&size,nullptr)) size=0;
    CloseHandle(h);
    return std::string(body,size);
}
bool ready(SC_HANDLE service,const std::wstring &dir,const char *expected="") {
    for(int i=0;i<200;++i) {
        const auto body=readReport(dir);
        SERVICE_STATUS s={};
        if(!QueryServiceStatus(service,&s) || s.dwCurrentState==SERVICE_STOPPED) return false;
        if(s.dwCurrentState==SERVICE_RUNNING && body.find(expected)!=std::string::npos &&
           (body.find("\"state\":\"protected\"")!=std::string::npos ||
            body.find("\"state\":\"waiting\"")!=std::string::npos)) return true;
        Sleep(100);
    }
    return false;
}
// Running is not enough. The new program must report a completed first pass.
bool begin(SC_HANDLE service,const std::wstring &dir) {
    const bool cleared=DeleteFileW((dir+L"status.json").c_str())!=0 || GetLastError()==ERROR_FILE_NOT_FOUND;
    if(!StartServiceW(service,0,nullptr) && GetLastError()!=ERROR_SERVICE_ALREADY_RUNNING) return false;
    return cleared && ready(service,dir);
}
void configure(SC_HANDLE service,const std::wstring &command,bool startAtBoot) {
    const DWORD mode=startAtBoot?SERVICE_AUTO_START:SERVICE_DEMAND_START;
    last(ChangeServiceConfigW(service,SERVICE_WIN32_OWN_PROCESS,mode,SERVICE_ERROR_NORMAL,command.c_str(),
                              nullptr,nullptr,L"BFE\0nsi\0",L"LocalSystem",nullptr,nullptr)!=0,"update service");
    wchar_t about[]=L"Keeps selected AI applications offline unless they use the adapter of the local proxy core.";
    SERVICE_DESCRIPTIONW description={about};
    ChangeServiceConfig2W(service,SERVICE_CONFIG_DESCRIPTION,&description);
    SC_ACTION restart[3]={{SC_ACTION_RESTART,1000},{SC_ACTION_RESTART,3000},{SC_ACTION_RESTART,10000}};
    SERVICE_FAILURE_ACTIONSW recovery={};
    recovery.dwResetPeriod=3600;
    recovery.cActions=3;
    recovery.lpsaActions=restart;
    last(ChangeServiceConfig2W(service,SERVICE_CONFIG_FAILURE_ACTIONS,&recovery)!=0,"recovery actions");
    SERVICE_FAILURE_ACTIONS_FLAG always={TRUE};
    ChangeServiceConfig2W(service,SERVICE_CONFIG_FAILURE_ACTIONS_FLAG,&always);
}
// A program in use cannot be deleted, only moved. Deleting the original name after
// the next restart would also destroy a copy that was reinstalled in between.
void discard(const std::wstring &file) {
    if(DeleteFileW(file.c_str()) || GetLastError()==ERROR_FILE_NOT_FOUND) return;
    wchar_t root[MAX_PATH]={},away[MAX_PATH]={};
    GetSystemWindowsDirectoryW(root,MAX_PATH);
    if(!GetTempFileNameW((std::wstring(root)+L"\\Temp").c_str(),L"ail",0,away)) return;
    if(MoveFileExW(file.c_str(),away,MOVEFILE_REPLACE_EXISTING)) MoveFileExW(away,nullptr,MOVEFILE_DELAY_UNTIL_REBOOT);
}
void clear(const std::wstring &dir) {
    WIN32_FIND_DATAW item;
    HANDLE search=FindFirstFileW((dir+L"*").c_str(),&item);
    if(search==INVALID_HANDLE_VALUE) return;
    do {
        const std::wstring name=item.cFileName;
        if(name==L"." || name==L"..") continue;
        const bool link=(item.dwFileAttributes&FILE_ATTRIBUTE_REPARSE_POINT)!=0;
        if(!(item.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY)) discard(dir+name);
        else if(link) RemoveDirectoryW((dir+name).c_str());
        else clear(dir+name+L"\\");
    } while(FindNextFileW(search,&item));
    FindClose(search);
    RemoveDirectoryW(dir.c_str());
}
// The rules stay. They belong to our provider key, not to a service.
void withdraw(SC_HANDLE manager,const wchar_t *name) {
    Handle service(OpenServiceW(manager,name,SERVICE_ALL_ACCESS));
    if(service.h) { halt(service); last(DeleteService(service)!=0,"delete service"); }
}
void tidy(const wchar_t *name,const wchar_t *link) {
    RegDeleteKeyExW(HKEY_LOCAL_MACHINE,(std::wstring(Windows)+L"\\Uninstall\\"+name).c_str(),KEY_WOW64_64KEY,0);
    DeleteFileW((setting(std::wstring(Windows)+L"\\Explorer\\Shell Folders",L"Common Programs")+L"\\"+link+L".lnk").c_str());
    clear(target(name));
}
// Works offline and with a missing or broken service.
void uninstall() {
    Handle manager(OpenSCManagerW(nullptr,nullptr,SC_MANAGER_ALL_ACCESS));
    last(manager.h!=nullptr,"service manager");
    withdraw(manager,Service);
    withdraw(manager,Former); // both first, a running one would restore the rules
    filters::Engine().remove();
    tidy(Service,Title);
    tidy(Former,L"AI-TUN-Guard");
}

void paused(const std::wstring &dir) {
    Report r;
    r.state="paused";
    r.persistent=false;
    r.changed=static_cast<long long>(time(nullptr));
    if(!publish(r,dir)) throw filters::Failure("write pause status",ERROR_WRITE_FAULT);
}
void startup(SC_HANDLE service,bool enable) {
    last(ChangeServiceConfigW(service,SERVICE_NO_CHANGE,enable?SERVICE_AUTO_START:SERVICE_DEMAND_START,
                              SERVICE_NO_CHANGE,nullptr,nullptr,nullptr,nullptr,nullptr,nullptr,nullptr)!=0,"startup");
}
// Explicit administrator actions. Closing the window, terminating a process
// and SCM stop never remove the filters.
void manage(const std::wstring &command) {
    const auto dir=target();
    Handle manager(OpenSCManagerW(nullptr,nullptr,SC_MANAGER_CONNECT));
    last(manager.h!=nullptr,"service manager");
    Handle service(OpenServiceW(manager,Service,SERVICE_ALL_ACCESS));
    last(service.h!=nullptr,"open service");
    SERVICE_STATUS s={};
    last(QueryServiceStatus(service,&s)!=0,"query service");
    const bool running=s.dwCurrentState==SERVICE_RUNNING;
    if(!running && s.dwCurrentState!=SERVICE_STOPPED)
        throw filters::Failure("service is changing state",ERROR_SERVICE_CANNOT_ACCEPT_CTRL);
    if(command==L"record-on" || command==L"record-off") {
        const DWORD value=command==L"record-on"?1:0;
        filters::require(RegSetKeyValueW(HKEY_LOCAL_MACHINE,history::Key,L"LocalHistory",REG_DWORD,&value,sizeof value),"history");
        if(running) ControlService(service,HistoryChanged,&s);
    } else if(command==L"recheck") {
        if(!running || readReport(dir).find("\"ruleBlock\":true")==std::string::npos)
            throw filters::Failure("no rule block to acknowledge",ERROR_INVALID_STATE);
        last(ControlService(service,ConfirmRules,&s)!=0,"confirm corrected rules");
        for(int i=0;i<40;++i) {
            Sleep(100);
            const auto body=readReport(dir);
            if(body.find("\"ruleBlock\":false")!=std::string::npos &&
               body.find("\"state\":\"protected\"")!=std::string::npos) return;
        }
        throw filters::Failure("check Rule mode and direct connections",ERROR_RETRY);
    } else if(command==L"pause") {
        halt(service);
        try {
            filters::Engine().remove();
            paused(dir);
        } catch(const filters::Failure&) {
            if(running) begin(service,dir);
            throw;
        }
    } else if(command==L"resume") {
        if(!running && !begin(service,dir)) throw filters::Failure("resume",ERROR_SERVICE_NOT_ACTIVE);
    } else {
        const bool enable=command==L"auto-on",previous=automatic();
        startup(service,enable);
        if(!running) return;
        // The running worker swaps rule lifetimes in one transaction, without
        // stopping the service or releasing the fence, even for an instant.
        if(!ControlService(service,RefreshStartup,&s) ||
           !ready(service,dir,enable?"\"persistent\":true":"\"persistent\":false")) {
            startup(service,previous);
            ControlService(service,RefreshStartup,&s);
            throw filters::Failure("startup policy not confirmed",ERROR_SERVICE_REQUEST_TIMEOUT);
        }
    }
}

// Also the upgrade and repair path. The filters stay active while files are replaced.
// A version that cannot protect is withdrawn: the previous one returns, or nothing stays.
// An installation under the former name hands over: its service stops, the new one takes the
// same rules, and only a confirmed new service removes the old. No rule is lifted in between.
void install(bool repair) {
    const std::wstring dir=target(),exe=dir+L"AILatch.exe",previous=exe+L".previous",source=self();
    if(filters::build()<19045) throw filters::Failure("Windows 10 22H2 or later is required",ERROR_OLD_WIN_VERSION);
    Handle manager(OpenSCManagerW(nullptr,nullptr,SC_MANAGER_ALL_ACCESS));
    last(manager.h!=nullptr,"service manager");
    if(!CreateDirectoryW(dir.c_str(),nullptr) && GetLastError()!=ERROR_ALREADY_EXISTS) last(false,"create folder");
    DWORD attributes=GetFileAttributesW(dir.c_str());
    if(attributes==INVALID_FILE_ATTRIBUTES || (attributes&FILE_ATTRIBUTE_REPARSE_POINT))
        throw filters::Failure("folder is redirected",ERROR_INVALID_DATA);
    Handle service(OpenServiceW(manager,Service,SERVICE_ALL_ACCESS));
    const bool fresh=!service.h;
    if(fresh && GetLastError()!=ERROR_SERVICE_DOES_NOT_EXIST) last(false,"open existing service");
    Handle former(OpenServiceW(manager,Former,SERVICE_ALL_ACCESS));
    if(!former.h && GetLastError()!=ERROR_SERVICE_DOES_NOT_EXIST) last(false,"open former service");
    const bool moving=fresh && former.h!=nullptr;
    const SC_HANDLE known=moving?former.h:service.h; // in charge until now
    const bool startAtBoot=!known || automatic(moving?Former:Service);
    SERVICE_STATUS before={};
    if(known) last(QueryServiceStatus(known,&before)!=0,"query before upgrade");
    const bool stayPaused=known && !repair && before.dwCurrentState==SERVICE_STOPPED &&
        readReport(moving?target(Former):dir).find("\"state\":\"paused\"")!=std::string::npos;
    bool replaced=false,halted=false;
    try {
        if(former.h) halt(former); // never two at work
        if(!fresh) halt(service);
        halted=true;
        if(_wcsicmp(source.c_str(),exe.c_str())) {
            last(CopyFileW(source.c_str(),(exe+L".new").c_str(),FALSE)!=0,"copy program");
            replaced=MoveFileExW(exe.c_str(),previous.c_str(),MOVEFILE_REPLACE_EXISTING|MOVEFILE_WRITE_THROUGH)!=0;
            if(!replaced) {
                const DWORD reason=GetLastError();
                // A missing executable can be repaired. A failed backup must never be overwritten.
                if(reason!=ERROR_FILE_NOT_FOUND) throw filters::Failure("back up service",reason);
            }
            last(MoveFileExW((exe+L".new").c_str(),exe.c_str(),MOVEFILE_REPLACE_EXISTING|MOVEFILE_WRITE_THROUGH)!=0,"replace program");
        }
        const std::wstring command=L"\""+exe+L"\"";
        if(fresh) {
            // Starts before anyone signs in, right after the filtering engine it needs.
            service.h=CreateServiceW(manager,Service,Title,SERVICE_ALL_ACCESS,SERVICE_WIN32_OWN_PROCESS,
                SERVICE_AUTO_START,SERVICE_ERROR_NORMAL,command.c_str(),nullptr,nullptr,L"BFE\0nsi\0",nullptr,nullptr);
            last(service.h!=nullptr,"create service");
        }
        configure(service,command,startAtBoot);
        if(stayPaused) paused(dir);
        else if(!begin(service,dir)) throw filters::Failure("new version did not become ready",ERROR_SERVICE_NOT_ACTIVE);
    } catch(const filters::Failure&) {
        bool stopped=true;
        if(replaced && !fresh) {
            try { halt(service); } catch(const filters::Failure&) { stopped=false; }
            const DWORD how=MOVEFILE_REPLACE_EXISTING|MOVEFILE_WRITE_THROUGH;
            if(!MoveFileExW(previous.c_str(),exe.c_str(),how)) {
                // A mapped image may only be renamed. Keep both files until the rollback succeeds.
                const auto failed=exe+L".failed";
                last(MoveFileExW(exe.c_str(),failed.c_str(),how)!=0,"rollback: move failed service");
                if(!MoveFileExW(previous.c_str(),exe.c_str(),how)) {
                    const DWORD reason=GetLastError();
                    last(MoveFileExW(failed.c_str(),exe.c_str(),how)!=0,"rollback: neither service could be restored");
                    throw filters::Failure("rollback: restore service",reason);
                }
                discard(failed);
            }
        }
        if(!fresh) {
            if(!stopped) throw filters::Failure("rollback: service still stopping",ERROR_SERVICE_REQUEST_TIMEOUT);
            if(halted && before.dwCurrentState==SERVICE_RUNNING && !begin(service,dir))
                throw filters::Failure("rollback: protection not confirmed",ERROR_SERVICE_NOT_ACTIVE);
        }
        else {
            if(service.h) CloseServiceHandle(service.h);
            service.h=nullptr;
            if(!moving) uninstall();
            else {
                // Only the new name goes. The rules are still in force and the former service returns.
                try { withdraw(manager,Service); } catch(const filters::Failure&) {}
                clear(dir);
                if(halted && before.dwCurrentState==SERVICE_RUNNING && !begin(former,target(Former)))
                    throw filters::Failure("rollback: protection not confirmed",ERROR_SERVICE_NOT_ACTIVE);
            }
        }
        throw;
    }
    discard(previous);
    // The new service is confirmed, so a leftover of the former one is no failure. The next
    // installation removes it. Until then both would keep the same rules.
    if(former.h) CloseServiceHandle(former.h);
    former.h=nullptr;
    try { withdraw(manager,Former); tidy(Former,L"AI-TUN-Guard"); } catch(const filters::Failure&) {}
}
// Prepare a supported portable image before its first launch. Never start the file.
// The worker acknowledges only after a committed transaction and a current report.
void prepare(const wchar_t *path) {
    Handle manager(OpenSCManagerW(nullptr,nullptr,SC_MANAGER_CONNECT));
    last(manager.h!=nullptr,"service manager");
    Handle service(OpenServiceW(manager,Service,SERVICE_USER_DEFINED_CONTROL|SERVICE_QUERY_STATUS));
    last(service.h!=nullptr,"open service");
    const std::wstring input(path);
    if(input.size()<4 || input[1]!=L':' || input[2]!=L'\\' || GetDriveTypeW(input.substr(0,3).c_str())!=DRIVE_FIXED)
        throw filters::Failure("absolute local file required",ERROR_INVALID_NAME);
    struct File { HANDLE h; ~File() { if(h!=INVALID_HANDLE_VALUE) CloseHandle(h); } };
    File held{CreateFileW(path,FILE_READ_ATTRIBUTES,FILE_SHARE_READ,nullptr,OPEN_EXISTING,0,nullptr)};
    last(held.h!=INVALID_HANDLE_VALUE,"open image");
    std::vector<wchar_t> buffer(32768);
    DWORD n=GetFinalPathNameByHandleW(held.h,buffer.data(),static_cast<DWORD>(buffer.size()),VOLUME_NAME_NT);
    if(!n || n>=buffer.size()) throw filters::Failure("resolve image",ERROR_INVALID_NAME);
    const auto file=catalog::lower(buffer.data());
    if(!catalog::acceptable(file,false) || !catalog::starts(file,L"\\device\\harddiskvolume") ||
       catalog::named(file.substr(file.find_last_of(L'\\')+1))<0)
        throw filters::Failure("unsupported image",ERROR_INVALID_NAME);
    Request request;
    request.sender=true;
    RegDeleteKeyW(HKEY_LOCAL_MACHINE,RequestKey); // a sender may have exited unexpectedly
    filters::require(RegCreateKeyExW(HKEY_LOCAL_MACHINE,RequestKey,0,nullptr,REG_OPTION_VOLATILE,
                     KEY_QUERY_VALUE|KEY_SET_VALUE,nullptr,&request.key,nullptr),"prepare request");
    filters::require(RegSetValueExW(request.key,L"Image",0,REG_SZ,reinterpret_cast<const BYTE*>(file.c_str()),
                     static_cast<DWORD>((file.size()+1)*sizeof(wchar_t))),"prepare image");
    SERVICE_STATUS status={};
    last(ControlService(service,PrepareImage,&status)!=0,"request protection");
    for(int i=0;i<150;++i) {
        DWORD result=0,size=sizeof result;
        if(!RegGetValueW(request.key,nullptr,L"Result",RRF_RT_REG_DWORD,nullptr,&result,&size)) {
            filters::require(result,"confirm protection");
            return;
        }
        Sleep(100);
    }
    throw filters::Failure("confirmation timeout",ERROR_TIMEOUT);
}

// Read only. Counts per application, and whether one given program is covered.
int plan(int programs,wchar_t **program) {
    auto spans=catalog::discover();
    int count[catalog::AppCount]={};
    for(const auto &s:spans) ++count[s.app];
    for(int i=0;i<catalog::AppCount;++i) printf("%ls: %d ranges\n",catalog::Names[i],count[i]);
    printf("Proxy adapter: %s\n",tunnel::find()?"present":"absent");
    int missing=0;
    for(int i=0;i<programs;++i) if(catalog::find(spans,catalog::resolve(program[i]))<0) {
        printf("NOT COVERED: %ls\n",program[i]);
        ++missing;
    }
    return missing?1:0;
}
}

int wmain(int argc,wchar_t **argv) {
    if(argc<2) {
        SERVICE_TABLE_ENTRYW table[]={{const_cast<wchar_t*>(Service),run},{nullptr,nullptr}};
        return StartServiceCtrlDispatcherW(table)?0:1;
    }
    const std::wstring command=argv[1];
    try {
        if(command==L"plan") return plan(argc-2,argv+2);
        // Serialize administrative operations from different windows. The
        // handle is closed by the OS on process exit, including a crash.
        for(const wchar_t *name:{L"Global\\AILatch-Maintenance",L"Global\\AITunGuard-Maintenance"}) { // the second for programs with the former name
            HANDLE lock=CreateMutexW(nullptr,TRUE,name);
            if(!lock || GetLastError()==ERROR_ALREADY_EXISTS) throw filters::Failure("maintenance busy",ERROR_BUSY);
        }
        if(command==L"prepare" && argc==3) { prepare(argv[2]); puts("File covered."); return 0; }
        if(command==L"install" || command==L"repair") { install(command==L"repair"); puts("Installed."); return 0; }
        if(command==L"recheck" || command==L"record-on" || command==L"record-off" ||
           command==L"pause" || command==L"resume" || command==L"auto-on" || command==L"auto-off") {
            manage(command);
            return 0;
        }
        if(command==L"uninstall") { uninstall(); puts("Removed. Applications can connect directly again."); return 0; }
    } catch(const filters::Failure &e) {
        fprintf(stderr,"Failed: %s (%lu)\n",e.what(),e.code);
        return 1;
    }
    puts("Usage: AILatch.exe install | repair | pause | resume | auto-on | auto-off | recheck | record-on | record-off | uninstall | prepare <program> | plan [program ...]");
    return 2;
}
