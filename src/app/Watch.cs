using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;
using Microsoft.Win32;
using Timer=System.Windows.Forms.Timer;

// Which AI applications run. Blocking is the job of the service and does not depend on this.
enum Cover { Closed, Inside, PackageOnly, Outside, Unknown }
enum Alert { None, Blocked, Unconfirmed, Off, Direct, Halted, Outside } // later ones come first
struct RunningFile {
    public readonly string Path,Family;
    public RunningFile(string path,string family="") { Path=path; Family=family; }
}
static class Programs {
    // ChatGPT and Codex are one application today, with the same rules.
    public const int Count=4;
    public static Cover Coverage(State state,HashSet<RunningFile> files) {
        if(files==null) return Cover.Unknown;
        if(files.Count==0) return Cover.Closed;
        bool unknown=false,packageOnly=false;
        foreach(var file in files) {
            bool? inside=state.Covers(file.Path);
            if(inside==true) continue;
            // A known family with a newly moved executable is distinct from a copy
            // without package identity. Never let it hide a second, uncovered copy.
            if(state.Families!=null && state.Families.Contains(file.Family)) { packageOnly=true; continue; }
            if(inside==false) return Cover.Outside;
            unknown=true;
        }
        return unknown?Cover.Unknown:packageOnly?Cover.PackageOnly:Cover.Inside;
    }
    // direct: Clash itself sends this application out without a node
    public static Alert Problem(State state,Cover cover,bool direct=false) {
        if(cover==Cover.Closed || state.Kind==Kind.Starting) return Alert.None;
        if(!state.Active) return state.Kind==Kind.Fault || state.Kind==Kind.Stopped?Alert.Unconfirmed:Alert.Off;
        if(cover==Cover.Outside) return Alert.Outside;
        if(state.Held && cover==Cover.Inside) return Alert.Halted;
        if(cover==Cover.Unknown || cover==Cover.PackageOnly || state.Limited) return Alert.Unconfirmed;
        return state.Kind==Kind.Waiting?Alert.Blocked:direct?Alert.Direct:state.Degraded?Alert.Unconfirmed:Alert.None;
    }
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("kernel32.dll")] static extern IntPtr OpenProcess(int access,bool inherit,int id);
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr handle);
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,ExactSpelling=true)]
    static extern bool QueryFullProcessImageNameW(IntPtr process,int form,StringBuilder path,ref int size);
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,ExactSpelling=true)]
    static extern int GetPackageFamilyName(IntPtr process,ref int size,StringBuilder name);
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("user32.dll",CharSet=CharSet.Unicode,ExactSpelling=true)] static extern int CharLowerBuffW([In,Out] char[] text,int size);

    internal static int Which(string name) { // same order as MainWindow.Names, or -1
        if(Is(name,"ChatGPT") || Is(name,"codex")) return 0;
        if(Is(name,"claude")) return 1;
        if(Is(name,"Gemini")) return 2;
        return name.StartsWith("Antigravity",StringComparison.OrdinalIgnoreCase)?3:-1;
    }
    // The program files behind these names, written like the rules of the service. A name
    // proves nothing: the same program may run from a folder that is not protected.
    // With open given, also which of them show a window. Several stay in the background when closed.
    public static HashSet<RunningFile>[] Files(bool[] open=null) {
        var now=new HashSet<RunningFile>[Count];
        for(int i=0;i<Count;i++) now[i]=new HashSet<RunningFile>();
        try {
            var owners=open==null?null:Owners();
            var processes=Process.GetProcesses();
            try {
                foreach(var p in processes) {
                    int index=Which(p.ProcessName);
                    if(index<0) continue;
                    now[index].Add(FileOf(p.Id));
                    if(owners!=null && owners.Contains(p.Id)) open[index]=true;
                }
            } finally { foreach(var p in processes) p.Dispose(); }
            return now;
        } catch(Exception) { return null; } // retry next tick, never report a failed scan as "closed"
    }
    delegate bool Each(IntPtr window,IntPtr data);
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("user32.dll")] static extern bool EnumWindows(Each each,IntPtr data);
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr window);
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("user32.dll")] static extern IntPtr GetWindow(IntPtr window,int which);
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("user32.dll",CharSet=CharSet.Unicode,ExactSpelling=true)] static extern int GetWindowTextLengthW(IntPtr window);
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("user32.dll")] static extern int GetWindowThreadProcessId(IntPtr window,out int process);
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("dwmapi.dll")] static extern int DwmGetWindowAttribute(IntPtr window,int attribute,out int value,int size);
    // The processes with an ordinary window, minimized or not. Titles are not read.
    static HashSet<int> Owners() {
        var found=new HashSet<int>();
        EnumWindows((window,data)=> {
            int hidden,process;
            if(IsWindowVisible(window) && GetWindow(window,4)==IntPtr.Zero && GetWindowTextLengthW(window)>0 &&
               (DwmGetWindowAttribute(window,14,out hidden,4)!=0 || hidden==0)) { // 14: hidden by Windows
                GetWindowThreadProcessId(window,out process);
                found.Add(process);
            }
            return true;
        },IntPtr.Zero);
        return found;
    }
    static RunningFile FileOf(int id) {
        IntPtr process=OpenProcess(0x1000,false,id); // limited information only
        if(process==IntPtr.Zero) return new RunningFile("");
        try {
            var path=new StringBuilder(512);
            int size=path.Capacity;
            // Query the same process handle, never infer identity from a filename.
            string family=GetPackageFamilyName(process,ref size,path)==0?path.ToString():"";
            path.Clear();
            size=path.Capacity;
            if(!QueryFullProcessImageNameW(process,1,path,ref size)) {
                path.EnsureCapacity(32768);
                size=path.Capacity;
                if(!QueryFullProcessImageNameW(process,1,path,ref size)) return new RunningFile("",family);
            }
            var text=path.ToString().ToCharArray();
            CharLowerBuffW(text,text.Length);
            return new RunningFile(new string(text),family);
        } finally { CloseHandle(process); }
    }
    static bool Is(string a,string b) { return String.Equals(a,b,StringComparison.OrdinalIgnoreCase); }
}

// Is a problem worth an interruption? What the service has settled is told at first sight: Clash is
// gone, or Clash is direct. Anything uncertain has to last for two looks, so a short change stays
// quiet. An outage concerns all applications, so one reminder stands for it, once a minute at most
// when Clash goes on and off. Arrivals tells about those opened later. Protection that cannot be
// confirmed is told once in ten minutes, and so are single connections that a rule sends out. When
// Clash sends out everything, it is every time. A program outside the protected folders is always reported.
sealed class Incident {
    public enum Step { Keep, Close, Show }
    static TimeSpan Quiet(Alert problem) { return TimeSpan.FromMinutes(problem==Alert.Blocked?1:10); }
    readonly DateTime[] until=new DateTime[(int)Alert.Outside+1]; // by Alert
    int shown=-1,seen=-1;
    Alert last,next;
    bool whole; // the reminder shown was about all connections or the whole outage
    public bool Unsure { get; private set; } // it has to last for another look
    public Step Next(int index,Alert problem,DateTime now,bool all=false) {
        Unsure=false;
        if(problem==Alert.None) {
            bool open=last!=Alert.None;
            shown=seen=-1; last=next=Alert.None;
            return open?Step.Close:Step.Keep;
        }
        all|=problem==Alert.Blocked;
        if(problem==last && (all?whole:index==shown)) { seen=-1; next=Alert.None; return Step.Keep; }
        bool sure=problem==Alert.Blocked || problem==Alert.Direct || problem==Alert.Halted;
        if(!sure && (index!=seen || problem!=next)) { seen=index; next=problem; Unsure=true; return Step.Keep; }
        if(problem==Alert.Blocked || problem==Alert.Unconfirmed || problem==Alert.Direct && !all) {
            var left=until[(int)problem]-now;
            // Not marked as shown: if it lasts longer than the quiet time, it is reported then.
            if(left>TimeSpan.Zero && left<=Quiet(problem)) { shown=-1; last=Alert.None; return Step.Close; }
            until[(int)problem]=now+Quiet(problem);
        }
        shown=index; last=problem; whole=all;
        return Step.Show;
    }
    // An application opened during the outage was reported. That counts as the reminder for it.
    public void Told(int index,DateTime now) {
        until[(int)Alert.Blocked]=now+Quiet(Alert.Blocked);
        shown=index; last=Alert.Blocked; whole=true;
        seen=-1; next=Alert.None;
    }
}

// Which application was opened while the traffic was already cut? Its user has not seen why it is
// offline, so it gets a reminder of its own. The same application once a minute at most.
sealed class Arrivals {
    static readonly TimeSpan Again=TimeSpan.FromMinutes(1);
    readonly DateTime[] told=new DateTime[Programs.Count];
    bool[] known;
    public int Skipped { get; private set; } // opened, but told less than a minute ago, or -1
    public Arrivals() { Skipped=-1; }
    public int Next(bool[] running,bool cut,DateTime now) {
        Skipped=-1;
        if(!cut || known==null) known=(bool[])running.Clone();
        for(int i=0;i<known.Length;i++) known[i]&=running[i]; // closed, so it can be opened again
        for(int i=0;i<known.Length;i++) {
            if(!running[i] || known[i]) continue;
            known[i]=true;
            var ago=now-told[i];
            if(ago>=TimeSpan.Zero && ago<Again) { Skipped=i; continue; }
            told[i]=now;
            return i;
        }
        return -1;
    }
    // A reminder is on the screen. What runs now needs no other one.
    public void Told(int index,bool[] running,DateTime now) { known=(bool[])running.Clone(); told[index]=now; }
}

// What was shown and when, or why nothing was, for this user only, while the local history is on. The service keeps its
// own record and cannot see reminders. Names of the four applications, nothing about their use.
static class Notices {
    public static readonly string Folder=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"AILatch");
    public const int Most=1024*1024;
    static string last="",full="";
    // Why there is no reminder although something is wrong. Empty: there is no reason to give.
    public static string Reason(Alert problem,Incident.Step step,bool cut,bool direct,bool unsure,string again) {
        if(step==Incident.Step.Show) return "";
        if(problem==Alert.None) return cut?"held no-app Blocked":direct?"held no-app Direct":"";
        if(step==Incident.Step.Close) return "held limit "+problem;
        return again!=null?"held limit "+problem+" "+again+" opened":unsure?"held second-look "+problem:"";
    }
    // All is well again after something that was never shown.
    public static void Settle() { if(last.StartsWith("held",StringComparison.Ordinal)) Write("cleared"); }
    public static void Write(string text) {
        if(text==last) return;
        last=text;
        if(Setup.Preview) return;
        try {
            if(!Equals(Registry.GetValue(@"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\AILatch","LocalHistory",0),1)) return;
            Append(Folder,text,DateTime.UtcNow);
        } catch(Exception) { } // a reminder never depends on its record
    }
    // Seven files by date, like those of the service, each at most 1 MiB. A full one says so once.
    public static void Append(string folder,string text,DateTime now) {
        Directory.CreateDirectory(folder);
        var file=new FileInfo(Path.Combine(folder,"notices-"+(now.Ticks/TimeSpan.TicksPerDay)%7+".log"));
        if(file.Exists && file.LastWriteTimeUtc.Date!=now.Date) { file.Delete(); file.Refresh(); }
        if(file.Exists && file.Length>Most-512) {
            string mark=file.FullName+now.Date.Ticks;
            if(full==mark || file.Length>Most-128) return;
            full=mark;
            text="full, nothing more until the next UTC day";
        }
        File.AppendAllText(file.FullName,now.ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'",System.Globalization.CultureInfo.InvariantCulture)+" "+text+"\r\n");
    }
}

// Which application was just opened? What is open at the first look was not opened now, so an
// installation or an update stays quiet. If protection is not confirmed at that moment, the
// answer waits for a minute at most.
sealed class Opening {
    bool[] before;
    int waiting=-1,left;
    public int Next(bool[] now,Func<int,bool> ready) {
        if(before!=null) for(int i=0;i<Target.All.Length;i++)
            if(now[i] && !before[i]) { waiting=i; left=12; break; }
        before=(bool[])now.Clone();
        if(waiting>=0 && (!now[waiting] || left--<=0)) waiting=-1;
        if(waiting<0 || !ready(waiting)) return -1;
        int index=waiting;
        waiting=-1;
        return index;
    }
}
// Offers the online check once per sign-in, when the user opens the first application it can check.
// Windows drops the note by itself at sign-out. It holds no time, application or result.
static class Invite {
    const string Key=@"Software\AILatch";
    static bool done;
    public static bool Due { get {
        if(done || Setup.Preview) return !done;
        try { using(var note=Registry.CurrentUser.OpenSubKey(Key+@"\Session")) done=note!=null; }
        catch(Exception) { done=true; }
        return !done;
    } }
    public static void Done() {
        done=true; // even if the note cannot be written, never ask again and again
        if(Setup.Preview) return;
        try {
            using(Registry.CurrentUser.CreateSubKey(Key)) { } // the settings themselves have to last
            using(Registry.CurrentUser.CreateSubKey(Key+@"\Session",RegistryKeyPermissionCheck.Default,RegistryOptions.Volatile)) { }
        } catch(Exception) { }
    }
    public static void Again() { if(Setup.Preview) done=false; }
    // Only behind confirmed protection. A problem is reported instead, and comes first.
    public static bool Fits(State state,HashSet<RunningFile> files) {
        return state.Kind==Kind.Protected && Programs.Coverage(state,files)==Cover.Inside && !state.Limited && !state.Degraded;
    }
}

// The mark beside the clock. A green dot is fine, a red one is worth a look, and the text says why.
enum Mood { Wait, Good, Bad }
static class Tray {
    public static Mood Of(State state,Alert problem) {
        if(state.Kind==Kind.Starting) return Mood.Wait;
        return state.Kind==Kind.Protected && problem==Alert.None && !state.Degraded && !state.Limited && !state.FamilyProblem && !state.Gap?Mood.Good:Mood.Bad;
    }
    public static string Word(State state,Alert problem,bool zh) {
        var mood=Of(state,problem);
        if(mood==Mood.Good) return zh?"保护中":"Protected";
        if(mood==Mood.Wait) return zh?"正在检查":"Checking";
        if(state.Active && problem==Alert.Outside) return zh?"需要处理，有应用不在保护范围":"Needs attention, app not covered";
        if(state.Held) return state.RuleBlock?(zh?"已断网，请修正分流规则":"Offline, check routing rules"):(zh?"已断网，Clash 直连":"Offline, Clash direct");
        if(state.Active && problem==Alert.Direct) return zh?"需要处理，Clash 正在直连":"Needs attention, Clash is direct";
        if(state.Kind==Kind.Protected && state.Observed==false) return zh?"规则已就绪，出口未核实":"Rules ready, routing unverified";
        if(state.Kind==Kind.Waiting) return zh?"AI 已断网，Clash 未就绪":"AI apps offline, Clash not ready";
        if(state.Active) return zh?"需要处理，请打开查看":"Needs attention, open to see why";
        return state.Kind==Kind.Fault || state.Kind==Kind.Stopped?zh?"需要处理":"Needs attention":zh?"保护未开启":"Protection is off";
    }
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("user32.dll")] static extern bool DestroyIcon(IntPtr icon);
    // The taskbar has its own light or dark setting, apart from the one for windows.
    public static bool Bright { get {
        return Equals(Registry.GetValue(@"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize","SystemUsesLightTheme",0),1);
    } }
    public static Icon Draw(Mood mood,int size,bool bright=false) {
        Color line=bright?Emblem.Ink:Color.White,core=mood==Mood.Wait?line:mood==Mood.Bad?Look.Red:bright?Look.Green:Emblem.Good;
        using(var image=new Bitmap(size,size)) {
            using(var g=Graphics.FromImage(image)) {
                g.SmoothingMode=SmoothingMode.AntiAlias;
                g.PixelOffsetMode=PixelOffsetMode.Half;
                g.ScaleTransform(size/256f,size/256f);
                Emblem.Draw(g,size,line,core);
            }
            IntPtr handle=image.GetHicon();
            try { using(var icon=Icon.FromHandle(handle)) return (Icon)icon.Clone(); }
            finally { DestroyIcon(handle); }
        }
    }
}

sealed class Watcher : IDisposable {
    readonly Timer timer=new Timer { Interval=500 };
    readonly Func<State> state;
    readonly Action open;
    readonly Action<int> check;
    public event Action<State,Alert> Seen;
    bool scanning,disposed,direct,cut,ready;
    readonly DateTime started=DateTime.UtcNow;
    int turn;
    readonly Incident incident=new Incident();
    readonly Opening opening=new Opening();
    readonly Arrivals arrivals=new Arrivals();
    Reminder reminder;

    public Watcher(Func<State> readState,Action openWindow,Action<int> startCheck) {
        state=readState; open=openWindow; check=startCheck;
        timer.Tick+=(s,e)=>Tick();
        timer.Start();
    }
    // At sign-in and after waking up, Clash needs a moment. That is no outage unless it lasts.
    // up: seconds since this program started, wake: since the computer woke up, or -1
    public static bool Early(bool ready,double up,double wake) { return !ready && up>=0 && up<30 || wake>=0 && wake<15; }
    async void Tick() {
        if(scanning || disposed) return;
        // The report of the service is read twice a second, the applications every five seconds. Once
        // Clash is gone, direct or back they are looked at right away, and more often while it lasts.
        var report=state();
        bool all=report.Active && report.Direct;
        bool gone=report.Kind==Kind.Waiting && !report.Held;
        if(all==direct && gone==cut && ++turn<(gone?2:all?4:10)) return;
        turn=0; direct=all; cut=gone;
        ready|=report.Kind==Kind.Protected;
        scanning=true;
        try {
            bool[] windows=null;
            Route route=null;
            var files=await Task.Run(()=> {
                if(Invite.Due) windows=new bool[Programs.Count];
                var now=Programs.Files(windows);
                if(!all && !report.Inspected.HasValue && report.Kind==Kind.Protected && now!=null && Array.Exists(now,x=>x.Count>0)) route=Route.Read();
                return now;
            });
            if(disposed) return;
            all|=route!=null && route.All;
            if(files==null) {
                if(Seen!=null) Seen(report,Alert.Unconfirmed);
                Notices.Write("held scan-failed");
                incident.Next(-1,Alert.None,DateTime.UtcNow);
                return;
            }
            int index=-1;
            Alert problem=Alert.None;
            for(int i=0;i<files.Length;i++) {
                if(files[i].Count==0) continue;
                var next=Programs.Problem(report,Programs.Coverage(report,files[i]),all || route!=null && route.Direct(i));
                if(next==Alert.None && report.Kind==Kind.Protected && report.Observed.HasValue && !report.Inspected.HasValue && route==null)
                    next=Alert.Unconfirmed;
                if((int)next>(int)problem) { index=i; problem=next; }
            }
            // Direct mode is worth a red icon even before an application is opened.
            if(Seen!=null) Seen(report,problem==Alert.None && all?Alert.Direct:problem);
            var time=DateTime.UtcNow;
            if(gone && problem<=Alert.Blocked && Early(ready,(time-started).TotalSeconds,State.SinceWake())) { Notices.Write("held early"); return; }
            var step=incident.Next(index,problem,time,problem==Alert.Halted || problem==Alert.Direct && all);
            var running=Array.ConvertAll(files,x=>x.Count>0);
            int opened=arrivals.Next(running,gone,time);
            bool single=step!=Incident.Step.Show && opened>=0 && problem==Alert.Blocked;
            if(single) { index=opened; step=Incident.Step.Show; incident.Told(index,time); }
            else if(step==Incident.Step.Show && problem==Alert.Blocked) arrivals.Told(index,running,time);
            if(step==Incident.Step.Show)
                Notices.Write("shown "+problem+" "+MainWindow.Called(index)+(single?" opened":"")+(report.RuleBlock?" rule":"")+
                    " state-age="+(int)Math.Max(0,(time-report.Changed.ToUniversalTime()).TotalSeconds)+"s");
            else {
                if(step==Incident.Step.Close && problem==Alert.None) Notices.Write("cleared");
                string held=Notices.Reason(problem,step,gone,all,incident.Unsure,arrivals.Skipped<0?null:MainWindow.Called(arrivals.Skipped));
                if(held.Length>0) Notices.Write(held); else if(problem==Alert.None) Notices.Settle();
            }
            int first=windows==null?-1:opening.Next(windows,i=>step==Incident.Step.Keep && problem==Alert.None &&
                reminder==null && Invite.Fits(report,files[i]));
            if(step==Incident.Step.Keep) {
                if(first<0) return;
                Invite.Done();
                Show(first,Alert.None,()=>check(first));
                return;
            }
            if(reminder!=null) reminder.Close();
            if(step==Incident.Step.Show) Show(index,problem,open,report.RuleBlock,single);
        } finally { scanning=false; }
    }
    void Show(int index,Alert problem,Action accepted,bool rule=false,bool single=false) {
        reminder=new Reminder(index,problem,MainWindow.Chinese(),rule,single);
        reminder.Accepted+=accepted;
        reminder.FormClosed+=(s,e)=>reminder=null;
        reminder.Show();
    }
    public void Dispose() {
        if(disposed) return;
        disposed=true;
        timer.Dispose();
        if(reminder!=null) reminder.Close();
    }
}

// Never takes the keyboard away from the application that was just opened.
sealed class Reminder : Form, IZoom {
    const float W=372,H=164;
    readonly int index;
    readonly string title,about;
    readonly bool calm,outage; // an offer, or only offline. Everything else is a warning
    readonly Pill yes=new Pill { Style=Style.Main },no=new Pill();
    readonly Timer life=new Timer { Interval=25000 };
    public event Action Accepted;
    public float Zoom { get; private set; }
    protected override bool ShowWithoutActivation { get { return true; } }
    protected override CreateParams CreateParams { get {
        var p=base.CreateParams;
        p.ExStyle|=0x80|8; // no taskbar button, always on top
        return p;
    } }
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("dwmapi.dll")] static extern int DwmSetWindowAttribute(IntPtr window,int attribute,ref int value,int size);

    // single: one application was opened while Clash was already gone
    public Reminder(int target,Alert problem,bool zh,bool rule=false,bool single=false) {
        index=target; calm=problem==Alert.None; outage=problem==Alert.Blocked;
        string name=MainWindow.Called(target);
        if(problem==Alert.None) {
            title=zh?"要检测一下 "+name+" 吗？":"Check "+name+"?";
            about=zh?"保护已开启。点击后才会联网，查看出口地区和 DNS 等。本次开机只问一次。":
                "Protection is on. A check goes online only after your click. Asked once per sign-in.";
        } else if(problem==Alert.Outside) {
            title=zh?name+" 需要处理":name+" needs attention";
            about=zh?"程序从保护范围外启动，可能直接联网。请先退出该应用，再检查安装位置。":
                "This copy may connect directly. Close it and check its installation folder.";
        } else if(problem==Alert.Halted) {
            title=zh?"检测到直连，AI 已断网":"Direct route found, AI apps cut off";
            about=rule?(zh?"请修正 Clash 分流规则，切回 Rule 模式，然后在保护页复核并重试。":
                "Fix the routing rule, switch to Rule mode and choose Recheck rules in Protection."):
                (zh?"Clash 正在直连，切换瞬间的请求可能已经发出。切回代理节点后自动恢复。":"Clash is direct. A request made at that moment may have left. Select a proxy node to reconnect.");
        } else if(problem==Alert.Direct) {
            title=zh?name+" 正在直连":name+" connects directly";
            about=zh?"发现直连，尚未确认阻断。请先暂停使用，切回 Rule（规则）模式或检查分流规则。":
                "Direct route detected. Block not yet confirmed. Pause use, switch back to Rule mode or check its rules.";
        } else if(problem==Alert.Unconfirmed) {
            title=zh?name+" 需要处理":name+" needs attention";
            about=zh?"暂时无法核实保护，请先暂停使用该应用，在 AI Latch 中查看状态。":
                "Protection could not be confirmed. Pause use of this app and check AI Latch.";
        } else if(problem==Alert.Blocked) {
            title=single?zh?name+" 现在没有网络":name+" is offline":zh?"Clash 已断开，AI 已断网":"Clash is off, AI apps are offline";
            about=zh?"没有直连。开启 Clash 的虚拟网卡模式后自动恢复，只能有一个 Clash 在运行。":
                "Nothing connects directly. Turn on Tun Mode in Clash to reconnect, with only one Clash running.";
        } else {
            title=zh?name+" 的保护未开启":name+" has no protection";
            about=zh?"应用可能直接联网。请先退出它，开启保护后再使用。":"It may connect directly. Close the app until protection is on.";
        }
        yes.Text=problem==Alert.None?zh?"开始检测":"Run check":zh?"查看状态":"See why";
        no.Text=problem==Alert.None?zh?"暂不检测":"Not now":zh?"忽略":"Ignore";
        Text=MainWindow.Product;
        AccessibleName=title+". "+about;
        AutoScaleMode=AutoScaleMode.None;
        FormBorderStyle=FormBorderStyle.None;
        StartPosition=FormStartPosition.Manual;
        ShowInTaskbar=false;
        DoubleBuffered=true;
        using(var g=CreateGraphics()) Look.Scale=Zoom=g.DpiX/96f;
        Look.Now=MainWindow.Pick(MainWindow.SavedLook());
        BackColor=yes.BackColor=no.BackColor=Look.Now.Card;
        var area=Screen.PrimaryScreen.WorkingArea;
        Size=new Size(Px(W),Px(H));
        Location=new Point(area.Right-Width-Px(16),area.Bottom-Height-Px(16));
        no.SetBounds(Px(W-214),Px(H-48),Px(94),Px(32));
        yes.SetBounds(Px(W-112),Px(H-48),Px(96),Px(32));
        Controls.Add(yes); Controls.Add(no);
        yes.Click+=(s,e)=> { Close(); if(Accepted!=null) Accepted(); };
        no.Click+=(s,e)=>Close();
        if(AppIcons.Apps[index]==null) {
            var icons=new Thread(()=> {
                AppIcons.Load();
                try { if(IsHandleCreated && !IsDisposed) BeginInvoke((Action)Invalidate); } catch(InvalidOperationException) { } // already closed
            }) { IsBackground=true };
            icons.SetApartmentState(ApartmentState.STA);
            Shown+=(s,e)=>icons.Start();
        }
        life.Tick+=(s,e)=> { if(!Bounds.Contains(Cursor.Position)) Close(); };
        life.Start();
    }
    // Offline is safe and amber. Red is for traffic that left or may leave directly.
    Color Tone { get { return calm?Look.Green:outage?Look.Amber:Look.Red; } }
    static int Px(float size) { return (int)Math.Round(size*Look.Scale); }
    protected override void OnHandleCreated(EventArgs e) {
        base.OnHandleCreated(e);
        int round=2;
        DwmSetWindowAttribute(Handle,33,ref round,4);
    }
    protected override void OnPaint(PaintEventArgs e) {
        Look.Of(this);
        var t=Look.Now;
        e.Graphics.Clear(t.Card);
        if(!calm) using(var edge=new SolidBrush(Tone)) e.Graphics.FillRectangle(edge,0,0,Width,Px(4)); // tells both kinds apart at a glance
        var s=new Sketch(e.Graphics);
        s.App(index,18,18,40);
        s.Text(title,70,30,14.5f,t.Ink,true,0,W-84);
        s.Wrap(about,70,46,W-88,58,12.5f,t.Muted);
        s.Emblem(18,H-42,20,Tone);
        s.Text(MainWindow.Product,44,H-32,12,t.Faint,false,0,80);
    }
    protected override void Dispose(bool disposing) { if(disposing) life.Dispose(); base.Dispose(disposing); }
}

// From the time when the application was called AI-TUN-Guard: the choices of this user move along.
static class Moved {
    const string Old=@"Software\AITunGuard",New=@"Software\AILatch",Run=@"Software\Microsoft\Windows\CurrentVersion\Run";
    public static void Settings() {
        if(Setup.Preview) return;
        try {
            using(var old=Registry.CurrentUser.OpenSubKey(Old)) {
                if(old==null) return;
                using(var now=Registry.CurrentUser.OpenSubKey(New)) if(now!=null) return;
                using(var now=Registry.CurrentUser.CreateSubKey(New))
                    foreach(string name in old.GetValueNames()) now.SetValue(name,old.GetValue(name),old.GetValueKind(name));
            }
        } catch(Exception) { } // the defaults apply
    }
    // Once the former program is gone, nothing of it stays in the settings of this user.
    public static void Clean() {
        if(File.Exists(Setup.FormerWindow) || !File.Exists(Setup.Window)) return;
        try {
            Settings();
            using(var run=Registry.CurrentUser.OpenSubKey(Run,true)) {
                var entry=run==null?null:run.GetValue("AI-TUN-Guard") as string;
                if(entry!=null && entry.IndexOf(Setup.FormerWindow,StringComparison.OrdinalIgnoreCase)>=0) run.DeleteValue("AI-TUN-Guard",false);
            }
            Registry.CurrentUser.DeleteSubKeyTree(Old,false);
        } catch(Exception) { }
    }
}

// On after installation unless the user turned it off. It starts at sign-in. The start entry
// is the switch: once it is gone, this process leaves by itself within seconds.
sealed class Background : ApplicationContext {
    const string Key=@"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run",Name="AI Latch";
    readonly Watcher watcher;
    readonly NotifyIcon tray=new NotifyIcon();
    readonly Timer timer=new Timer { Interval=5000 };
    int missing,starting;
    bool leaving;
    string shown="",next="";
    bool bright; // taskbar colour the icon was drawn for
    static bool replaced;
    readonly DateTime version=File.GetLastWriteTimeUtc(Setup.Window);

    public static bool Enabled { get { return Registry.GetValue(Key,Name,null)!=null; } }
    public static void Set(bool on) {
        if(on) {
            Registry.SetValue(Key,Name,"\""+Setup.Window+"\" --watch");
            try { using(Process.Start(new ProcessStartInfo(Setup.Window,"--watch") { UseShellExecute=false })) { } }
            catch { Set(false); throw; }
        } else using(var run=Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Run",true))
            if(run!=null) run.DeleteValue(Name,false);
    }
    // What the user chose is kept. Without a choice the installed window turns it on.
    public static void Choose(bool on) { Registry.SetValue(MainWindow.Choice,"Tray",on?1:0); Set(on); }
    public static void Default() {
        if(Setup.Preview) return;
        Moved.Clean();
        try {
            if(!Enabled && File.Exists(Setup.Window) && Registry.GetValue(MainWindow.Choice,"Tray",null)==null) Set(true);
        } catch(Exception) { } // only the icon is missing, protection does not depend on it
    }
    public static void Run() {
        if(Setup.Preview) return;
        bool first;
        using(new Mutex(true,@"Local\AILatch.Watch",out first)) if(first && Enabled)
            using(var context=new Background()) Application.Run(context);
        if(replaced) using(Process.Start(new ProcessStartInfo(Setup.Window,"--watch") { UseShellExecute=false })) { }
    }
    Background() {
        watcher=new Watcher(State.Read,()=>Open(-1),Open);
        Notices.Write("reminders on version="+typeof(Background).Assembly.GetName().Version.ToString(3));
        bool zh=MainWindow.Chinese();
        var menu=new ContextMenu();
        menu.MenuItems.Add(zh?"打开 AI Latch":"Open AI Latch",(s,e)=>Open(-1));
        menu.MenuItems.Add(zh?"关闭图标和提醒":"Turn off icon and reminders",(s,e)=> { Choose(false); Tick(); });
        watcher.Seen+=Paint;
        Paint(State.Read(),Alert.Unconfirmed);
        tray.ContextMenu=menu;
        tray.MouseClick+=(s,e)=> { if(e.Button==MouseButtons.Left) Open(-1); };
        timer.Tick+=(s,e)=>Tick();
        timer.Start();
    }
    // Like a reminder, a change has to last for two looks, so waking up does not flicker.
    // Only a direct connection shows at once.
    void Paint(State state,Alert problem) {
        var mood=Tray.Of(state,problem);
        // The service needs a moment after sign-in. Say nothing yet, but not for longer than a minute.
        starting=mood==Mood.Wait?starting+1:0;
        if(mood==Mood.Wait && starting<12) return;
        string text=MainWindow.Product+": "+Tray.Word(state,problem,MainWindow.Chinese());
        bool now=Tray.Bright;
        if(text==shown && now==bright) { next=""; return; }
        if(shown!="" && text!=shown && text!=next && problem!=Alert.Direct && problem!=Alert.Halted) { next=text; return; }
        shown=text; next=""; bright=now;
        var old=tray.Icon;
        tray.Icon=Tray.Draw(mood,SystemInformation.SmallIconSize.Width,bright);
        tray.Text=text;
        if(old!=null) old.Dispose();
        else tray.Visible=true;
    }
    void Tick() {
        // An update moves the file for a moment. Only a lasting absence is a removal.
        bool here=File.Exists(Setup.Window);
        missing=here?0:missing+1;
        if(missing>2) Set(false);
        if(!Enabled && !leaving) { leaving=true; tray.Visible=false; watcher.Dispose(); Notices.Write("reminders off"); }
        bool updated=here && File.GetLastWriteTimeUtc(Setup.Window)!=version;
        if(!leaving && !updated) return;
        replaced=Enabled; // updated, or switched on again meanwhile
        ExitThread();
    }
    // The window is a process of its own. Closing it gives everything back and leaves this small helper.
    static void Open(int check) {
        try {
            if(!MainWindow.ShowOther(check))
                using(Process.Start(new ProcessStartInfo(Setup.Window,check<0?"":"--check "+check) { UseShellExecute=false })) { }
        } catch(Exception) { } // the file is being replaced by an update
    }
    protected override void Dispose(bool disposing) {
        if(disposing) { timer.Dispose(); watcher.Dispose(); if(tray.Icon!=null) tray.Icon.Dispose(); tray.Dispose(); }
        base.Dispose(disposing);
    }
}
