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
    public static HashSet<RunningFile>[] Files() {
        var now=new HashSet<RunningFile>[Count];
        for(int i=0;i<Count;i++) now[i]=new HashSet<RunningFile>();
        try {
            var found=Desktops.Named(name=>Which(name.EndsWith(".exe",StringComparison.OrdinalIgnoreCase)?name.Substring(0,name.Length-4):name));
            if(found==null) return null;
            foreach(var one in found) now[one.Value].Add(FileOf(one.Key));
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
    public static HashSet<int> Owners() {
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

// Direct routes are urgent. Uncertain readings must survive a second look.
sealed class Incident {
    public enum Step { Keep, Close, Show }
    readonly DateTime[] until=new DateTime[Programs.Count];
    int shown=-1,seen=-1;
    Alert last,next;
    bool whole,wasRule; // a global warning includes every app
    public bool Unsure { get; private set; } // it has to last for another look
    public Step Next(int index,Alert problem,DateTime now,bool all=false,bool rule=false) {
        Unsure=false;
        if(problem==Alert.None || problem==Alert.Blocked) {
            bool open=last!=Alert.None;
            shown=seen=-1; last=next=Alert.None;
            return open?Step.Close:Step.Keep;
        }
        if(problem==last && wasRule==rule && (all?whole:index==shown)) { seen=-1; next=Alert.None; return Step.Keep; }
        bool sure=problem==Alert.Direct || problem==Alert.Halted;
        if(!sure && (index!=seen || problem!=next)) { seen=index; next=problem; Unsure=true; return Step.Keep; }
        // Only a noisy, unverified app reading gets a cooldown. A fresh direct
        // incident or a service failure must never be silenced by an earlier one.
        if(problem==Alert.Unconfirmed && index>=0) {
            var left=until[index]-now;
            if(left>TimeSpan.Zero && left<=TimeSpan.FromMinutes(10)) { shown=-1; last=Alert.None; return Step.Close; }
            until[index]=now.AddMinutes(10);
        }
        shown=index; last=problem; whole=all; wasRule=rule;
        return Step.Show;
    }
}

// Explain an existing app's outage on the first foreground sample. The tray
// separately explains any new launch it closed, even without a visible window.
sealed class OfflineFocus {
    readonly bool[] told=new bool[Programs.Count];
    // Clash can go and come back several times in a row. The first time is told at once. After that,
    // an outage within a minute of the last one has to last before it is told again.
    static readonly TimeSpan Near=TimeSpan.FromSeconds(60),Lasting=TimeSpan.FromSeconds(10);
    bool open,informed;
    DateTime ended=DateTime.MinValue,quiet=DateTime.MinValue;
    public void Begin(DateTime start) {
        if(open) ended=start; // one outage directly after the other
        open=true;
        Array.Clear(told,0,told.Length);
        if(ended==DateTime.MinValue || start-ended>Near) informed=false;
        quiet=informed?start+Lasting:DateTime.MinValue;
    }
    public void End(DateTime now) {
        Array.Clear(told,0,told.Length);
        if(open) { open=false; ended=now; }
    }
    public void Opened(int app,bool alreadyTold=false) { told[app]=alreadyTold; }
    public bool Due(int app,DateTime now) {
        if(app<0 || told[app] || now<quiet) return false;
        told[app]=informed=true;
        return true;
    }
}

// What was shown and when, or why nothing was, for this user only, while the local history is on. The service keeps its
// own record and cannot see reminders. Names of the four applications, nothing about their use.
static class Notices {
    public static readonly string Folder=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"AILatch");
    public const int Most=1024*1024;
    static string last="",full="";
    static string Clock(DateTime time) { return time.ToString("HH:mm:ss.fff'Z'",System.Globalization.CultureInfo.InvariantCulture); }
    // When Windows started the application, and how long it took until it was noticed here.
    public static string Opened(Door.Step step,DateTime seen) {
        return MainWindow.Called(step.App)+" start="+Clock(step.All[0].Start)+" seen-after="+(long)(seen-step.All[0].Start).TotalMilliseconds+"ms";
    }
    // Why there is no reminder although something is wrong. Empty: there is no reason to give.
    public static string Reason(Alert problem,Incident.Step step,bool unsure) {
        if(step==Incident.Step.Show || problem==Alert.None || problem==Alert.Blocked) return "";
        if(step==Incident.Step.Close) return "held limit "+problem;
        return unsure?"held second-look "+problem:"";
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

// The mark beside the clock. A green dot is fine, a red one is worth a look, and the text says why.
enum Mood { Wait, Good, Bad }
static class Tray {
    public static Mood Of(State state,Alert problem) {
        if(state.Kind==Kind.Starting || state.Kind==Kind.Waiting && !state.Held &&
            problem<=Alert.Blocked && !state.Limited && !state.Degraded && !state.FamilyProblem && !state.Gap) return Mood.Wait;
        if(state.Basic && problem==Alert.None && !state.Degraded && !state.Limited && !state.FamilyProblem && !state.Gap) return Mood.Wait;
        return state.Kind==Kind.Protected && problem==Alert.None && !state.Degraded && !state.Limited && !state.FamilyProblem && !state.Gap?Mood.Good:Mood.Bad;
    }
    public static string Word(State state,Alert problem,bool zh) {
        var mood=Of(state,problem);
        if(mood==Mood.Good) return zh?"保护中":"Protected";
        if(state.Kind==Kind.Starting) return zh?"正在检查":"Checking";
        if(state.Active && problem==Alert.Outside) return zh?"需要处理，有应用不在保护范围":"Needs attention, app not covered";
        if(state.Held && !state.RuleBlock && (state.Inspected==false || state.Observed==false))
            return zh?"已断网，等待核实代理":"Offline, verifying proxy";
        if(state.Held) return state.RuleBlock?(zh?"已断网，请修正分流规则":"Offline, check routing rules"):(zh?"已断网，Clash 直连":"Offline, Clash direct");
        if(state.Active && problem==Alert.Direct) return zh?"需要处理，Clash 正在直连":"Needs attention, Clash is direct";
        if(mood==Mood.Wait && state.Basic) return zh?"基础保护，无法识别 Clash 直连":"Basic protection, direct unseen";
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
    readonly Timer timer=new Timer { Interval=500 },fast=new Timer { Interval=200 }; // fast: only during an outage
    readonly Func<State> state;
    readonly Action<Destination> open;
    public event Action<State,Alert> Seen;
    bool scanning,disposed,direct,cut;
    int turn=10; // take the first sample at the first tick
    readonly Incident incident=new Incident();
    readonly Door door=new Door(DateTime.UtcNow,Door.SignedIn());
    readonly Desktops desktops=new Desktops();
    readonly OfflineFocus focus=new OfflineFocus();
    bool looking,hold,rule,owed;
    int owedApp;
    DateTime since;
    Reminder reminder;

    public Watcher(Func<State> readState,Action<Destination> openWindow) {
        state=readState; open=openWindow;
        timer.Tick+=(s,e)=>Tick();
        fast.Tick+=(s,e)=>Look(true);
        timer.Start();
    }
    // Closing is only for new desktop launches. Network restrictions are independent.
    async void Look(bool cut) {
        if(looking || disposed) return;
        looking=true;
        try {
            bool on=hold;
            int front=-1;
            var from=since;
            var seen=DateTime.UtcNow;
            HashSet<int> windows=null;
            var stayed=new HashSet<int>();
            var steps=await Task.Run(()=> {
                var now=desktops.Find();
                if(now==null) return null;
                seen=DateTime.UtcNow;
                // A launch can arrive between two service reports. Recheck before closing it.
                var list=door.Look(now,cut,from,seen,on,()=>SameOutage(state(),from) && (!on || Door.Enabled));
                foreach(var step in list) if(step.Closing) {
                    if(windows==null && !step.Again) windows=Programs.Owners();
                    foreach(var one in step.All) if(!Desktops.Close(one)) stayed.Add(step.App);
                }
                if(cut) front=Desktops.Foreground(now);
                return list;
            });
            if(disposed || steps==null) return;
            bool explainedClose=false;
            foreach(var step in steps) {
                bool closed=step.Closing && !stayed.Contains(step.App);
                if(!step.Closing) Notices.Write("opened "+Notices.Opened(step,seen));
                else if(!closed) { door.LeftOpen(step.App); Notices.Write("not-closed "+Notices.Opened(step,seen)); }
                else if(!step.Again) Notices.Write("kept-closed "+Notices.Opened(step,seen)+" closed-after="+(long)(DateTime.UtcNow-step.All[0].Start).TotalMilliseconds+
                    "ms processes="+step.All.Count+" window="+(step.All.Exists(d=>windows.Contains(d.Id))?1:0));

                if(!step.Notify || !fast.Enabled || from!=since) continue;
                if(step.Closing) {
                    if(!direct) {
                        explainedClose=true;
                        if(!closed) focus.Opened(step.App,true);
                        Offline(step.App,closed);
                    }
                    else if(reminder==null) Show(step.App,Alert.Halted,rule,closed);
                } else focus.Opened(step.App);
            }
            if(cut && fast.Enabled && from==since && !direct && !explainedClose &&
                (reminder==null || reminder.Offline && !reminder.ClosedLaunch) && focus.Due(front,DateTime.UtcNow)) Offline(front,false);
        } finally { looking=false; }
    }
    void Offline(int app,bool closed) {
        if(reminder!=null) {
            if(reminder.Repeat(app,closed)) return;
            // A warning about a direct route that is over must not hide why an application was just
            // closed. If nobody has seen it yet, it comes back after this outage.
            if(!reminder.Offline) {
                if(!reminder.Over) return;
                owed=reminder.Owed;
                owedApp=reminder.App;
            }
        }
        Notices.Write("shown Blocked "+MainWindow.Called(app)+(closed?" closed":" foreground"));
        Show(app,Alert.Blocked,false,closed);
    }
    internal static bool Fault(State report) {
        return report.Kind==Kind.Stopped || report.Kind==Kind.Fault || report.Kind==Kind.Missing;
    }
    internal static bool Outage(State report) {
        return report.Kind==Kind.Waiting || report.Active && report.Direct;
    }
    internal static bool SameOutage(State report,DateTime since) {
        return Outage(report) && report.OutageStart==since;
    }
    async void Tick() {
        if(scanning || disposed) return;
        // The report of the service is read twice a second, the applications every five seconds. Once
        // Clash is gone, direct or back they are looked at right away, and more often while it lasts.
        var report=state();
        // Removed together with its files: this helper is about to leave, and there is nothing to warn about.
        if(!Setup.Preview && report.Kind==Kind.Missing && !File.Exists(Setup.Window)) {
            fast.Stop();
            if(reminder!=null) reminder.Close();
            return;
        }
        bool all=report.Active && report.Direct;
        bool gone=report.Kind==Kind.Waiting && !report.Held;
        bool reasonChanged=rule!=report.RuleBlock;
        rule=report.RuleBlock;
        bool closing=Outage(report);
        bool newOutage=closing && (!fast.Enabled || since!=report.OutageStart);
        if(newOutage) focus.Begin(report.OutageStart);
        else if(!closing || !gone && cut) focus.End(DateTime.UtcNow);
        if(closing) {
            since=report.OutageStart;
            hold=Door.Enabled;
            fast.Interval=hold?200:500;
            if(!fast.Enabled) fast.Start();
        } else fast.Stop();
        if((!gone || newOutage) && reminder!=null && reminder.Offline) reminder.Close();
        if(owed && reminder==null && report.Kind==Kind.Protected) {
            Show(owedApp,Alert.Halted,false);
            reminder.Past();
            Notices.Write("shown-again Halted");
        }
        if(!newOutage && !reasonChanged && all==direct && gone==cut && ++turn<(gone?2:all?4:10)) return;
        bool justOffline=gone && !cut;
        turn=0; direct=all; cut=gone;
        if(!closing || newOutage || justOffline) Look(closing);
        scanning=true;
        try {
            Route route=null;
            var files=await Task.Run(()=> {
                var now=Programs.Files();
                if(!all && !report.Inspected.HasValue && report.Kind==Kind.Protected && now!=null && Array.Exists(now,x=>x.Count>0)) route=Route.Read();
                return now;
            });
            if(disposed) return;
            all|=route!=null && route.All;
            if(files==null) Notices.Write("held scan-failed");
            int index=-1;
            Alert problem=files==null || Fault(report)?Alert.Unconfirmed:Alert.None;
            if(files!=null && !Fault(report)) for(int i=0;i<files.Length;i++) {
                if(files[i].Count==0) continue;
                var next=Programs.Problem(report,Programs.Coverage(report,files[i]),all || route!=null && route.Direct(i));
                if(next==Alert.None && report.Kind==Kind.Protected && report.Observed.HasValue && !report.Inspected.HasValue && route==null)
                    next=Alert.Unconfirmed;
                if((int)next>(int)problem) { index=i; problem=next; }
            }
            if(report.Held && problem<Alert.Halted) { index=-1; problem=Alert.Halted; }
            if(Seen!=null) Seen(report,problem==Alert.None && all?Alert.Direct:problem);
            var time=DateTime.UtcNow;
            var step=incident.Next(index,problem,time,problem==Alert.Halted || problem==Alert.Direct && all,report.RuleBlock);
            if(step==Incident.Step.Show) {
                Notices.Write("shown "+problem+" "+(index<0?"no-app":MainWindow.Called(index))+(report.RuleBlock?" rule":"")+
                    " state-age="+(int)Math.Max(0,(time-report.Changed.ToUniversalTime()).TotalSeconds)+"s");
                Show(index,problem,report.RuleBlock);
            } else {
                if(step==Incident.Step.Close && reminder!=null && !reminder.Offline && !(report.Kind==Kind.Protected && reminder.Past())) reminder.Close();
                string held=Notices.Reason(problem,step,incident.Unsure);
                if(held.Length>0) Notices.Write(held);
                else if(step==Incident.Step.Close) Notices.Write("cleared");
                else if(problem==Alert.None || problem==Alert.Blocked) Notices.Settle();
            }
        } finally { scanning=false; }
    }
    void Show(int index,Alert problem,bool rule,bool closed=false) {
        if(problem!=Alert.Blocked) owed=false; // the new warning says more
        if(reminder!=null) reminder.Close();
        var next=new Reminder(index,problem,MainWindow.Chinese(),rule,closed);
        next.Accepted+=open;
        next.FormClosed+=(s,e)=> { if(reminder==next) reminder=null; };
        reminder=next;
        next.Show();
    }
    public void Dispose() {
        if(disposed) return;
        disposed=true;
        timer.Dispose(); fast.Dispose();
        if(reminder!=null) reminder.Close();
    }
}

// Never takes the keyboard away from the application that was just opened.
sealed class Reminder : Form, IZoom {
    const float W=372;
    readonly float height;
    readonly int index;
    string title,about;
    readonly bool halted,chinese;
    bool seen;     // someone was at the computer since it was shown
    int left=25;   // seconds from then on
    readonly uint input=LastInput();
    readonly Pill action=new Pill { Style=Style.Main };
    readonly Timer life=new Timer();
    readonly bool stopped;
    public bool Offline { get; private set; }
    public bool ClosedLaunch { get { return stopped; } }
    public int App { get { return index; } }
    public bool Over { get; private set; } // tells of something that has ended
    public bool Owed { get { return Over && !seen; } }
    public bool Repeat(int app,bool closed) {
        if(!Offline || app!=index || closed!=stopped) return false;
        life.Stop();
        life.Start();
        return true;
    }
    public event Action<Destination> Accepted;
    public float Zoom { get; private set; }
    protected override bool ShowWithoutActivation { get { return true; } }
    protected override CreateParams CreateParams { get {
        var p=base.CreateParams;
        p.ExStyle|=0x80|8; // no taskbar button, always on top
        return p;
    } }
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("dwmapi.dll")] static extern int DwmSetWindowAttribute(IntPtr window,int attribute,ref int value,int size);

    struct Input { public int Size; public uint Time; }
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("user32.dll")] static extern bool GetLastInputInfo(ref Input input);
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("user32.dll")] static extern IntPtr OpenInputDesktop(int flags,bool inherit,int access);
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("user32.dll")] static extern bool CloseDesktop(IntPtr desktop);
    // When a key or the mouse was last used. Never which key.
    static uint LastInput() {
        var last=new Input { Size=8 };
        return GetLastInputInfo(ref last)?last.Time:0;
    }
    // While the computer is locked, this program cannot open the desktop that is shown.
    static bool Unlocked() {
        var desktop=OpenInputDesktop(0,false,0x100);
        if(desktop==IntPtr.Zero) return false;
        CloseDesktop(desktop);
        return true;
    }
    // A warning waits for the user. An ordinary outage explains itself and just leaves.
    void Tick() {
        if(!Offline && !seen) { seen=LastInput()!=input && Unlocked(); return; }
        if(Bounds.Contains(Cursor.Position)) return;
        if(Offline || --left<=0) Close();
    }
    // Over before anyone could see it. A request may have left, so it is still worth telling.
    public bool Past() {
        if(!halted || seen) return false;
        Over=true;
        title=chinese?"刚才检测到直连，现已恢复":"A direct route was found earlier";
        about=chinese?"当时已阻断 AI 应用，现在已恢复联网。阻断前可能有请求已经发出。":
            "AI apps were cut off and are back online now. A request may have left before the block.";
        AccessibleName=title+(chinese?"。":". ")+about;
        Invalidate();
        return true;
    }

    // target: an application, or -1 for all of them
    public Reminder(int target,Alert problem,bool zh,bool rule=false,bool closed=false) {
        index=target;
        stopped=closed;
        Offline=problem==Alert.Blocked;
        height=Offline?138:164;
        life.Interval=Offline?12000:1000;
        halted=problem==Alert.Halted;
        chinese=zh;
        string name=target<0?"":MainWindow.Called(target);
        if(Offline) {
            title=closed?(zh?"已关闭 "+name:name+" was closed"):(zh?name+" 暂时无法联网":name+" is offline");
            about=closed?(zh?"Clash 虚拟网卡未就绪。\n开启 TUN 模式后，请重新打开应用。":
                "Turn on TUN mode in Clash.\nThen open the app again."):
                (zh?"Clash 虚拟网卡未就绪。\n请检查 TUN 模式，恢复后可继续使用。":"Check TUN mode in Clash.\nKeep the app open while it reconnects.");
        } else if(problem==Alert.Outside) {
            title=zh?name+" 需要处理":name+" needs attention";
            about=zh?"程序从保护范围外启动，可能直接联网。请先退出该应用，再检查安装位置。":
                "This copy may connect directly. Close it and check its installation folder.";
        } else if(problem==Alert.Halted) {
            title=closed?(zh?"直连已阻断，已关闭 "+name:name+" closed, direct route blocked"):
                (zh?"检测到直连，AI 已断网":"Direct route found, AI apps cut off");
            about=rule?(zh?"请修正 Clash 分流规则，切回 Rule 模式，然后在保护页复核并重试。":
                "Fix the routing rule, switch to Rule mode and choose Recheck rules in Protection."):
                (zh?"检测到直连，切换瞬间的请求可能已经发出。请切回代理节点，核实后自动恢复。":"A request may have left before the block. Select a proxy node and wait for verification.");
        } else if(problem==Alert.Direct) {
            title=zh?name+" 正在直连":name+" connects directly";
            about=zh?"发现直连，尚未确认阻断。请先暂停使用，切回 Rule（规则）模式或检查分流规则。":
                "Direct route detected. Block not yet confirmed. Pause use, switch back to Rule mode or check its rules.";
        } else if(problem==Alert.Unconfirmed) {
            title=target<0?(zh?"无法确认 AI 保护状态":"Protection unconfirmed"):(zh?name+" 需要处理":name+" needs attention");
            about=target<0?(zh?"暂时无法核实保护。请先暂停使用 AI 应用，在 AI Latch 中查看状态。":
                "Pause use of AI apps until you have checked protection in AI Latch."):
                zh?"暂时无法核实保护，请先暂停使用该应用，在 AI Latch 中查看状态。":
                "Protection could not be confirmed. Pause use of this app and check AI Latch.";
        } else {
            title=zh?name+" 的保护未开启":name+" has no protection";
            about=zh?"应用可能直接联网。请先退出它，开启保护后再使用。":"It may connect directly. Close the app until protection is on.";
        }
        action.Text=zh?"查看原因":"See why";
        Text=MainWindow.Product;
        AccessibleName=title+(zh?"。":". ")+about;
        AutoScaleMode=AutoScaleMode.None;
        FormBorderStyle=FormBorderStyle.None;
        StartPosition=FormStartPosition.Manual;
        ShowInTaskbar=false;
        DoubleBuffered=true;
        using(var g=CreateGraphics()) Look.Scale=Zoom=g.DpiX/96f;
        Look.Now=MainWindow.Pick(MainWindow.SavedLook());
        BackColor=action.BackColor=Look.Now.Card;
        var area=Screen.PrimaryScreen.WorkingArea;
        Size=new Size(Px(W),Px(height));
        Location=new Point(area.Right-Width-Px(16),area.Bottom-Height-Px(16));
        action.SetBounds(Px(W-118),Px(height-48),Px(102),Px(32));
        Controls.Add(action);
        action.Click+=(s,e)=> {
            Close();
            if(Accepted!=null) Accepted(Destination.Protection);
        };
        if(index>=0 && AppIcons.Apps[index]==null) {
            var icons=new Thread(()=> {
                AppIcons.Load();
                try { if(IsHandleCreated && !IsDisposed) BeginInvoke((Action)Invalidate); } catch(InvalidOperationException) { } // already closed
            }) { IsBackground=true };
            icons.SetApartmentState(ApartmentState.STA);
            Shown+=(s,e)=>icons.Start();
        }
        life.Tick+=(s,e)=>Tick();
        life.Start();
    }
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
        if(!Offline) using(var edge=new SolidBrush(Look.Red)) e.Graphics.FillRectangle(edge,0,0,Width,Px(4));
        var s=new Sketch(e.Graphics);
        if(index<0) s.Emblem(18,18,40,Look.Red); else s.App(index,18,18,40);
        s.Text(title,70,30,14.5f,t.Ink,true,0,W-84);
        s.Wrap(about,70,46,W-88,height-100,12.5f,t.Muted);
        if(index>=0) s.Emblem(18,height-42,20,Offline?Look.Gray:Look.Red);
        s.Text(MainWindow.Product,index<0?18:44,height-32,12,t.Faint,false,0,100);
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
        watcher=new Watcher(State.Read,Open);
        Notices.Write("reminders on version="+typeof(Background).Assembly.GetName().Version.ToString(3));
        bool zh=MainWindow.Chinese();
        var menu=new ContextMenu();
        menu.MenuItems.Add(zh?"打开 AI Latch":"Open AI Latch",(s,e)=>Open(Destination.Current));
        menu.MenuItems.Add(zh?"关闭图标和提醒":"Turn off icon and reminders",(s,e)=> { Choose(false); Tick(); });
        var keep=new MenuItem(zh?"断网时关闭新启动的 AI 应用":"Close new AI apps while offline");
        keep.Click+=(s,e)=> { try { Door.Enabled=!Door.Enabled; } catch(Exception) { } };
        menu.MenuItems.Add(1,keep);
        menu.Popup+=(s,e)=>keep.Checked=Door.Enabled;
        watcher.Seen+=Paint;
        Paint(State.Read(),Alert.Unconfirmed);
        tray.ContextMenu=menu;
        tray.MouseClick+=(s,e)=> { if(e.Button==MouseButtons.Left) Open(Destination.Current); };
        timer.Tick+=(s,e)=>Tick();
        timer.Start();
    }
    // Like a reminder, a change has to last for two looks, so waking up does not flicker.
    // Only a direct connection shows at once.
    void Paint(State state,Alert problem) {
        var mood=Tray.Of(state,problem);
        // The service needs a moment after sign-in. Say nothing yet, but not for longer than a minute.
        starting=state.Kind==Kind.Starting?starting+1:0;
        if(starting>0 && starting<12) return;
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
    static void Open(Destination where) {
        try {
            if(!MainWindow.ShowOther(where))
                using(Process.Start(new ProcessStartInfo(Setup.Window,MainWindow.Argument(where)) { UseShellExecute=false })) { }
        } catch(Exception) { } // the file is being replaced by an update
    }
    protected override void Dispose(bool disposing) {
        if(disposing) { timer.Dispose(); watcher.Dispose(); if(tray.Icon!=null) tray.Icon.Dispose(); tray.Dispose(); }
        base.Dispose(disposing);
    }
}
