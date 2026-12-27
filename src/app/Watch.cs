using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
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
enum Alert { None, Blocked, Unconfirmed, Off, Outside }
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
    public static Alert Problem(State state,Cover cover) {
        if(cover==Cover.Closed || state.Kind==Kind.Starting) return Alert.None;
        if(!state.Active) return state.Kind==Kind.Fault || state.Kind==Kind.Stopped?Alert.Unconfirmed:Alert.Off;
        if(cover==Cover.Outside) return Alert.Outside;
        if(cover==Cover.Unknown || cover==Cover.PackageOnly || state.Limited) return Alert.Unconfirmed;
        return state.Kind==Kind.Waiting?Alert.Blocked:Alert.None;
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

    static int Which(string name) { // same order as MainWindow.Names, or -1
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
            var processes=Process.GetProcesses();
            try {
                foreach(var p in processes) {
                    int index=Which(p.ProcessName);
                    if(index>=0) now[index].Add(FileOf(p.Id));
                }
            } finally { foreach(var p in processes) p.Dispose(); }
            return now;
        } catch(Exception) { return null; } // retry next tick, never report a failed scan as "closed"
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

// Is a problem worth an interruption? It has to last for two looks, so waking up or a short
// change stays quiet. While traffic is cut or merely unconfirmed, one reminder in ten minutes is
// enough. A possible direct connection is always reported.
sealed class Incident {
    public enum Step { Keep, Close, Show }
    static readonly TimeSpan Quiet=TimeSpan.FromMinutes(10);
    readonly DateTime[] until=new DateTime[5]; // by Alert
    int shown=-1,seen=-1;
    Alert last,next;
    public Step Next(int index,Alert problem,DateTime now) {
        if(problem==Alert.None) {
            bool open=last!=Alert.None;
            shown=seen=-1; last=next=Alert.None;
            return open?Step.Close:Step.Keep;
        }
        if(index==shown && problem==last) { seen=-1; next=Alert.None; return Step.Keep; }
        if(index!=seen || problem!=next) { seen=index; next=problem; return Step.Keep; }
        if(problem==Alert.Blocked || problem==Alert.Unconfirmed) {
            var left=until[(int)problem]-now;
            // Not marked as shown: if it lasts longer than the quiet time, it is reported then.
            if(left>TimeSpan.Zero && left<=Quiet) { shown=-1; last=Alert.None; return Step.Close; }
            until[(int)problem]=now+Quiet;
        }
        shown=index; last=problem;
        return Step.Show;
    }
}

sealed class Watcher : IDisposable {
    readonly Timer timer=new Timer { Interval=5000 };
    readonly Func<State> state;
    readonly Action open;
    bool scanning,disposed;
    readonly Incident incident=new Incident();
    Reminder reminder;

    public Watcher(Func<State> readState,Action openWindow) {
        state=readState; open=openWindow;
        timer.Tick+=(s,e)=>Tick();
        timer.Start();
    }
    async void Tick() {
        if(scanning || disposed) return;
        scanning=true;
        try {
            var files=await Task.Run(()=>Programs.Files());
            if(disposed || files==null) return;
            int index=-1;
            Alert problem=Alert.None;
            State report=null;
            for(int i=0;i<files.Length;i++) {
                if(files[i].Count==0) continue;
                if(report==null) report=state();
                var next=Programs.Problem(report,Programs.Coverage(report,files[i]));
                if((int)next>(int)problem) { index=i; problem=next; }
            }
            var step=incident.Next(index,problem,DateTime.UtcNow);
            if(step==Incident.Step.Keep) return;
            if(reminder!=null) reminder.Close();
            if(step==Incident.Step.Close) return;
            reminder=new Reminder(index,problem,MainWindow.Chinese());
            reminder.Accepted+=open;
            reminder.FormClosed+=(s,e)=>reminder=null;
            reminder.Show();
        } finally { scanning=false; }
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

    public Reminder(int target,Alert problem,bool zh) {
        index=target;
        string name=MainWindow.Called(target);
        if(problem==Alert.Outside) {
            title=zh?name+" 未受保护":name+" is not covered";
            about=zh?"程序从保护范围外启动，可能直接联网。请先退出该应用，再检查安装位置。":
                "This copy may connect directly. Close it and check its installation folder.";
        } else if(problem==Alert.Unconfirmed) {
            title=zh?name+" 的保护待确认":"Check protection for "+name;
            about=zh?"暂时无法核实保护，请先暂停使用该应用，在 Guard 中查看状态。":
                "Protection could not be confirmed. Pause use of this app and check Guard.";
        } else if(problem==Alert.Blocked) {
            title=zh?name+" 已阻断直连":name+" is blocked";
            about=zh?"未找到唯一可用的 Clash 虚拟网卡，请检查虚拟网卡模式。":
                "Guard needs one active Clash adapter. Check Tun Mode.";
        } else {
            title=zh?name+" 的保护未开启":name+" has no protection";
            about=zh?"应用可能直接联网。请先退出它，开启保护后再使用。":"It may connect directly. Close the app until protection is on.";
        }
        yes.Text=zh?"打开 Guard":"Open Guard";
        no.Text=zh?"忽略":"Ignore";
        Text="AI-TUN-Guard";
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
        var s=new Sketch(e.Graphics);
        s.App(index,18,18,40);
        s.Text(title,70,30,14.5f,t.Ink,true,0,W-84);
        s.Wrap(about,70,46,W-88,58,12.5f,t.Muted);
        s.Shield(18,H-42,20,Look.Brand,Look.DeepBrand,true);
        s.Text("Guard",44,H-32,12,t.Faint,false,0,80);
    }
    protected override void Dispose(bool disposing) { if(disposing) life.Dispose(); base.Dispose(disposing); }
}

// Off unless the user turned it on in Settings, then it starts at sign-in. The start entry
// is the switch: once it is gone, this process leaves by itself within seconds.
sealed class Background : ApplicationContext {
    const string Key=@"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run",Name="AI-TUN-Guard";
    readonly Watcher watcher;
    readonly NotifyIcon tray=new NotifyIcon();
    readonly Timer timer=new Timer { Interval=5000 };
    MainWindow window;
    int missing;
    bool leaving;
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
    public static void Run() {
        if(Setup.Preview) return;
        bool first;
        using(new Mutex(true,@"Local\AITunGuard.Watch",out first)) if(first && Enabled)
            using(var context=new Background()) Application.Run(context);
        if(replaced) using(Process.Start(new ProcessStartInfo(Setup.Window,"--watch") { UseShellExecute=false })) { }
    }
    Background() {
        watcher=new Watcher(State.Read,Open);
        bool zh=MainWindow.Chinese();
        var menu=new ContextMenu();
        menu.MenuItems.Add(zh?"打开 Guard":"Open Guard",(s,e)=>Open());
        menu.MenuItems.Add(zh?"关闭异常提醒":"Turn off reminders",(s,e)=> { Set(false); Tick(); });
        tray.Icon=Icon.ExtractAssociatedIcon(System.Reflection.Assembly.GetExecutingAssembly().Location);
        tray.Text=zh?"AI-TUN-Guard 异常提醒":"AI-TUN-Guard reminders";
        tray.ContextMenu=menu;
        tray.DoubleClick+=(s,e)=>Open();
        tray.Visible=true;
        timer.Tick+=(s,e)=>Tick();
        timer.Start();
    }
    void Tick() {
        // An update moves the file for a moment. Only a lasting absence is a removal.
        bool here=File.Exists(Setup.Window);
        missing=here?0:missing+1;
        if(missing>2) Set(false);
        if(!Enabled && !leaving) { leaving=true; tray.Visible=false; watcher.Dispose(); }
        if(window!=null) return; // until the user closes it
        bool updated=here && File.GetLastWriteTimeUtc(Setup.Window)!=version;
        if(!leaving && !updated) return;
        replaced=Enabled; // updated, or switched on again meanwhile
        ExitThread();
    }
    void Open() {
        if(window==null) { window=new MainWindow(); window.FormClosed+=(s,e)=> { window=null; }; }
        window.OpenHome();
    }
    protected override void Dispose(bool disposing) {
        if(disposing) { timer.Dispose(); watcher.Dispose(); tray.Dispose(); }
        base.Dispose(disposing);
    }
}
