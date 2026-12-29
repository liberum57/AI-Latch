using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Globalization;
using System.Net.NetworkInformation;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;
using Microsoft.Win32;
using Timer=System.Windows.Forms.Timer;

[assembly: AssemblyTitle(MainWindow.Product)]
[assembly: AssemblyProduct(MainWindow.Product)]
[assembly: AssemblyVersion("1.7.1.0")]
[assembly: System.Runtime.Versioning.TargetFramework(".NETFramework,Version=v4.8")]

enum Destination { Current, Protection, LocalCheck }

// The frame shared by all pages: navigation, state, theme and administrator actions.
// Pages are in HomeView.cs, CheckView.cs and SettingsView.cs.
sealed partial class MainWindow : Form, IZoom {
    internal const string Product="AI Latch";
    internal const string Choice=@"HKEY_CURRENT_USER\Software\AILatch";
    // Units of the drawing. The window can have any size: the drawing is zoomed to fit and
    // the pages use extra width. Page coordinates include the title bar.
    const float X=220,Across=1120,Down=690,Caption=36;
    float Wide { get { return canvas.Width/Zoom-X-28; } }
    float Spare { get { return Math.Max(0,Math.Min(130,canvas.Height/Zoom-Down)); } } // height left for wider rows
    public float Zoom { get; private set; }
    static readonly Version Package=Assembly.GetExecutingAssembly().GetName().Version;
    static readonly bool Preview=Setup.Preview; // actions are only acted out
    static readonly bool Supported=Environment.Is64BitOperatingSystem && Convert.ToInt32(Registry.GetValue(
        @"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion","CurrentBuildNumber","0"))>=19045; // Windows 10 22H2, as in the service

    readonly Canvas canvas=new Canvas();
    readonly NavItem[] nav=new NavItem[3];
    readonly Notice notice=new Notice();
    readonly Timer timer=new Timer { Interval=1000 };
    readonly Func<State> read;
    readonly Func<bool> previous;
    bool chinese=Chinese(),busy,scanning,legacy;
    int page,look,ticks; // 0 protection, 1 check, 2 settings
    string outcome="";
    State state=new State();
    HashSet<RunningFile>[] running;
    readonly Cover[] coverage=new Cover[Programs.Count];
    int? adapterCount;
    Route route;
    bool scanComplete,refreshAdapters;
    Kind? acted;       // preview only
    int actedStart;

    internal static bool Chinese() {
        var chosen=Registry.GetValue(Choice,"Language",null) as string;
        if(chosen!=null) return chosen=="zh";
        var listed=Registry.GetValue(@"HKEY_CURRENT_USER\Control Panel\International\User Profile","Languages",null) as string[];
        return CultureInfo.CurrentUICulture.Name.StartsWith("zh") ||
            listed!=null && Array.Exists(listed,x=>x.StartsWith("zh"));
    }
    string T(string zh,string en) { return chinese?zh:en; }
    static int Px(float size) { return (int)Math.Round(size*Look.Scale); }
    static void Set(Control c,string text) { if(c.Text!=text) c.Text=text; }
    void Put(Control c,bool show,float x=0,float y=0,float w=0,float h=0) {
        if(show) c.SetBounds(Px(x),Px(y-Caption),Px(w),Px(h));
        c.Visible=show;
    }
    TControl Add<TControl>(TControl c) where TControl:Control { canvas.Controls.Add(c); return c; }
    bool Installed { get { return state.Kind!=Kind.Missing; } }
    // Nothing of ours blocks right now, and one click can change that.
    bool Off { get { return state.Kind==Kind.Paused || state.Kind==Kind.Manual || state.Kind==Kind.Missing; } }
    bool Newer { get {
        Version installed;
        return state.Former || Installed && Version.TryParse(state.Version,out installed) &&
            new Version(Package.Major,Package.Minor,Package.Build)>installed;
    } }

    public MainWindow():this(State.Read,()=>Setup.LegacyPresent) {}
    internal MainWindow(Func<State> readState,Func<bool> hasPrevious) {
        read=readState; previous=hasPrevious;
        Text=Product+" "+Package.ToString(3);
        AutoScaleMode=AutoScaleMode.None;
        StartPosition=FormStartPosition.CenterScreen;
        using(var g=CreateGraphics()) Look.Scale=Zoom=g.DpiX/96f;
        taskbar=2*(int)Math.Round(12*Zoom);
        canvas.Paint+=(s,e)=>PaintPage(e.Graphics);
        Controls.Add(canvas);
        int[] icons={0xEA18,0xE9D9,0xE713};
        for(int i=0;i<3;i++) {
            int index=i;
            nav[i]=Add(new NavItem { Icon=icons[i] });
            nav[i].Click+=(s,e)=>ShowPage(index);
        }
        Add(notice);
        InitHome(); InitChecks(); InitSettings();
        look=SavedLook();
        ApplyTheme();
        timer.Tick+=(s,e)=> {
            Reload(false);
            if(page==1 && Expired!=expired) Draw();
            if(++ticks%20==0 || page==0 && ticks%5==0) Scan(ticks%60==0); // Windows announces adapters
        };
        NetworkChange.NetworkAddressChanged+=NetworkChanged;
        FormClosing+=(s,e)=> { if(busy && e.CloseReason==CloseReason.UserClosing) e.Cancel=true; };
        var area=Screen.FromControl(this).WorkingArea;
        var frame=Size-ClientSize;
        float most=Math.Min((area.Width*.96f-frame.Width)/Across,(area.Height*.96f-frame.Height)/Down);
        MinimumSize=new Size((int)(Across*Math.Min(most,Zoom*.7f))+frame.Width,(int)(Down*Math.Min(most,Zoom*.7f))+frame.Height);
        ClientSize=SavedSize(area.Size-frame) ?? new Size((int)(Across*Math.Min(most,Zoom)),(int)(Down*Math.Min(most,Zoom)));
        CenterToScreen(); // the handle exists since CreateGraphics, so StartPosition centred the small default size
        Fit();
        Resize+=(s,e)=> { timer.Enabled=WindowState!=FormWindowState.Minimized; if(timer.Enabled) Fit(); else Badge(); };
        Activated+=(s,e)=> { if(IsHandleCreated) { Reload(false); Scan(true); } };
        FormClosed+=(s,e)=> {
            if(WindowState==FormWindowState.Normal) Save("Window",ClientSize.Width+"x"+ClientSize.Height);
        };
        Reload();
        timer.Start();
    }
    static Size? SavedSize(Size most) {
        var saved=(Registry.GetValue(Choice,"Window",null) as string ?? "").Split('x');
        int w,h;
        if(saved.Length!=2 || !int.TryParse(saved[0],out w) || !int.TryParse(saved[1],out h) || w<1 || h<1) return null;
        return new Size(Math.Min(w,most.Width),Math.Min(h,most.Height));
    }
    void Fit() {
        if(ClientSize.Width<1 || ClientSize.Height<1) return;
        Zoom=Math.Min(ClientSize.Width/Across,ClientSize.Height/Down);
        canvas.Size=ClientSize;
        Draw();
    }
    protected override void OnShown(EventArgs e) {
        base.OnShown(e);
        if(!scanning && !scanComplete) Scan(true); // Activated normally started it already
    }
    protected override void OnLoad(EventArgs e) {
        base.OnLoad(e);
        AppIcons.Found+=Found;
        AppIcons.Wait(150); // better a moment later than icons that change before the eyes
    }
    void Found() { Later(Draw); }
    protected override void OnActivated(EventArgs e) {
        base.OnActivated(e);
        if(page==1) { ReadLocal(); Draw(); } // back from Windows Settings
    }
    protected override void Dispose(bool disposing) {
        if(disposing && !IsDisposed) { NetworkChange.NetworkAddressChanged-=NetworkChanged; timer.Dispose(); AppIcons.Found-=Found; if(watcher!=null) watcher.Dispose(); if(fetching!=null) fetching.Cancel(); ClearChecks(); beat.Dispose(); }
        base.Dispose(disposing);
        if(disposing && badge!=null) { badge.Dispose(); badge=null; }
    }
    void Later(Action action) {
        try { if(!IsDisposed && IsHandleCreated) BeginInvoke(action); } catch(InvalidOperationException) { } // closing
    }

    // ---- Theme -------------------------------------------------------------
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("dwmapi.dll")] static extern int DwmSetWindowAttribute(IntPtr window,int attribute,ref int value,int size);
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("uxtheme.dll")] static extern int SetWindowThemeAttribute(IntPtr window,int kind,ref long options,int size);
    static bool SystemDark() {
        return Object.Equals(Registry.GetValue(
            @"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize","AppsUseLightTheme",1),0);
    }
    internal static int SavedLook() {
        object saved=Registry.GetValue(Choice,"Appearance",0);
        return saved is int && (int)saved>=0 && (int)saved<=2?(int)saved:0;
    }
    internal static Theme Pick(int look) { return look==2 || look==0 && SystemDark()?Theme.Night:Theme.Light; }
    void ApplyTheme() {
        var t=Look.Now=Pick(look);
        BackColor=canvas.BackColor=t.Back;
        foreach(Control c in canvas.Controls) c.BackColor=c is NavItem || c is Notice || c==reveal || c==retire || Array.IndexOf(picks,c)>=0 || Array.IndexOf(parts,c)>=0?t.Back:t.Card;
        if(IsHandleCreated) Frame();
    }
    // The standard title bar in the colour of the page, without a second caption.
    void Frame() {
        var c=Look.Now.Back;
        int dark=Look.Now.Dark?1:0,back=c.R|c.G<<8|c.B<<16;
        long hide=3|3L<<32;
        DwmSetWindowAttribute(Handle,20,ref dark,4);
        DwmSetWindowAttribute(Handle,35,ref back,4);
        SetWindowThemeAttribute(Handle,1,ref hide,8);
    }
    protected override void OnHandleCreated(EventArgs e) { base.OnHandleCreated(e); Frame(); }
    // The tray can navigate to a local page in an existing window. Only --check requests a network test.
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("user32.dll",CharSet=CharSet.Unicode,ExactSpelling=true)] static extern int RegisterWindowMessageW(string name);
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("user32.dll",ExactSpelling=true)] static extern bool PostMessageW(IntPtr window,int message,IntPtr a,IntPtr b);
    static readonly int Asked=RegisterWindowMessageW("AILatch.Check"),Navigate=RegisterWindowMessageW("AILatch.Navigate");
    protected override void WndProc(ref Message m) {
        base.WndProc(ref m);
        if(m.Msg==Navigate && Navigate!=0) GoTo((Destination)m.WParam.ToInt64());
        if(m.Msg==Asked && Asked!=0) { long index=m.WParam.ToInt64(); if(index>=0 && index<Target.All.Length) OpenCheck((int)index); }
        if(m.Msg==0x1A && look==0 && !IsDisposed && Look.Now.Dark!=SystemDark()) { ApplyTheme(); Draw(); }
        if(m.Msg==0x1A && badge!=null) Badge(); // also while minimized: the line has to stay visible
    }

    // ---- State -------------------------------------------------------------
    void Reload(bool force=true) {
        if(busy) return;
        State last=state;
        state=read();
        if(acted.HasValue) {
            state.Kind=acted.Value; state.Running=state.Active;
            if(actedStart!=0) state.Startup=actedStart;
        }
        if(!force && state.SameAs(last)) return; // no painting while idle
        if(!force) outcome="";
        if(state.Kind!=last.Kind || state.Changed!=last.Changed) ClearChecks();
        else if(state.Direct!=last.Direct || state.RuleBlock!=last.RuleBlock ||
            state.Observed!=last.Observed || state.NoController!=last.NoController || state.Inspected!=last.Inspected) Outdate();
        legacy=previous();
        Draw();
    }
    int Exposed { get { return state.Active?Array.IndexOf(coverage,Cover.Outside):-1; } }
    int PackageOnly { get { return Array.IndexOf(coverage,Cover.PackageOnly); } }
    bool NoRoute { get { return state.Kind==Kind.Protected && state.Observed.HasValue && !state.Basic &&
        (state.Observed==false || state.Inspected==false || !Idle && route==null && !state.Inspected.HasValue); } }
    bool Uncertain { get { return state.Active && (state.Degraded || NoRoute || state.Limited || state.FamilyProblem || PackageOnly>=0 ||
        state.Gap || Array.IndexOf(coverage,Cover.Unknown)>=0 ||
        state.Kind==Kind.Protected && adapterCount!=1 && adapterCount!=0); } }
    // Three words for the user: protected, offline, needs attention. Off and checking are neither.
    bool Checking { get { return state.Kind==Kind.Starting || state.Active && !scanComplete; } }
    // Without the adapter nothing gets through, also in the moment before the service reports it.
    bool Cut { get { return state.Kind==Kind.Waiting || state.Kind==Kind.Protected && adapterCount==0; } }
    int Straight { get { // the first application that Clash sends out directly, or -1
        if(state.Kind!=Kind.Protected || Cut) return -1;
        if(AllDirect) return 0;
        for(int i=0;i<coverage.Length;i++) if(Sent(i) && coverage[i]!=Cover.Closed) return i;
        return -1;
    } }
    bool AllDirect { get { return state.Direct || route!=null && route.All; } }
    bool Sent(int index) { return AllDirect || route!=null && route.Direct(index); }
    bool Fine { get { return !busy && state.Kind==Kind.Protected && !Checking && !Cut && !Uncertain && Exposed<0 && Straight<0; } }
    bool Idle { get { return running!=null && Array.TrueForAll(coverage,x=>x==Cover.Closed); } }
    // Stands alone in a table, and with a full stop in a text.
    string AdapterHint(bool sentence=false) {
        string hint=AdapterWord();
        return !sentence || hint.EndsWith("…")?hint:hint+T("。",".");
    }
    string AdapterWord() {
        if(!scanComplete) return T("正在检查网卡…","Checking adapters…");
        if(!adapterCount.HasValue) return T("暂时无法读取网卡状态","Adapter status unavailable");
        if(adapterCount>1) return T("检测到多块 Clash 虚拟网卡，请只保留一块开启","Multiple Clash adapters. Keep only one active");
        if(adapterCount==0) return T("请打开 Clash 的 Tun Mode（虚拟网卡模式）","Turn on Tun Mode in Clash");
        return T("正在等待服务确认网卡状态","Waiting for the service to confirm the adapter");
    }
    // Which applications run, and whether Clash is there. Nothing is kept.
    // Windows announces a new or lost adapter, so that part rarely needs a look of its own.
    void NetworkChanged(object sender,EventArgs e) {
        Later(()=> { Outdate(); if(!timer.Enabled) return; Reload(false); Scan(true); });
    }
    async void Scan(bool adapters) {
        if(scanning) { refreshAdapters|=adapters; return; }
        scanning=true;
        try {
            int? count=adapterCount;
            Route way=null;
            bool inspect=state.Kind==Kind.Protected;
            var now=await Task.Run(()=> {
                if(adapters) count=ExitCheck.AdapterCount();
                var files=Programs.Files();
                if(inspect && files!=null && Array.Exists(files,x=>x.Count>0)) way=Route.Read();
                return files;
            });
            if(IsDisposed || Disposing) return;
            bool same=scanComplete && Route.Same(way,route) && count==adapterCount && (running==null)==(now==null);
            if(same && now!=null)
                for(int i=0;i<now.Length;i++) same&=running[i].SetEquals(now[i]);
            scanComplete=true;
            running=now;
            adapterCount=count;
            if(!Route.Same(way,route) && ((way!=null && !way.CanCache) || (route!=null && !route.CanCache))) Outdate();
            route=way;
            if(!same) Draw();
        } finally {
            scanning=false;
            if(refreshAdapters && !IsDisposed && !Disposing) { refreshAdapters=false; Scan(true); }
        }
    }
    void ShowPage(int index) {
        if(page==index) return;
        page=index;
        if(page==1) ReadLocal();
        Draw();
        if(page==0 && IsHandleCreated) Scan(false);
    }
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("user32.dll")] static extern IntPtr SendMessageW(IntPtr window,int message,IntPtr a,IntPtr b);
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("user32.dll")] static extern bool RedrawWindow(IntPtr window,IntPtr area,IntPtr region,int flags);
    void Draw() {
        for(int i=0;i<coverage.Length;i++) coverage[i]=Programs.Coverage(state,running==null?null:running[i]);
        Look.Scale=Zoom;
        bool live=Visible && canvas.IsHandleCreated;
        if(live) SendMessageW(canvas.Handle,11,IntPtr.Zero,IntPtr.Zero); // no painting until everything is in place
        canvas.SuspendLayout();
        string[] names={T("保护","Protection"),T("网络检测","Network Check"),T("设置","Settings")};
        for(int i=0;i<3;i++) {
            Set(nav[i],names[i]);
            nav[i].Selected=page==i;
            Put(nav[i],true,16,116+i*46,184,38);
            nav[i].TabIndex=i;
            nav[i].AccessibleDescription=page==i?T("当前页面","Current page"):"";
            nav[i].Invalidate();
        }
        string extra=outcome;
        if(extra=="" && state.Active && state.Repairs>0)
            extra=T("规则曾被其他程序改动，已自动恢复 "+state.Repairs+" 次。","Rules were changed by another program and restored "+state.Repairs+" times.");
        Set(notice,extra);
        Put(notice,extra!="",16,268,184,extra==""?0:notice.Fit(184));
        notice.Invalidate();
        LayoutHome(); LayoutChecks(); LayoutSettings();
        canvas.ResumeLayout(false);
        if(live) {
            SendMessageW(canvas.Handle,11,new IntPtr(1),IntPtr.Zero);
            RedrawWindow(canvas.Handle,IntPtr.Zero,IntPtr.Zero,0x185); // this and all controls, now
        } else canvas.Invalidate();
        Badge();
    }
    // The one colour for the state, wherever the page shows it. Grey says nothing yet.
    bool PlainOffline { get { return Cut && !state.Held && !Uncertain && Exposed<0; } }
    Color Tone { get { return busy || Checking || !Installed || PlainOffline || Fine && state.Basic?Look.Gray:Fine?Look.Green:Look.Red; } }
    // The taskbar shows the state too. A minimized window no longer looks, so it makes no claim.
    Icon badge;
    string worn="";
    readonly int taskbar; // the size it is shown at there
    void Badge() {
        if(IsDisposed || state==null) return;
        bool bright=Tray.Bright;
        var now=Tone;
        var mood=WindowState==FormWindowState.Minimized || now==Look.Gray?Mood.Wait:now==Look.Green?Mood.Good:Mood.Bad;
        if(worn==mood+" "+bright) return;
        worn=mood+" "+bright;
        var old=badge;
        Icon=badge=Tray.Draw(mood,taskbar,bright);
        if(old!=null) old.Dispose();
    }
    void PaintPage(Graphics g) {
        var t=Look.Now;
        Look.Scale=Zoom;
        g.Clear(t.Back);
        var s=new Sketch(g);
        g.TranslateTransform(0,-Caption);
        s.Text(Product,68,63,16,t.Ink,true,0,140);
        s.Text(T("版本 ","Version ")+Package.ToString(3),68,82,12,t.Faint,false,0,140);
        // The same on every page: is it protected right now?
        string word;
        var ink=t.Muted;
        if(busy) word=T("正在处理…","Working…");
        else if(Checking) word=T("正在检查…","Checking…");
        else if(Fine) { word=state.Basic?T("基础保护","Basic protection"):T("保护中","Protected"); ink=state.Basic?t.Muted:t.Green; }
        else if(Cut && Exposed<0 && !Uncertain) { word=T("AI 已断网","AI offline"); ink=PlainOffline?t.Muted:t.Red; }
        else {
            word=!Installed?T("尚未安装","Not installed"):Off?T("保护未开启","Protection is off"):T("需要处理","Needs attention");
            if(Installed) ink=t.Red;
        }
        float end=canvas.Height/Zoom+Caption;
        s.Fill(16,end-60,184,40,11,t.Card);
        s.Fill(33,end-45,10,10,5,Tone);
        s.Emblem(25,56,31,Tone);
        s.Text(word,54,end-40,14,ink,true,0,134);
        if(Preview) s.Text(T("预览版，不改动真实保护","Preview, protection untouched"),18,end-78,12,t.Orange,true,0,188);
        if(page==0) PaintHome(s); else if(page==1) PaintChecks(s); else PaintSettings(s);
    }

    // ---- Actions -----------------------------------------------------------
    bool Ask(string question) {
        return MessageBox.Show(this,question,Product,MessageBoxButtons.OKCancel,MessageBoxIcon.Warning,
            MessageBoxDefaultButton.Button2)==DialogResult.OK;
    }
    async void Do(string command,bool home=false) {
        if(busy) return;
        if(fetching!=null) { stopped=true; fetching.Cancel(); } // one change at a time
        busy=true;
        outcome="";
        ClearChecks();
        Draw();
        int code=1;
        string problem="";
        try {
            if(Preview) { await Task.Delay(600); Act(command); code=0; }
            else code=await Task.Run(()=>Setup.Elevate(command));
        } catch(Exception e) { problem=e.Message; }
        busy=false;
        Conclude(code,problem);
        if(IsDisposed) return;
        if(command=="--install" && code==0) Background.Default();
        if(command=="--uninstall" && code==0 && !Preview) try { Background.Set(false); } catch(Exception) { }
        if(home && code==0) page=0;
        Reload();
    }
    void Conclude(int code,string problem) {
        if(problem=="" && code==1) problem=Setup.LastResult();
        outcome=code==0?"":code==-1?T("已取消，没有任何改动。","Cancelled. No changes."):
            code==4?T("另一个窗口正在处理，请稍后重试。","Another operation is in progress. Try again shortly."):
            T("未完成，请核对当前状态。","Not completed. Check current status. ")+problem;
    }
    // Shows what the window would look like. The installed protection is not touched.
    void Act(string command) {
        if(command=="--pause") acted=Kind.Paused;
        else if(command=="--uninstall") acted=Kind.Missing;
        else if(command=="--auto-on" || command=="--auto-off") {
            actedStart=command=="--auto-on"?2:3;
            if(!acted.HasValue) acted=state.Kind;
        } else acted=Kind.Protected;
    }
    async void Enable() {
        if(Installed) { Do("--resume",true); return; }
        // Without the adapter the AI applications would go offline at once. Say so before, not after.
        int? count=await Task.Run(()=>ExitCheck.AdapterCount());
        if(IsDisposed || busy) return;
        if(count!=1 && !Ask((count>1?T("检测到多块 Clash 虚拟网卡，只能保留一块开启。","There are several Clash adapters. Only one may be active."):
            T("没有找到 Clash 的虚拟网卡。请先打开 Clash，并启用 Tun Mode（虚拟网卡模式）。","No Clash adapter found. Open Clash and turn on Tun Mode first."))+"\n\n"+
            T("现在安装，AI 应用会马上断网，直到虚拟网卡就绪。仍要安装？","If you install now, AI apps go offline until the adapter is ready. Install anyway?"))) return;
        Do("--install",true);
    }
    void Upgrade() { Do("--install",true); }
    void Pause() {
        if(Ask(T("暂停后，AI 应用可能直接联网。","AI apps may connect directly while paused. ")+
               (state.Auto?T("下次开机会自动恢复保护。","Protection returns when Windows starts. "):
                    T("下次开机也不会自动保护。","It will not return by itself when Windows starts. "))+
               T("确定暂停？","Pause protection?")))
            Do("--pause");
    }
    // The same program is already open: show that window instead of a second one. A newer
    // package lies in another folder and still opens beside it.
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("user32.dll")] static extern bool SetForegroundWindow(IntPtr window);
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("user32.dll")] static extern bool ShowWindow(IntPtr window,int how);
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("user32.dll")] static extern bool IsIconic(IntPtr window);
    internal static string Argument(Destination where) {
        return where==Destination.LocalCheck?"--local-check":where==Destination.Protection?"--protection":"";
    }
    internal static Destination Requested(string arg) {
        return arg=="--local-check"?Destination.LocalCheck:arg=="--protection"?Destination.Protection:Destination.Current;
    }
    internal void GoTo(Destination where) {
        if(where==Destination.Protection) {
            if(Visible) { Reload(false); Scan(true); }
            ShowPage(0);
        }
        if(where==Destination.LocalCheck) {
            part=1;
            if(page==2) Draw(); else ShowPage(2);
            if(Visible && !scanning) { Reload(false); Scan(true); } // even if this window was already active
        }
    }
    internal static bool ShowOther(Destination where,int check=-1) {
        using(var me=Process.GetCurrentProcess())
            foreach(var other in Process.GetProcessesByName(me.ProcessName)) using(other) try {
                if(other.Id==me.Id || other.SessionId!=me.SessionId || other.MainWindowHandle==IntPtr.Zero ||
                   other.MainWindowTitle!=Product+" "+Package.ToString(3) || // not one left open by an update
                   !String.Equals(other.MainModule.FileName,me.MainModule.FileName,StringComparison.OrdinalIgnoreCase)) continue;
                if(IsIconic(other.MainWindowHandle)) ShowWindow(other.MainWindowHandle,9);
                if(where!=Destination.Current) PostMessageW(other.MainWindowHandle,Navigate,new IntPtr((int)where),IntPtr.Zero);
                if(check>=0) PostMessageW(other.MainWindowHandle,Asked,new IntPtr(check),IntPtr.Zero);
                SetForegroundWindow(other.MainWindowHandle);
                return true;
            } catch(Exception) { } // it just closed, or belongs to an administrator
        return false;
    }
    [STAThread]
    static int Main(string[] args) {
        bool watch=args.Length>0 && args[0]=="--watch";
        var where=args.Length>0?Requested(args[0]):Destination.Current;
        int check=-1;
        if(args.Length>0 && args[0]=="--check" && (args.Length!=2 || !int.TryParse(args[1],out check) || check<0 || check>=Target.All.Length)) return 2;
        if(!watch && where==Destination.Current && check<0 && args.Length>0 && args[0].StartsWith("--")) return Setup.Run(args[0]);
        Moved.Settings();
        Application.EnableVisualStyles();
        Application.SetCompatibleTextRenderingDefault(false);
        if(watch) { Background.Run(); return 0; }
        if(String.Equals(Assembly.GetExecutingAssembly().Location,Setup.Window,StringComparison.OrdinalIgnoreCase)) Background.Default();
        if(ShowOther(where,check)) return 0;
        AppIcons.Start();
        var window=new MainWindow();
        window.GoTo(where);
        if(check>=0) window.Shown+=(s,e)=>window.OpenCheck(check);
        Application.Run(window);
        return 0;
    }
}
