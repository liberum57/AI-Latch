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

[assembly: AssemblyTitle("AI-TUN-Guard")]
[assembly: AssemblyProduct("AI-TUN-Guard")]
[assembly: AssemblyVersion("1.2.0.0")]
[assembly: System.Runtime.Versioning.TargetFramework(".NETFramework,Version=v4.8")]

// The frame shared by all pages: navigation, state, theme and administrator actions.
// Pages are in HomeView.cs, CheckView.cs and SettingsView.cs.
sealed partial class MainWindow : Form, IZoom {
    const string Choice=@"HKEY_CURRENT_USER\Software\AITunGuard";
    // Units of the drawing. The window can have any size: the drawing is zoomed to fit and
    // the pages use extra width. Page coordinates include the title bar.
    const float X=220,Across=1120,Down=690,Caption=36;
    float Wide { get { return canvas.Width/Zoom-X-28; } }
    float Spare { get { return Math.Max(0,Math.Min(130,canvas.Height/Zoom-Down)); } } // height left for wider rows
    public float Zoom { get; private set; }
    static readonly Version Package=Assembly.GetExecutingAssembly().GetName().Version;
    static readonly bool Preview=Setup.Preview; // actions are only acted out
    static readonly bool Supported=Environment.Is64BitOperatingSystem && Convert.ToInt32(Registry.GetValue(
        @"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion","CurrentBuildNumber","0"))>=26100;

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
        return Installed && Version.TryParse(state.Version,out installed) &&
            new Version(Package.Major,Package.Minor,Package.Build)>installed;
    } }

    public MainWindow():this(State.Read,()=>Setup.LegacyPresent) {}
    internal MainWindow(Func<State> readState,Func<bool> hasPrevious) {
        read=readState; previous=hasPrevious;
        Text="AI-TUN-Guard "+Package.ToString(3);
        AutoScaleMode=AutoScaleMode.None;
        StartPosition=FormStartPosition.CenterScreen;
        Icon=Icon.ExtractAssociatedIcon(Assembly.GetExecutingAssembly().Location);
        using(var g=CreateGraphics()) Look.Scale=Zoom=g.DpiX/96f;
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
            if(++ticks%20==0 || page==0 && ticks%5==0) Scan(ticks%20==0);
        };
        NetworkChange.NetworkAddressChanged+=NetworkChanged;
        FormClosing+=(s,e)=> { if(busy && e.CloseReason==CloseReason.UserClosing) e.Cancel=true; };
        var area=Screen.FromControl(this).WorkingArea;
        var frame=Size-ClientSize;
        float most=Math.Min((area.Width*.96f-frame.Width)/Across,(area.Height*.96f-frame.Height)/Down);
        MinimumSize=new Size((int)(Across*Math.Min(most,Zoom*.7f))+frame.Width,(int)(Down*Math.Min(most,Zoom*.7f))+frame.Height);
        ClientSize=SavedSize(area.Size-frame) ?? new Size((int)(Across*Math.Min(most,Zoom)),(int)(Down*Math.Min(most,Zoom)));
        Fit();
        Resize+=(s,e)=> { timer.Enabled=WindowState!=FormWindowState.Minimized; if(timer.Enabled) Fit(); };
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
        var worker=new Thread(()=> { AppIcons.Load(); Later(Draw); }) { IsBackground=true };
        worker.SetApartmentState(ApartmentState.STA);
        worker.Start();
    }
    protected override void OnActivated(EventArgs e) {
        base.OnActivated(e);
        if(page==1) { ReadLocal(); Draw(); } // back from Windows Settings
    }
    protected override void Dispose(bool disposing) {
        if(disposing && !IsDisposed) { NetworkChange.NetworkAddressChanged-=NetworkChanged; timer.Dispose(); if(watcher!=null) watcher.Dispose(); ClearChecks(); beat.Dispose(); }
        base.Dispose(disposing);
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
        foreach(Control c in canvas.Controls) c.BackColor=c is NavItem || c is Notice || c==reveal || c==retire || Array.IndexOf(picks,c)>=0?t.Back:t.Card;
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
    protected override void WndProc(ref Message m) {
        base.WndProc(ref m);
        if(m.Msg==0x1A && look==0 && !IsDisposed && Look.Now.Dark!=SystemDark()) { ApplyTheme(); Draw(); }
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
        legacy=previous();
        Draw();
    }
    int Exposed { get { return state.Active?Array.IndexOf(coverage,Cover.Outside):-1; } }
    bool MissingGroup { get { return state.Active && Array.IndexOf(state.Apps,0)>=0; } }
    int PackageOnly { get { return Array.IndexOf(coverage,Cover.PackageOnly); } }
    bool Uncertain { get { return state.Active && (state.Limited || state.FamilyError!=0 || PackageOnly>=0 ||
        MissingGroup || Array.IndexOf(coverage,Cover.Unknown)>=0 ||
        state.Kind==Kind.Protected && adapterCount!=1); } }
    bool Idle { get { return running!=null && Array.TrueForAll(coverage,x=>x==Cover.Closed); } }
    string AdapterHint() {
        if(!scanComplete) return T("正在检查网卡…","Checking adapters…");
        if(!adapterCount.HasValue) return T("暂时无法读取网卡状态","Adapter status unavailable");
        if(adapterCount>1) return T("检测到多块 Clash 虚拟网卡，请只保留一块开启","Multiple Clash adapters. Keep only one active.");
        if(adapterCount==0) return T("请打开 Clash 的 Tun Mode（虚拟网卡模式）","Turn on Tun Mode in Clash.");
        return T("正在等待服务确认网卡状态","Waiting for the service to confirm the adapter.");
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
            var now=await Task.Run(()=> {
                if(adapters) count=ExitCheck.AdapterCount();
                return Programs.Files();
            });
            if(IsDisposed || Disposing) return;
            bool same=scanComplete && count==adapterCount && (running==null)==(now==null);
            if(same && now!=null)
                for(int i=0;i<now.Length;i++) same&=running[i].SetEquals(now[i]);
            scanComplete=true;
            running=now;
            adapterCount=count;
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
        string[] names={T("保护","Protection"),T("AI 风险检测","AI Risk Check"),T("设置","Settings")};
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
    }
    void PaintPage(Graphics g) {
        var t=Look.Now;
        Look.Scale=Zoom;
        g.Clear(t.Back);
        var s=new Sketch(g);
        g.TranslateTransform(0,-Caption);
        s.Shield(24,54,34,Look.Brand,Look.DeepBrand,true);
        s.Text("AI-TUN-Guard",68,63,15,t.Ink,true,0,140);
        s.Text(T("版本 ","Version ")+Package.ToString(3),68,82,12,t.Faint,false,0,140);
        // The same on every page: is it protected right now?
        string word;
        Color light=Look.Gray,deep=Look.DeepGray,ink=t.Muted;
        bool exposed=Exposed>=0;
        if(busy) word=T("正在处理…","Working…");
        else if(exposed) { word=T("有应用未覆盖","App not covered"); light=Look.Red; deep=Look.DeepRed; ink=t.Red; }
        else if(Uncertain) { word=T("保护待确认","Unconfirmed"); light=Look.Amber; deep=Look.DeepAmber; ink=t.Orange; }
        else if(state.Kind==Kind.Protected) { word=Idle?T("保护已就绪","Ready"):T("保护中","Protected"); light=Look.Green; deep=Look.DeepGreen; ink=t.Green; }
        else if(state.Kind==Kind.Waiting) { word=T("直连已阻断","Direct blocked"); light=Look.Amber; deep=Look.DeepAmber; ink=t.Orange; }
        else if(state.Kind==Kind.Starting) word=T("请稍候","One moment");
        else {
            word=!Installed?T("尚未安装","Not installed"):Off?T("保护未开启","Protection is off"):T("需要处理","Needs attention");
            light=Look.Red; deep=Look.DeepRed; ink=t.Red;
        }
        float end=canvas.Height/Zoom+Caption;
        s.Fill(16,end-60,184,40,11,t.Card);
        s.Shield(28,end-51,22,light,deep,!busy && state.Kind==Kind.Protected && !exposed && !Uncertain);
        s.Text(word,60,end-40,14,ink,true,0,134);
        if(Preview) s.Text(T("预览版，不改动真实保护","Preview, protection untouched"),18,end-78,12,t.Orange,true,0,188);
        if(page==0) PaintHome(s); else if(page==1) PaintChecks(s); else PaintSettings(s);
    }

    // ---- Actions -----------------------------------------------------------
    bool Ask(string question) {
        return MessageBox.Show(this,question,"AI-TUN-Guard",MessageBoxButtons.OKCancel,MessageBoxIcon.Warning,
            MessageBoxDefaultButton.Button2)==DialogResult.OK;
    }
    async void Do(string command,bool home=false) {
        if(busy) return;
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
        if(problem=="" && code==1) problem=Setup.LastResult();
        outcome=code==0?"":code==-1?T("已取消，没有任何改动。","Cancelled. No changes."):
            code==4?T("另一个窗口正在处理，请稍后重试。","Another operation is in progress. Try again shortly."):
            T("未完成，请核对当前状态。","Not completed. Check current status. ")+problem;
        if(IsDisposed) return;
        if(command=="--uninstall" && code==0 && !Preview) try { Background.Set(false); } catch(Exception) { }
        if(home && code==0) page=0;
        Reload();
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
    void Enable() {
        if(Installed) Do("--resume",true);
        else Do("--install",true);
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
    static bool ShowOther() {
        using(var me=Process.GetCurrentProcess())
            foreach(var other in Process.GetProcessesByName(me.ProcessName)) using(other) try {
                if(other.Id==me.Id || other.SessionId!=me.SessionId || other.MainWindowHandle==IntPtr.Zero ||
                   other.MainWindowTitle!="AI-TUN-Guard "+Package.ToString(3) || // not one left open by an update
                   !String.Equals(other.MainModule.FileName,me.MainModule.FileName,StringComparison.OrdinalIgnoreCase)) continue;
                if(IsIconic(other.MainWindowHandle)) ShowWindow(other.MainWindowHandle,9);
                return SetForegroundWindow(other.MainWindowHandle);
            } catch(Exception) { } // it just closed, or belongs to an administrator
        return false;
    }
    [STAThread]
    static int Main(string[] args) {
        bool watch=args.Length>0 && args[0]=="--watch";
        if(!watch && args.Length>0 && args[0].StartsWith("--")) return Setup.Run(args[0]);
        Application.EnableVisualStyles();
        Application.SetCompatibleTextRenderingDefault(false);
        if(watch) { Background.Run(); return 0; }
        if(ShowOther()) return 0;
        Application.Run(new MainWindow());
        return 0;
    }
}
