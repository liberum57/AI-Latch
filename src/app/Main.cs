using System;
using System.Drawing;
using System.Globalization;
using System.Reflection;
using System.Threading.Tasks;
using System.Windows.Forms;
using Microsoft.Win32;

[assembly: AssemblyTitle("AI-TUN-Guard")]
[assembly: AssemblyProduct("AI-TUN-Guard")]
[assembly: AssemblyVersion("1.1.0.0")]
[assembly: System.Runtime.Versioning.TargetFramework(".NETFramework,Version=v4.8")]

sealed partial class MainWindow : Form {
    const string Choice=@"HKEY_CURRENT_USER\Software\AITunGuard";
    static readonly Version Package=Assembly.GetExecutingAssembly().GetName().Version;
    static readonly string[] Names={"Codex / ChatGPT","Claude","Gemini","Antigravity"};
    static readonly bool Supported=Environment.Is64BitOperatingSystem && Convert.ToInt32(Registry.GetValue(
        @"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion","CurrentBuildNumber","0"))>=26100;

    readonly Panel page=new Panel();
    readonly Banner hero=new Banner();
    readonly Timer timer=new Timer { Interval=2000 };
    readonly AppRow[] rows=new AppRow[4];
    readonly Label headline,description,signals,section,caption,note,footer;
    readonly GuardButton primary,startup,secondary,remove,language,view,risk;
    bool chinese=Chinese(),busy,checks;
    string outcome="";
    int expanded=-1;
    State state=new State();
    readonly float scale;
    readonly Func<State> read;
    readonly Func<bool> previous;

    static bool Chinese() {
        var chosen=Registry.GetValue(Choice,"Language",null) as string;
        if(chosen!=null) return chosen=="zh";
        var listed=Registry.GetValue(@"HKEY_CURRENT_USER\Control Panel\International\User Profile","Languages",null) as string[];
        return CultureInfo.CurrentUICulture.Name.StartsWith("zh") ||
            listed!=null && Array.Exists(listed,x=>x.StartsWith("zh"));
    }
    string T(string zh,string en) { return chinese?zh:en; }
    int Px(int size) { return (int)Math.Round(size*scale); }
    Font Face(float size,bool bold=false) {
        return new Font("Microsoft YaHei UI",size*scale,bold?FontStyle.Bold:FontStyle.Regular,GraphicsUnit.Pixel);
    }
    void Place(Control c,int x,int y,int w,int h) { c.SetBounds(Px(x),Px(y),Px(w),Px(h)); }
    Label Say(float size,bool bold=false,Control parent=null) {
        var label=new Label { ForeColor=Look.Muted,AutoSize=false,UseMnemonic=false,Font=Face(size,bold),
            TextAlign=ContentAlignment.MiddleLeft,BackColor=Color.Transparent };
        (parent??page).Controls.Add(label);
        return label;
    }
    GuardButton ActionButton(bool filled=false) {
        var b=new GuardButton { FlatStyle=FlatStyle.Flat,ForeColor=filled?Color.White:Look.Green,
            BackColor=filled?Look.Green:Color.White,UseMnemonic=false,Font=Face(13),Cursor=Cursors.Hand };
        b.FlatAppearance.BorderColor=filled?Look.Green:Look.Line;
        b.FlatAppearance.MouseOverBackColor=filled?Look.Ink:Look.Tint(Look.Green,6);
        b.FlatAppearance.MouseDownBackColor=filled?Look.Muted:Look.Tint(Look.Green,12);
        page.Controls.Add(b);
        return b;
    }
    static void Set(Control c,string text) { if(c.Text!=text) c.Text=text; }
    bool Newer { get {
        Version installed;
        return state.Kind!=Kind.Missing && Version.TryParse(state.Version,out installed) &&
            new Version(Package.Major,Package.Minor,Package.Build)>installed;
    } }

    public MainWindow():this(State.Read,()=>Setup.LegacyPresent) {}
    internal MainWindow(Func<State> readState,Func<bool> hasPrevious) {
        read=readState; previous=hasPrevious;
        Text="AI-TUN-Guard   "+Package.ToString(3);
        AutoScaleMode=AutoScaleMode.None;
        FormBorderStyle=FormBorderStyle.FixedSingle;
        StartPosition=FormStartPosition.CenterScreen;
        MaximizeBox=false;
        BackColor=Color.White;
        AutoScroll=true;
        Icon=Icon.ExtractAssociatedIcon(Assembly.GetExecutingAssembly().Location);
        using(var g=CreateGraphics()) scale=g.DpiX/96f;
        page.Font=Face(13);
        Controls.Add(page);
        page.Controls.Add(hero);
        Place(hero,18,16,610,136);
        headline=Say(23,true,hero);
        description=Say(13.5f,false,hero);
        signals=Say(12.5f,false,hero);
        description.ForeColor=Look.Ink;
        Place(headline,137,10,463,39);
        Place(description,137,48,453,54);
        Place(signals,137,101,456,27);
        primary=ActionButton(true);
        startup=ActionButton();
        secondary=ActionButton();
        section=Say(16,true);
        section.ForeColor=Look.Ink;
        view=ActionButton();
        risk=ActionButton();
        for(int i=0;i<4;i++) {
            var row=new AppRow { Text=Names[i],Index=i,Font=Face(14,true) };
            row.Click+=(s,e)=>{ expanded=expanded==row.Index?-1:row.Index; Draw(); };
            rows[i]=row;
            page.Controls.Add(row);
        }
        caption=Say(12.5f);
        note=Say(12.5f);
        footer=Say(12.5f);
        InitChecks();
        remove=ActionButton();
        remove.ForeColor=Look.Muted;
        remove.FlatAppearance.BorderSize=0;
        language=ActionButton();
        primary.Click+=(s,e)=>Primary();
        startup.Click+=(s,e)=>ToggleStartup();
        secondary.Click+=(s,e)=>Retire();
        remove.Click+=(s,e)=>Remove();
        language.Click+=(s,e)=> {
            chinese=!chinese;
            try { Registry.SetValue(Choice,"Language",chinese?"zh":"en"); }
            catch(Exception) { outcome=T("语言选择未能保存。","Could not save language preference."); }
            Draw();
        };
        view.Click+=(s,e)=>ShowPage(checks?0:1);
        risk.Click+=(s,e)=>ShowPage(riskPage?1:2);
        timer.Tick+=(s,e)=>Reload(false);
        Resize+=(s,e)=> { timer.Enabled=WindowState!=FormWindowState.Minimized; };
        FormClosing+=(s,e)=> { if(busy && e.CloseReason==CloseReason.UserClosing) e.Cancel=true; };
        Reload();
        timer.Start();
    }
    protected override void Dispose(bool disposing) {
        if(disposing && !IsDisposed) { timer.Dispose(); ClearChecks(); tips.Dispose(); }
        base.Dispose(disposing);
    }
    void Reload(bool force=true) {
        if(busy) return;
        State last=state;
        state=read();
        if(!force && state.SameAs(last)) return; // No painting or regional comparisons while idle.
        if(!force) outcome="";
        if(checks && (state.Kind!=last.Kind || state.Changed!=last.Changed)) {
            ClearChecks(); ReadChecks();
        }
        Draw();
    }
    void Draw() {
        bool legacy=previous(),installed=state.Kind!=Kind.Missing;
        string title,about,signal,action="";
        Color tone=Look.Green;
        switch(state.Kind) {
        case Kind.Protected:
            title=T("保护中","Protected");
            about=T("Clash 退出时，受保护的 AI 应用会自动断网。其他软件照常使用。",
                    "Covered AI apps go offline when Clash stops. Other apps continue as usual.");
            signal=T("服务运行中    ·    已识别 Clash 虚拟网卡","Service running    ·    Clash adapter detected");
            action=T("暂停保护","Pause protection");
            break;
        case Kind.Waiting:
            title=T("已阻断，等待 Clash","Blocked until Clash returns");
            about=T("请打开 Clash 并启用 Tun Mode（虚拟网卡模式）。网卡恢复后会自动解除阻断。",
                "Open Clash and enable Tun Mode. Access resumes automatically when the adapter returns.");
            signal=T("服务运行中    ·    未识别到唯一可用的网卡","Service running    ·    No unique Clash adapter");
            tone=Look.Amber;
            action=T("暂停保护","Pause protection");
            break;
        case Kind.Paused:
        case Kind.Manual:
            title=state.Kind==Kind.Paused?T("已暂停保护","Protection paused"):T("保护未启动","Protection is off");
            about=state.Kind==Kind.Paused?
                T("后台服务已退出，Guard 的规则已移除。AI 应用可能直接联网。",
                  "The service is stopped and Guard rules were removed. AI apps may connect directly."):
                T("服务未运行，无法确认阻断规则。恢复保护后再使用 AI 应用。",
                  "The service is off. Rule status is unknown. Resume protection before using AI apps.");
            signal=state.Auto?T("下次开机会自动启动","Starts automatically at next boot"):
                T("开机自启已关闭，请手动恢复","Automatic startup is off. Resume manually.");
            tone=Look.Amber;
            action=T("恢复保护","Resume protection");
            break;
        case Kind.Starting:
            title=T("正在切换状态","Changing state");
            about=T("正在等待服务确认，请稍候。","Waiting for the service. Please wait.");
            signal=""; tone=Look.Blue;
            break;
        case Kind.Stopped:
        case Kind.Fault:
            title=state.Kind==Kind.Stopped?T("后台服务已停止","Service stopped"):T("需要处理","Needs attention");
            about=T("原有规则可能仍然生效，当前保护无法确认。请先暂停敏感操作并修复。",
                    "Existing rules may still apply. Pause sensitive work and repair before continuing.");
            signal=String.IsNullOrEmpty(state.Problem)?T("无法确认保护状态","Protection unconfirmed"):state.Problem;
            tone=Look.Red;
            action=T("修复","Repair");
            break;
        default:
            title=T("开启 AI 断线保护","Protect your AI apps");
            about=Supported?T("只需安装一次。Clash 退出时，受保护的 AI 应用会自动断网。",
                          "Install once. Covered AI apps go offline when Clash stops."):
                    T("需要 64 位 Windows 11 24H2 或更新版本。","Requires 64-bit Windows 11 24H2 or later.");
            signal=T("尚未安装    ·    需要管理员确认","Not installed    ·    Administrator approval required");
            tone=Look.Blue;
            action=T("安装","Install");
            break;
        }
        if(Newer) action=T("更新到 ","Update to ")+Package.ToString(3);
        page.SuspendLayout();
        hero.Set(state.Kind,tone);
        Set(headline,busy?T("正在处理…","Working…"):title);
        headline.ForeColor=tone;
        Set(description,about); Set(signals,signal);
        signals.ForeColor=tone;
        Place(primary,24,166,180,36);
        primary.Pause=state.Active && !Newer;
        primary.ForeColor=primary.Pause?Look.Muted:Color.White;
        primary.BackColor=primary.Pause?Color.White:Look.Green;
        primary.FlatAppearance.BorderColor=primary.Pause?Look.Line:Look.Green;
        primary.FlatAppearance.MouseOverBackColor=primary.Pause?Look.Tint(Look.Muted,6):Look.Ink;
        Set(primary,action);
        primary.Visible=action!="";
        primary.Enabled=!busy && (installed || Supported);
        startup.Visible=installed && !Newer && state.Configurable;
        startup.Enabled=!busy && state.Kind!=Kind.Starting;
        Place(startup,395,166,227,36);
        startup.Switch=state.Auto;
        Set(startup,state.Auto?T("开机自启   ·   已开启","Start with Windows · On"):
                               T("开机自启   ·   已关闭","Start with Windows · Off"));
        startup.ForeColor=state.Auto?Look.Green:Look.Muted;
        secondary.Visible=legacy && state.Kind==Kind.Protected;
        Place(secondary,213,166,175,36);
        Set(secondary,T("停用旧版","Retire the previous edition"));
        secondary.Enabled=!busy;
        Set(view,checks?T("返回列表","Back to apps"):T("本机自检","Local check"));
        Set(risk,riskPage?T("本机自检","Local check"):T("AI 风险检测","AI risk check"));
        risk.Enabled=view.Enabled=!busy;
        Set(section,riskPage?T("AI 风险检测","AI risk check"):checks?T("本机自检","Local check"):
            installed?T("保护范围","Coverage"):T("支持的应用","Supported apps"));
        Place(section,24,215,275,34);
        Place(risk,341,215,136,34);
        Place(view,486,215,136,34);
        int y=257;
        for(int i=0;i<4;i++) {
            var row=rows[i];
            row.Visible=!checks;
            if(checks) continue;
            int n=i<state.Apps.Length?state.Apps[i]:0;
            bool covered=state.Active && n>0;
            string status=covered?(state.Kind==Kind.Waiting?T("已阻断","Blocked"):T("已覆盖","Covered")):
                !installed?T("待安装","Pending"):state.Kind==Kind.Paused?T("已暂停","Paused"):
                state.Active?T("未覆盖","Not covered"):T("待核实","Unconfirmed");
            string more=covered?T("已配置 "+n+" 个目录范围。这些目录内的更新也会受保护。",
                n+" folder ranges configured. Updates within these folders stay covered."):
                !installed?T("安装后自动覆盖支持的目录。","Covers supported folders after installation."):
                state.Kind==Kind.Paused?T("恢复保护后会重新应用规则。","Resume to restore rules."):
                T("无法确认当前覆盖范围，请检查服务或安装位置。","Check the service or installation location.");
            bool open=expanded==i;
            var rowTone=covered?tone:state.Active?Look.Red:Look.Muted;
            if(row.Status!=status || row.Expanded!=open || row.More!=more || row.Tone!=rowTone) {
                row.Status=status; row.More=more; row.Expanded=open; row.Tone=rowTone;
                row.AccessibleName=Names[i]+" "+status;
                row.AccessibleDescription=more;
                row.Invalidate();
            }
            Place(row,24,y,598,open?94:49); y+=open?94:49;
        }
        if(checks) y=DrawChecks(y);
        checkPage.Visible=checks;
        caption.Visible=!checks;
        if(!checks) {
            Set(caption,state.Kind==Kind.Paused?
                T("仅暂停当前保护。若希望下次开机也不启动，请关闭开机自启。",
                  "Pause affects this session. Turn off automatic startup to stay off after restart."):installed?
                T("按安装目录保护，不代表应用已安装或正在联网。Clash 自己的直连不受限制。",
                "Folder coverage does not confirm app activity or the exit chosen by Clash."):
                T("需要使用 Mihomo 的 Clash，并启用 Tun Mode（虚拟网卡模式）。",
                "Requires a Mihomo-based Clash client with Tun Mode enabled."));
            Place(caption,24,y+3,598,36); y+=40;
        }
        string extra=outcome;
        if(extra=="" && legacy)
            extra=T("检测到旧版保护。新版的暂停按钮不会停用旧版。","Previous edition detected. Pausing this version does not stop the previous one.");
        if(extra=="" && state.Active && state.Repairs>0)
            extra=T("规则已自动恢复 "+state.Repairs+" 次。","Rules restored automatically "+state.Repairs+" times.");
        note.Visible=extra!="";
        if(extra!="") {
            Set(note,extra);
            note.ForeColor=Look.Ink;
            Place(note,24,y,598,40); y+=40;
        }
        Set(footer,!installed?T("安装后默认随 Windows 启动。","Starts with Windows by default."):
            state.Active?T("关闭窗口不影响保护。","Closing this window keeps protection on."):
            T("关闭窗口不会改变当前状态。","Closing the window keeps this state."));
        Place(footer,24,y+7,369,34);
        remove.Visible=installed;
        Set(remove,T("卸载","Uninstall")); remove.Enabled=!busy;
        Place(remove,410,y+7,106,34);
        Set(language,chinese?"English":"中文");
        Place(language,524,y+7,98,34);
        page.Size=new Size(Px(646),Px(y+58));
        page.ResumeLayout(false);
        var screen=Screen.FromControl(this).WorkingArea;
        int height=Math.Min(page.Height,screen.Height-SystemInformation.CaptionHeight-28);
        int width=page.Width+(height<page.Height?SystemInformation.VerticalScrollBarWidth:0);
        var target=new Size(Math.Min(width,screen.Width-16),height);
        if(ClientSize!=target) {
            ClientSize=target;
            if(Visible && Bottom>screen.Bottom) Top=Math.Max(screen.Top,screen.Bottom-Height);
        }
    }
    bool Ask(string question) {
        return MessageBox.Show(this,question,"AI-TUN-Guard",MessageBoxButtons.OKCancel,MessageBoxIcon.Warning,
            MessageBoxDefaultButton.Button2)==DialogResult.OK;
    }
    async void Do(string command,string done) {
        if(busy) return;
        busy=true;
        outcome="";
        ClearChecks();
        Draw();
        int code=1;
        string problem="";
        try { code=await Task.Run(()=>Setup.Elevate(command)); }
        catch(Exception e) { problem=e.Message; }
        busy=false;
        if(problem=="" && code!=0) problem=Setup.LastResult();
        outcome=code==0?done:code==-1?T("已取消，没有任何改动。","Cancelled. No changes."):
            T("未完成，请核对当前状态。","Not completed. Check current status. ")+problem;
        Reload();
        if(checks) { ReadChecks(); Draw(); }
    }
    void Primary() {
        if(state.Kind==Kind.Missing) Do("--install",T("安装完成。","Installed."));
        else if(Newer) Do("--install",T("更新完成。","Updated."));
        else if(state.Active) {
            if(Ask(T("后台服务将退出并移除 Guard 的阻断规则，AI 应用可能直接联网。开机自启的选择保持不变。确定暂停？",
                     "The service will exit and remove Guard rules. AI apps may connect directly. Your startup choice stays unchanged. Pause?")))
                Do("--pause",T("已暂停。开机自启设置未变。","Paused. Startup setting unchanged."));
        } else if(state.Kind==Kind.Paused || state.Kind==Kind.Manual)
            Do("--resume",T("保护已启动。","Protection started."));
        else Do("--repair",T("修复完成。","Repaired."));
    }
    void ToggleStartup() {
        bool turnOff=state.Auto;
        if(turnOff && !Ask(T("当前保护状态不变。重启后 Guard 不会自动启动，AI 应用可能直接联网。确定关闭开机自启？",
             "Current protection stays as it is. After restart Guard will not start automatically and AI apps may connect directly. Turn off automatic startup?"))) return;
        Do(turnOff?"--auto-off":"--auto-on",T("已更改开机自启，当前运行状态不变。","Startup preference saved. Current state unchanged."));
    }
    void Retire() {
        if(Ask(T("将移除旧版的防火墙规则、计划任务和程序，由新版继续保护。",
                 "Remove the previous edition with its firewall rules and scheduled tasks? The new edition keeps protecting.")))
            Do("--retire-previous",T("旧版已停用。","The previous edition was retired."));
    }
    void Remove() {
        if(Ask(T("卸载后，AI 应用将不再受限，可能直接联网。确定卸载？",
                 "After removal, AI applications may connect directly. Uninstall?")))
            Do("--uninstall",T("已卸载。","Uninstalled."));
    }
    [STAThread]
    static int Main(string[] args) {
        if(args.Length>0 && args[0].StartsWith("--")) return Setup.Run(args[0]);
        Application.EnableVisualStyles();
        Application.SetCompatibleTextRenderingDefault(false);
        Application.Run(new MainWindow());
        return 0;
    }
}
