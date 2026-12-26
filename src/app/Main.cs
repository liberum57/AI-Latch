using System;
using System.Diagnostics;
using System.Drawing;
using System.Globalization;
using System.IO;
using System.Reflection;
using System.Threading.Tasks;
using System.Windows.Forms;
using Microsoft.Win32;

[assembly: AssemblyTitle("AI-TUN-Guard")]
[assembly: AssemblyProduct("AI-TUN-Guard")]
[assembly: AssemblyVersion("0.2.0.0")]

// Opened on demand. Closing it changes nothing: protection lives in the service.
class MainWindow : Form {
    static readonly Color Ink=Color.FromArgb(27,45,59),Muted=Color.FromArgb(77,99,116),Teal=Color.FromArgb(0,103,97),
        Red=Color.FromArgb(171,55,35),Amber=Color.FromArgb(146,84,0),Edge=Color.FromArgb(218,226,231);
    static readonly string[] Names={"Codex / ChatGPT","Claude","Gemini","Antigravity"};
    readonly Label headline=Say(24,true),detail=Say(14,false),note=Say(12.5f,false);
    readonly Label[] apps=new Label[4];
    readonly Button primary=Make(true),secondary=Make(false),remove=Make(false),language=Make(false);
    readonly Timer timer=new Timer { Interval=2000 };
    bool chinese=Chinese(),busy;
    string outcome="";
    State state=new State();

    const string Choice=@"HKEY_CURRENT_USER\Software\AITunGuard";
    static bool Chinese() {
        var chosen=Registry.GetValue(Choice,"Language",null) as string;
        if(chosen!=null) return chosen=="zh";
        // Many people run Windows in English and still list Chinese as a language they read.
        var listed=Registry.GetValue(@"HKEY_CURRENT_USER\Control Panel\International\User Profile","Languages",null) as string[];
        return CultureInfo.CurrentUICulture.Name.StartsWith("zh") ||
            listed!=null && Array.Exists(listed,x=>x.StartsWith("zh"));
    }
    string T(string zh,string en) { return chinese?zh:en; }
    static Label Say(float size,bool bold) {
        return new Label { AutoSize=true,Dock=DockStyle.Fill,ForeColor=Muted,Margin=new Padding(0,0,0,10),UseMnemonic=false,
            Font=new Font("Microsoft YaHei UI",size,bold?FontStyle.Bold:FontStyle.Regular,GraphicsUnit.Pixel) };
    }
    static Button Make(bool filled) {
        var b=new Button { AutoSize=true,FlatStyle=FlatStyle.Flat,Padding=new Padding(14,5,14,5),Margin=new Padding(0,0,10,0),
            ForeColor=filled?Color.White:Teal,BackColor=filled?Teal:Color.White,UseMnemonic=false,
            Font=new Font("Microsoft YaHei UI",14,GraphicsUnit.Pixel) };
        b.FlatAppearance.BorderColor=filled?Teal:Edge;
        if(filled) b.EnabledChanged+=(s,e)=> { b.BackColor=b.Enabled?Teal:Edge; b.FlatAppearance.BorderColor=b.BackColor; };
        return b;
    }
    public MainWindow() {
        Text="AI-TUN-Guard";
        AutoScaleDimensions=new SizeF(96,96);
        AutoScaleMode=AutoScaleMode.Dpi;
        ClientSize=new Size(600,500);
        MinimumSize=Size;
        MaximizeBox=false;
        StartPosition=FormStartPosition.CenterScreen;
        BackColor=Color.White;
        Icon=SystemIcons.Shield;

        var page=new TableLayoutPanel { Dock=DockStyle.Fill,ColumnCount=1,Padding=new Padding(32,24,32,24) };
        page.ColumnStyles.Add(new ColumnStyle(SizeType.Percent,100));
        page.Controls.Add(headline);
        page.Controls.Add(detail);
        var list=new TableLayoutPanel { Dock=DockStyle.Fill,AutoSize=true,ColumnCount=2,Margin=new Padding(0,8,0,14),
            CellBorderStyle=TableLayoutPanelCellBorderStyle.None };
        list.ColumnStyles.Add(new ColumnStyle(SizeType.Percent,45));
        list.ColumnStyles.Add(new ColumnStyle(SizeType.Percent,55));
        for(int i=0;i<4;++i) {
            var name=Say(15,true);
            name.Text=Names[i];
            name.ForeColor=Ink;
            apps[i]=Say(14,false);
            name.Margin=apps[i].Margin=new Padding(0,11,0,11);
            list.Controls.Add(name,0,i);
            list.Controls.Add(apps[i],1,i);
        }
        list.CellPaint+=(s,e)=> { using(var pen=new Pen(Edge))
            e.Graphics.DrawLine(pen,e.CellBounds.Left,e.CellBounds.Top,e.CellBounds.Right,e.CellBounds.Top); };
        page.Controls.Add(list);
        page.Controls.Add(note);
        page.RowStyles.Add(new RowStyle());
        page.RowStyles.Add(new RowStyle());
        page.RowStyles.Add(new RowStyle());
        page.RowStyles.Add(new RowStyle(SizeType.Percent,100));
        page.RowStyles.Add(new RowStyle());
        var bar=new TableLayoutPanel { Dock=DockStyle.Fill,AutoSize=true,ColumnCount=2,Margin=Padding.Empty };
        bar.ColumnStyles.Add(new ColumnStyle(SizeType.Percent,100));
        bar.ColumnStyles.Add(new ColumnStyle());
        var left=new FlowLayoutPanel { AutoSize=true,Dock=DockStyle.Fill,WrapContents=false,Margin=Padding.Empty };
        left.Controls.AddRange(new Control[]{primary,secondary,remove});
        language.Margin=Padding.Empty;
        bar.Controls.Add(left);
        bar.Controls.Add(language);
        page.Controls.Add(bar);
        Controls.Add(page);

        primary.Click+=(s,e)=>Primary();
        secondary.Click+=(s,e)=>Secondary();
        remove.Click+=(s,e)=>Remove();
        language.Click+=(s,e)=> { chinese=!chinese; Registry.SetValue(Choice,"Language",chinese?"zh":"en"); Draw(); };
        timer.Tick+=(s,e)=>Reload();
        Resize+=(s,e)=> { timer.Enabled=WindowState!=FormWindowState.Minimized; };
        Reload();
        timer.Start();
    }
    void Reload() {
        if(busy) return;
        state=State.Read();
        Draw();
    }
    static readonly bool Supported=Convert.ToInt32(Registry.GetValue(
        @"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion","CurrentBuildNumber","0"))>=26100;
    static void Set(Control c,string text) { if(c.Text!=text) c.Text=text; }

    void Draw() {
        string title,about;
        var color=Teal;
        string main="",second="";
        switch(state.Kind) {
        case Kind.Protected:
            title=T("保护中","Protected");
            about=T("AI 应用只能经专用代理入口联网。代理断开时自动停网，不会改走直连。",
                    "AI applications can only use the dedicated proxy entry. If the proxy stops, they go offline instead of connecting directly.");
            break;
        case Kind.Waiting:
            title=T("已阻断，等待代理入口","Blocked, waiting for the proxy entry");
            about=T("AI 应用目前离线，其他软件不受影响。启动代理后会自动恢复。首次使用需要在 Clash Verge 中加入专用入口。",
                    "AI applications are offline. Other software is unaffected. They reconnect once the proxy runs. On first use, add the dedicated entry to Clash Verge.");
            color=Amber;
            main=T("设置代理入口","Set up the entry");
            break;
        case Kind.Stopped:
            title=T("后台服务未运行","Background service is not running");
            about=T("已安装的阻断规则不依赖服务，仍会保留。AI 应用会保持离线，直到修复。",
                    "Installed blocking rules do not depend on the service and remain. AI applications stay offline until you repair it.");
            color=Red;
            main=T("修复","Repair");
            break;
        case Kind.Fault:
            title=T("需要处理","Needs attention");
            about=T("服务正在重试，期间 AI 应用保持离线。问题：","The service keeps retrying. AI applications stay offline meanwhile. Problem: ")+state.Problem;
            color=Red;
            main=T("修复","Repair");
            break;
        default:
            title=T("尚未安装","Not installed");
            about=Supported?T("安装后，下列应用只能经代理联网，其他软件不受影响。以后开机自动运行，不需要打开本窗口。",
                              "Once installed, the applications below can only connect through your proxy. Other software is unaffected. It starts with Windows, without this window."):
                            T("需要 Windows 11 24H2 或更新版本。","Requires Windows 11 24H2 or later.");
            color=Ink;
            main=T("安装","Install");
            break;
        }
        if(Setup.LegacyPresent && state.Kind==Kind.Protected) second=T("停用旧版","Retire the previous edition");
        else if(Setup.LegacySaved) second=T("恢复旧版","Restore the previous edition");
        Set(headline,busy?T("正在处理…","Working…"):title);
        headline.ForeColor=busy?Ink:color;
        Set(detail,about);
        for(int i=0;i<4;++i) {
            bool covered=state.Kind!=Kind.Missing && i<state.Apps.Length && state.Apps[i]>0;
            Set(apps[i],covered?T("已覆盖 "+state.Apps[i]+" 个位置，含后续更新","Covered in "+state.Apps[i]+" locations, updates included"):
                state.Kind==Kind.Missing?Setup.LegacyPresent?T("由旧版管理","Managed by the previous edition"):T("未保护","Not protected"):T("未发现","Not found"));
            apps[i].ForeColor=covered?Teal:Muted;
        }
        string extra=outcome;
        if(extra=="" && Setup.LegacyPresent)
            extra=state.Kind==Kind.Protected?T("旧版 PowerShell Guard 仍在运行，两者可以共存。确认新版正常后再停用旧版。",
                    "The previous PowerShell edition is still active. Both can run together. Retire it once the new one works for you."):
                T("检测到旧版 PowerShell Guard，它会继续保护，不会被改动。",
                  "The previous PowerShell edition was found. It keeps protecting and is not changed.");
        if(extra=="" && state.Repairs>0) extra=T("规则曾被外部改动，已自动恢复 "+state.Repairs+" 次。",
            "Rules were changed by something else and restored automatically "+state.Repairs+" times.");
        if(extra=="" && state.Kind!=Kind.Missing) extra=T("关闭本窗口不影响保护。","Closing this window does not affect protection.");
        Set(note,extra);
        Set(primary,main); primary.Visible=main!=""; primary.Enabled=!busy && (state.Kind!=Kind.Missing || Supported);
        Set(secondary,second); secondary.Visible=second!=""; secondary.Enabled=!busy;
        Set(remove,T("卸载","Uninstall")); remove.Visible=state.Kind!=Kind.Missing; remove.Enabled=!busy;
        Set(language,chinese?"English":"中文");
    }
    bool Ask(string question) {
        return MessageBox.Show(this,question,"AI-TUN-Guard",MessageBoxButtons.OKCancel,MessageBoxIcon.Warning,
            MessageBoxDefaultButton.Button2)==DialogResult.OK;
    }
    async void Do(string command,string done) {
        busy=true;
        outcome="";
        Draw();
        int code=1;
        string problem="";
        try { code=await Task.Run(()=>Setup.Elevate(command)); }
        catch(Exception e) { problem=e.Message; }
        busy=false;
        if(problem=="" && code!=0) problem=Setup.LastResult();
        outcome=code==0?done:code==-1?T("已取消，没有任何改动。","Cancelled. Nothing was changed."):T("未完成：","Not completed: ")+problem;
        Reload();
    }
    void Primary() {
        if(state.Kind==Kind.Waiting) { Entry(); return; }
        if(state.Kind==Kind.Missing) Do("--install",T("安装完成。","Installed."));
        else Do("--repair",T("修复完成。","Repaired."));
    }
    void Secondary() {
        if(Setup.LegacyPresent) {
            if(Ask(T("将移除旧版的防火墙规则和计划任务，由新版继续保护。旧版文件会保留备份，可随时恢复。",
                     "This removes the previous edition's firewall rules and scheduled tasks. The new edition keeps protecting. A copy is kept so you can restore it.")))
                Do("--retire-previous",T("旧版已停用。","The previous edition was retired."));
        } else Do("--restore-previous",T("旧版已恢复。","The previous edition was restored."));
    }
    void Remove() {
        if(Ask(T("卸载后，AI 应用将不再受限，可能直接联网。确定卸载？",
                 "After removal, AI applications are no longer restricted and may connect directly. Uninstall?")))
            Do("--uninstall",T("已卸载。","Uninstalled."));
    }
    void Entry() {
        string script;
        using(var data=Assembly.GetExecutingAssembly().GetManifestResourceStream("entry"))
        using(var reader=new StreamReader(data)) script=reader.ReadToEnd();
        // The previous edition only lets a few fixed source addresses through.
        string call="addGuardEntry(config"+(Setup.LegacyPresent?", undefined, \"172.19.0.1/30\"":"")+")";
        Clipboard.SetText(script+"\r\nfunction main(config, profileName) {\r\n  return "+call+";\r\n}\r\n");
        MessageBox.Show(this,T(
            "入口脚本已复制。\n\n1. 打开 Clash Verge，进入 Profiles（订阅）。\n2. 右键 Global Extend Script（全局扩展脚本），选择 Edit File（编辑文件）。\n"+
            "3. 粘贴并保存，然后重新激活当前订阅。\n\n如果你已有自己的脚本，请保留原 main 函数，只在它返回前加入 config = "+call+"。",
            "The entry script was copied.\n\n1. Open Clash Verge and go to Profiles.\n2. Right-click Global Extend Script and choose Edit File.\n"+
            "3. Paste, save, then reactivate your profile.\n\nIf you already have a script, keep its main function and add config = "+call+" before it returns."),
            "AI-TUN-Guard",MessageBoxButtons.OK,MessageBoxIcon.Information);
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
