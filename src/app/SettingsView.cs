using System;
using System.Diagnostics;
using System.Drawing;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Win32;

// Settings: choices, an offline check of this computer, repair and removal.
sealed partial class MainWindow {
    Toggle startup,remind,record;
    Pill logs;
    static bool Recording() {
        try { return Object.Equals(Registry.GetValue(@"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\AILatch","LocalHistory",0),1); }
        catch(Exception) { return false; }
    }
    Watcher watcher; // preview only, otherwise it is a process of its own
    Pill repair,remove,update;
    Release latest;            // on the release page, once asked
    bool asking,unanswered,stopped;
    CancellationTokenSource fetching; // while a package is being downloaded
    readonly Segment[] parts=new Segment[2],languages=new Segment[2],looks=new Segment[3];
    int part; // 0 general, 1 check and maintenance

    // Newer than this window and than what is installed. An update never goes back.
    bool Offered { get {
        Version installed;
        return latest!=null && latest.Version>new Version(Package.ToString(3)) &&
            !(Installed && Version.TryParse(state.Version,out installed) && installed>=latest.Version);
    } }
    bool OneClick { get { return Offered && Installed && latest.Hash!=""; } }
    void Save(string name,object value) {
        try { Registry.SetValue(Choice,name,value); }
        catch(Exception) { outcome=T("选择未能保存。","Could not save your choice."); }
    }
    void InitSettings() {
        for(int i=0;i<2;i++) {
            int index=i;
            parts[i]=Add(new Segment(i,2));
            parts[i].Click+=(s,e)=> { part=index; Draw(); };
        }
        startup=Add(new Toggle { AutoCheck=false });
        startup.Click+=(s,e)=>ToggleStartup();
        remind=Add(new Toggle { AutoCheck=false });
        remind.Click+=(s,e)=>ToggleReminder();
        record=Add(new Toggle { AutoCheck=false });
        record.Click+=(s,e)=>Do(record.Checked?"--record-off":"--record-on");
        logs=Add(new Pill { Style=Style.Plain });
        logs.Click+=(s,e)=> {
            try { using(Process.Start(new ProcessStartInfo(Setup.Folder) { UseShellExecute=true })) { } }
            catch(Exception) { outcome=T("无法打开记录目录。","Cannot open the history folder."); Draw(); }
        };
        for(int i=0;i<2;i++) {
            int index=i;
            languages[i]=Add(new Segment(i,2) { Text=i==0?"中文":"English" });
            languages[i].Click+=(s,e)=> { chinese=index==0; outcome=""; Save("Language",chinese?"zh":"en"); Draw(); };
        }
        for(int i=0;i<3;i++) {
            int index=i;
            looks[i]=Add(new Segment(i,3));
            looks[i].Click+=(s,e)=> { look=index; Save("Appearance",look); ApplyTheme(); Draw(); };
        }
        update=Add(new Pill());
        update.Click+=(s,e)=> {
            if(fetching!=null) { stopped=true; fetching.Cancel(); }
            else if(OneClick) UpdateNow();
            else CheckUpdate();
        };
        repair=Add(new Pill());
        repair.Click+=(s,e)=>Do("--repair");
        remove=Add(new Pill { Style=Style.Danger });
        remove.Click+=(s,e)=> {
            if(Ask(T("卸载后，AI 应用将不再受限，可能直接联网。确定卸载？",
                     "After removal, AI applications may connect directly. Uninstall?")))
                Do("--uninstall",true);
        };
    }
    void LayoutSettings() {
        string[] titles={T("通用","General"),T("自检与维护","Maintenance")};
        for(int i=0;i<2;i++) {
            Set(parts[i],titles[i]);
            parts[i].Checked=part==i;
            Put(parts[i],page==2,X+i*130,52,130,34);
            parts[i].Invalidate();
        }
        bool here=page==2 && part==0,care=page==2 && part==1;
        float right=X+Wide-28;
        startup.Checked=state.Auto && Installed;
        startup.Enabled=!busy && Installed && !Newer && state.Configurable && state.Kind!=Kind.Starting;
        startup.AccessibleName=T("开机自动保护","Protect when Windows starts");
        Put(startup,here,right-41,General+Tall/2-14,44,28);
        remind.Checked=Preview?watcher!=null:Installed && Background.Enabled;
        // The installed 1.1 executable treats unknown switches as administrator commands.
        remind.Enabled=!busy && (Preview || Installed && !Newer && (state.Modern || remind.Checked));
        remind.AccessibleName=T("右下角图标与提醒","Tray icon and reminders");
        Put(remind,here,right-41,General+Tall*3/2-14,44,28);
        for(int i=0;i<2;i++) {
            languages[i].Checked=(i==0)==chinese;
            Put(languages[i],here,right-176+i*88,General+Tall*5/2-17,88,34);
        }
        string[] words={T("跟随系统","System"),T("浅色","Light"),T("深色","Dark")};
        for(int i=0;i<3;i++) {
            Set(looks[i],words[i]);
            looks[i].Checked=look==i;
            Put(looks[i],here,right-264+i*88,General+Tall*7/2-17,88,34);
        }
        record.Checked=!Preview && Installed && Recording();
        record.Enabled=!Preview && !busy && Installed && !Newer && state.Inspected.HasValue;
        record.AccessibleName=T("本地诊断记录","Local history");
        Put(record,here,right-41,General+Tall*9/2-14,44,28);
        Set(logs,T("打开目录","Open folder"));
        logs.Enabled=!Preview && Installed;
        Put(logs,here,right-179,General+Tall*9/2-16,119,32);
        Set(repair,T("修复","Repair"));
        repair.Enabled=remove.Enabled=!busy && Installed;
        Put(repair,care,right-112,Care+Deep*3/2-18,112,36);
        Set(remove,T("卸载","Uninstall"));
        Put(remove,care,right-112,Care+Deep*5/2-18,112,36);
        Set(update,asking?T("查询中…","Checking…"):fetching!=null?T("取消","Cancel"):OneClick?T("立即更新","Update now"):
            Offered?T("去下载","Download"):T("检查更新","Check now"));
        update.Style=Offered && fetching==null?Style.Main:Style.Plain;
        update.Enabled=!asking && !busy;
        Put(update,care,right-112,Care+Deep/2-18,112,36);
        update.Invalidate();
        startup.Invalidate(); remind.Invalidate(); repair.Invalidate(); remove.Invalidate();
        foreach(var c in languages) c.Invalidate();
        foreach(var c in looks) c.Invalidate();
    }
    void PaintSettings(Sketch s) {
        var t=Look.Now;
        canvas.AccessibleName=T("设置","Settings");
        if(part==1) { PaintCare(s); return; }
        s.Card(X,General,Wide,Tall*5);
        Item(s,General,Tall,0,T("开机自动保护","Protect when Windows starts"),
            T("只影响下次开机，不改变当前状态","Applies from the next start. The current state stays."));
        Item(s,General,Tall,1,remind.AccessibleName,
            T("断网时提醒并默认关闭新启动的 AI 应用，保留原窗口。右键托盘图标可调整","Offline alerts and protection warnings. New apps close by default. Right-click the tray icon to change this."));
        Item(s,General,Tall,2,T("语言","Language"),"");
        Item(s,General,Tall,3,T("外观","Appearance"),"");
        Item(s,General,Tall,4,record.AccessibleName,T("仅本机保存状态变化，最多 7 天，文件名 events-*.log","Status changes only, up to 7 days on this PC (events-*.log)"));
        s.Text(T("联网说明","Network use"),X+6,General+Tall*5+42,15,t.Ink,true);
        s.Wrap(T("后台服务从不联网。网络检测和检查更新只在点击后联网，并且只经过 Clash。\n检测会访问 OpenAI 或 Anthropic、Cloudflare、Akamai、IPinfo、proxycheck.io 和 ipip.net。检查更新会访问 GitHub。",
            "The service never goes online. The network check and the update check do so only after a click, and only through Clash.\nThe check contacts OpenAI or Anthropic, Cloudflare, Akamai, IPinfo, proxycheck.io and ipip.net. The update check contacts GitHub."),
            X+6,General+Tall*5+62,Wide-12,70,12.5f,t.Muted);
    }
    const float General=108,Tall=70,Local=140,Line=50,Care=402,Deep=76;
    void Item(Sketch s,float top,float height,int row,string name,string about) {
        var t=Look.Now;
        float y=top+row*height+height/2;
        if(row>0) s.Line(X+28,top+row*height,X+Wide-28,top+row*height);
        s.Text(name,X+28,about==""?y:y-11,15,t.Ink,false,0,460);
        if(about!="") s.Text(about,X+28,y+12,12.5f,t.Muted,false,0,Wide-240);
    }
    void PaintCare(Sketch s) {
        var t=Look.Now;
        s.Text(T("本机自检","Local check"),X+6,118,15,t.Ink,true);
        s.Text(T("不联网，自动更新","Offline, updates by itself"),X+Wide-6,118,12.5f,t.Faint,false,2,300);
        s.Card(X,Local,Wide,Line*4);
        bool idle=!Installed || state.Kind==Kind.Paused || state.Kind==Kind.Manual;
        Check(s,0,T("Windows 版本","Windows version"),Supported?T("符合要求","Supported"):
            T("需要 64 位 Windows 10 22H2 或更新版本","Requires 64-bit Windows 10 22H2 or later"),Supported?Mark.Good:Mark.Bad);
        Check(s,1,T("后台服务","Background service"),!Installed?T("未安装","Not installed"):state.Running?T("正在运行","Running"):
            T("未运行","Not running"),state.Running?Mark.Good:idle?Mark.Off:Mark.Bad);
        Check(s,2,T("Clash 虚拟网卡","Clash adapter"),state.Held?T("直连已阻断","Direct traffic blocked"):Straight>=0?T("已连接，但 Clash 正在直连","Connected, but Clash is direct"):state.Basic && adapterCount==1?T("已连接，此客户端无法识别直连","Connected. Direct routes cannot be checked"):adapterCount==1?T("已连接","Connected"):AdapterHint(),
            state.Held || Straight>=0?Mark.Bad:state.Basic && adapterCount==1?Mark.Warn:adapterCount==1?Mark.Good:adapterCount.HasValue?Mark.Bad:Mark.Off);
        Check(s,3,T("阻断规则","Block rules"),state.Active?state.Limited?T("保留原有规则，待复核","Previous rules kept, review pending"):
            state.Gap?T("部分应用缺少目录规则","Folder rules missing for some apps"):
            state.FamilyError!=0 && !state.FamilyProblem?T("共 "+state.Filters+" 条，此 Windows 版本仅支持目录规则",state.Filters+" folder rules. This Windows has no package rules"):
            state.FamilyError!=0?T("仅目录规则，身份规则未启用","Folder rules only. Package rules unavailable"):
            state.Families!=null?T("共 "+state.Filters+" 条，含 "+state.Families.Count+" 个应用身份",
                state.Filters+" rules, including "+state.Families.Count+" package families"):
            T("服务报告 "+state.Filters+" 条",state.Filters+" reported by service"):
            idle && state.Kind!=Kind.Manual?T("未启用","Not active"):T("需要处理","Needs attention"),
            state.Active?state.Limited || state.FamilyProblem || state.Gap?Mark.Bad:Mark.Good:idle?Mark.Off:Mark.Bad);

        s.Text(T("版本与维护","Version and maintenance"),X+6,380,15,t.Ink,true);
        s.Card(X,Care,Wide,Deep*3);
        string mine=Package.ToString(3);
        Item(s,Care,Deep,0,T("版本 ","Version ")+mine,asking?T("正在经 Clash 查询 GitHub","Asking GitHub through Clash"):
            unanswered?T("没能查到，请确认 Clash 已连接后重试","No answer. Make sure Clash is connected and try again"):
            fetching!=null?T("正在经 Clash 下载 "+latest.Version+"，完成后会弹出管理员确认","Downloading "+latest.Version+" through Clash. Windows asks for approval next"):
            latest==null?T("点击后才会联网，经 Clash 查询 GitHub 发布页","Goes online only after a click, to the GitHub release page"):
            OneClick?T("有新版本 "+latest.Version+"，直接覆盖，保留设置",latest.Version+" is available. It replaces this version and keeps your settings")+
                (Preview?T("（演示）"," (demo)"):""):
            Offered?T("有新版本 "+latest.Version+"，下载后打开即可更新",latest.Version+" is available. Download and open it to update"):
            T("已是最新版本","This is the latest version"));
        Item(s,Care,Deep,1,T("修复保护","Repair protection"),
            T("状态异常时使用，不需要联网。修复后保护会开启","For problems. Works offline and turns protection on"));
        Item(s,Care,Deep,2,T("卸载","Uninstall"),T("卸载后 AI 应用不再受保护","AI apps are no longer protected afterwards")+
            (Newer?"   ·   "+T("已安装的是 ","Installed: ")+state.Version:""));
    }
    void Check(Sketch s,int row,string name,string value,Mark mark) {
        var t=Look.Now;
        float y=Local+Line/2+row*Line,right=X+Wide-28;
        s.Text(name,X+28,y,14.5f,t.Ink,false,0,240);
        s.Text(value,right-26,y,13.5f,mark==Mark.Bad?t.Red:mark==Mark.Warn?t.Orange:t.Muted,false,2,500);
        s.Badge(right-9,y,mark);
        if(row<3) s.Line(X+28,y+Line/2,right,y+Line/2);
    }
    async void CheckUpdate() {
        if(asking) return;
        if(Offered) {
            try { using(Process.Start(Updates.Page)) { } } catch(Exception) { outcome=T("没能打开浏览器。","Could not open the browser."); Draw(); }
            return;
        }
        asking=true; unanswered=false; latest=null;
        Draw();
        Release found=null;
        if(Preview) { // nothing newer is published yet, so act it out
            await Task.Delay(600);
            found=new Release { Version=new Version(Package.Major,Package.Minor,Package.Build+1),Hash="demo" };
        } else using(var limit=new CancellationTokenSource(10000))
            try { found=await Task.Run(()=>Updates.Latest(limit.Token)); } catch(Exception) { }
        if(IsDisposed) return;
        asking=false; latest=found; unanswered=found==null;
        Draw();
    }
    async void UpdateNow() {
        if(busy || fetching!=null) return;
        var release=latest;
        byte[] package=null;
        stopped=false; outcome="";
        using(var limit=fetching=new CancellationTokenSource(120000)) {
            Draw();
            try {
                if(Preview) await Task.Delay(2500,limit.Token);
                else package=await Task.Run(()=>Updates.Download(release,limit.Token));
            } catch(Exception) {
                if(!stopped) outcome=T("下载未完成，没有任何改动。请确认 Clash 已连接后重试。",
                    "Download failed. No changes. Make sure Clash is connected and try again.");
            }
            fetching=null;
        }
        if(IsDisposed) return;
        if(Preview && !stopped) {
            latest=null;
            outcome=T("演示完成。正式版会在这里弹出管理员确认，装好后自动打开新窗口。",
                "Demo finished. The real app asks for approval here, then opens the new window.");
        }
        if(package==null || stopped) { Draw(); return; }
        busy=true;
        Draw();
        int code=1;
        string problem="";
        try { code=await Task.Run(()=>Setup.Update(package,release)); } catch(Exception e) { problem=e.Message; }
        busy=false;
        Conclude(code,problem);
        if(IsDisposed) return;
        if(code==0) try {
            using(Process.Start(new ProcessStartInfo(Setup.Window) { UseShellExecute=false })) { }
            Close(); // this is still the previous version
            return;
        } catch(Exception) { outcome=T("已更新。请重新打开窗口。","Updated. Open the window again."); }
        Reload();
    }
    void ToggleReminder() {
        try {
            if(!Preview) {
                Background.Choose(!Background.Enabled);
                outcome="";
            } else if(watcher==null) {
                watcher=new Watcher(()=>state,where=> { Front(); GoTo(where); });
                outcome=T("已开启提醒。演示版不会关闭应用。","Reminders are on. The preview leaves apps open.");
            } else {
                watcher.Dispose(); watcher=null;
                outcome="";
            }
        } catch(Exception) { outcome=T("设置未能保存。","Could not change this setting."); }
        Draw();
    }
    void ToggleStartup() {
        bool off=state.Auto;
        if(off && !Ask(T("当前保护不受影响。但重启后不会自动保护，AI 应用可能直接联网。确定关闭？",
             "Current protection stays on. After a restart it will not start by itself and AI apps may connect directly. Turn off?"))) return;
        Do(off?"--auto-off":"--auto-on");
    }
}
