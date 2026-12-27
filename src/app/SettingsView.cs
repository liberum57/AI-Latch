using System;
using System.Diagnostics;
using System.Drawing;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Win32;

// Settings: choices, an offline check of this computer, repair and removal.
sealed partial class MainWindow {
    Toggle startup,remind;
    Watcher watcher; // preview only, otherwise it is a process of its own
    Pill repair,remove,update;
    Version latest;            // on the release page, once asked
    bool asking,unanswered;
    readonly Segment[] languages=new Segment[2],looks=new Segment[3];

    void Save(string name,object value) {
        try { Registry.SetValue(Choice,name,value); }
        catch(Exception) { outcome=T("选择未能保存。","Could not save your choice."); }
    }
    void InitSettings() {
        startup=Add(new Toggle { AutoCheck=false });
        startup.Click+=(s,e)=>ToggleStartup();
        remind=Add(new Toggle { AutoCheck=false });
        remind.Click+=(s,e)=>ToggleReminder();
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
        update.Click+=(s,e)=>CheckUpdate();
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
        bool here=page==2;
        float right=X+Wide-24;
        startup.Checked=state.Auto && Installed;
        startup.Enabled=!busy && Installed && !Newer && state.Configurable && state.Kind!=Kind.Starting;
        startup.AccessibleName=T("开机自动保护","Protect when Windows starts");
        Put(startup,here,right-41,95,44,28);
        remind.Checked=Preview?watcher!=null:Installed && Background.Enabled;
        // The installed 1.1 executable treats unknown switches as administrator commands.
        remind.Enabled=!busy && (Preview || Installed && !Newer && (state.Modern || remind.Checked));
        remind.AccessibleName=T("仅在保护异常时提醒","Alert me to protection issues");
        Put(remind,here,right-41,147,44,28);
        for(int i=0;i<2;i++) {
            languages[i].Checked=(i==0)==chinese;
            Put(languages[i],here,right-160+i*80,198,80,30);
        }
        string[] words={T("跟随系统","System"),T("浅色","Light"),T("深色","Dark")};
        for(int i=0;i<3;i++) {
            Set(looks[i],words[i]);
            looks[i].Checked=look==i;
            Put(looks[i],here,right-240+i*80,250,80,30);
        }
        Set(repair,T("修复","Repair"));
        repair.Enabled=remove.Enabled=!busy && Installed;
        Put(repair,here,right-104,576,104,34);
        Set(remove,T("卸载","Uninstall"));
        Put(remove,here,right-104,630,104,34);
        bool fresh=latest!=null && latest>new Version(Package.ToString(3));
        Set(update,asking?T("查询中…","Checking…"):fresh?T("去下载","Download"):T("检查更新","Check now"));
        update.Style=fresh?Style.Main:Style.Plain;
        update.Enabled=!asking;
        Put(update,here,right-104,522,104,34);
        update.Invalidate();
        startup.Invalidate(); remind.Invalidate(); repair.Invalidate(); remove.Invalidate();
        foreach(var c in languages) c.Invalidate();
        foreach(var c in looks) c.Invalidate();
    }
    void PaintSettings(Sketch s) {
        var t=Look.Now;
        float right=X+Wide-24;
        canvas.AccessibleName=T("设置","Settings");
        s.Text(T("通用","General"),X+6,64,15,t.Ink,true);
        s.Card(X,83,Wide,208);
        s.Text(T("开机自动保护","Protect when Windows starts"),X+24,99,14,t.Ink,false,0,420);
        s.Text(T("只影响下次开机，不改变当前状态","Applies from the next start. The current state stays."),X+24,119,12,t.Faint,false,0,480);
        s.Line(X+24,135,right,135);
        s.Text(remind.AccessibleName,X+24,151,14,t.Ink,false,0,420);
        s.Text(T("可选。启用后会有一个后台程序，仅在 AI 应用运行时提醒，不联网","Optional background helper. Alerts only while AI apps run. No network access."),X+24,171,12,t.Faint,false,0,560);
        s.Line(X+24,187,right,187);
        s.Text(T("语言","Language"),X+24,213,14,t.Ink);
        s.Line(X+24,239,right,239);
        s.Text(T("外观","Appearance"),X+24,265,14,t.Ink);

        s.Text(T("本机自检","Local check"),X+6,316,15,t.Ink,true);
        s.Text(T("不联网，自动更新","Offline, updates by itself"),X+Wide-6,316,12.5f,t.Faint,false,2,300);
        s.Card(X,335,Wide,136);
        bool idle=!Installed || state.Kind==Kind.Paused || state.Kind==Kind.Manual;
        Check(s,0,T("Windows 版本","Windows version"),Supported?T("符合要求","Supported"):
            T("需要 64 位 Windows 11 24H2 或更新版本","Requires 64-bit Windows 11 24H2 or later"),Supported?Mark.Good:Mark.Bad);
        Check(s,1,T("后台服务","Background service"),!Installed?T("未安装","Not installed"):state.Running?T("正在运行","Running"):
            T("未运行","Not running"),state.Running?Mark.Good:idle?Mark.Off:Mark.Bad);
        Check(s,2,T("Clash 虚拟网卡","Clash adapter"),adapterCount==1?T("已连接","Connected"):AdapterHint(),
            adapterCount==1?Mark.Good:adapterCount.HasValue?Mark.Warn:Mark.Off);
        Check(s,3,T("阻断规则","Block rules"),state.Active?state.Limited?T("保留原有规则，待复核","Previous rules kept, review pending"):
            state.FamilyError!=0?T("仅目录规则，身份规则未启用","Folder rules only. Package rules unavailable"):
            state.Families!=null?T("共 "+state.Filters+" 条，含 "+state.Families.Count+" 个应用身份",
                state.Filters+" rules, including "+state.Families.Count+" package families"):
            T("服务报告 "+state.Filters+" 条",state.Filters+" reported by service"):
            idle && state.Kind!=Kind.Manual?T("未启用","Not active"):T("无法确认","Unconfirmed"),
            state.Active?state.Limited || state.FamilyError!=0?Mark.Warn:Mark.Good:idle?Mark.Off:Mark.Bad);

        s.Text(T("版本与维护","Version and maintenance"),X+6,494,15,t.Ink,true);
        s.Card(X,512,Wide,162);
        string mine=Package.ToString(3);
        s.Text(T("版本 ","Version ")+mine,X+24,530,14,t.Ink);
        s.Text(asking?T("正在经 Clash 查询 GitHub","Asking GitHub through Clash"):
            unanswered?T("没能查到，请确认 Clash 已连接后重试","No answer. Make sure Clash is connected and try again"):
            latest==null?T("点击后才会联网，经 Clash 查询 GitHub 发布页","Goes online only after a click, to the GitHub release page"):
            latest>new Version(mine)?T("有新版本 "+latest+"，下载后打开即可更新",latest+" is available. Download and open it to update"):
            T("已是最新版本","This is the latest version"),X+24,550,12,t.Faint,false,0,500);
        s.Line(X+24,566,right,566);
        s.Text(T("修复保护","Repair protection"),X+24,584,14,t.Ink);
        s.Text(T("状态异常时使用，不需要联网。修复后保护会开启","For problems. Works offline and turns protection on"),X+24,604,12,t.Faint,false,0,500);
        s.Line(X+24,620,right,620);
        s.Text(T("卸载","Uninstall"),X+24,638,14,t.Ink);
        s.Text(T("卸载后 AI 应用不再受保护","AI apps are no longer protected afterwards")+
            (Newer?"   ·   "+T("已安装的是 ","Installed: ")+state.Version:""),X+24,658,12,t.Faint,false,0,500);
        s.Text(T("AI 风险检测会访问：OpenAI 或 Anthropic、Cloudflare、Akamai、IPinfo、ipip.net。只在点击后访问",
            "The risk check contacts OpenAI or Anthropic, Cloudflare, Akamai, IPinfo and ipip.net. Only after a click"),X+6,693,11.5f,t.Faint,false,0,Wide-10);
    }
    void Check(Sketch s,int row,string name,string value,Mark mark) {
        var t=Look.Now;
        float y=352+row*34,right=X+Wide-24;
        s.Text(name,X+24,y,14,t.Ink,false,0,240);
        s.Text(value,right-26,y,13.5f,mark==Mark.Bad?t.Red:mark==Mark.Warn?t.Orange:t.Muted,false,2,500);
        s.Badge(right-9,y,mark);
        if(row<3) s.Line(X+24,y+17,right,y+17);
    }
    async void CheckUpdate() {
        if(asking) return;
        if(latest!=null && latest>new Version(Package.ToString(3))) {
            try { using(Process.Start(Updates.Page)) { } } catch(Exception) { outcome=T("没能打开浏览器。","Could not open the browser."); Draw(); }
            return;
        }
        asking=true; unanswered=false; latest=null;
        Draw();
        Version found=null;
        using(var limit=new CancellationTokenSource(10000))
            try { found=await Task.Run(()=>Updates.Latest(limit.Token)); } catch(Exception) { }
        if(IsDisposed) return;
        asking=false; latest=found; unanswered=found==null;
        Draw();
    }
    void ToggleReminder() {
        try {
            if(!Preview) {
                Background.Set(!Background.Enabled);
                outcome="";
            } else if(watcher==null) {
                watcher=new Watcher(()=>state,OpenHome);
                outcome=T("预览期间仅在保护异常时提醒。","Preview alerts only for protection issues.");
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
