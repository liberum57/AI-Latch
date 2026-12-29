using System.Drawing;

// Home: is it protected, where does the traffic go, and which applications are covered.
sealed partial class MainWindow {
    internal static readonly string[] Names={"ChatGPT","Claude","Gemini","Antigravity"};
    internal static string Called(int index) { return index==0?"ChatGPT / Codex":Names[index]; }
    Pill primary,retire;

    void InitHome() {
        primary=Add(new Pill());
        retire=Add(new Pill());
        primary.Click+=(s,e)=> {
            if(Newer) Upgrade();
            else if(state.RuleBlock && state.Held) {
                if(Ask(T("请先修正分流规则并切回 Rule（规则）模式。复核只能检查当前连接，不能保证下一次请求的出口。确认后允许所有受保护应用重试？",
                    "Fix the rule and return to Rule mode first. Only active connections can be checked. Allow all protected apps to retry?")))
                    Do("--recheck");
            }
            else if(Cut) GoTo(Destination.LocalCheck);
            else if(state.Active) Pause();
            else if(Off) Enable();
            else Do("--repair");
        };
        retire.Click+=(s,e)=> {
            if(Cut) { Pause(); return; }
            if(Ask(T("将移除旧版的防火墙规则、计划任务和程序，由新版继续保护。",
                     "Remove the previous edition with its firewall rules and scheduled tasks? The new edition keeps protecting.")))
                Do("--retire-previous");
        };
    }
    void LayoutHome() {
        bool held=state.Held && state.RuleBlock && !Newer;
        bool check=Cut && !Newer && !held;
        bool pause=state.Active && !Newer && !Cut;
        string action=Newer?T("更新到 ","Update to ")+Package.ToString(3):held?T("复核并重试","Recheck rules"):check?T("本机自检","Local check"):pause?T("暂停保护","Pause protection"):
            Off?Installed?T("开启保护","Turn on protection"):T("安装","Install"):
            state.Kind==Kind.Starting?"":T("修复","Repair");
        Set(primary,action);
        primary.Style=pause?Style.Plain:Style.Main;
        primary.Pause=pause;
        primary.Enabled=!busy && (Installed || Supported);
        Put(primary,page==0 && action!="",X+Wide-184,92,158,36);
        Set(retire,Cut?T("暂停保护","Pause protection"):T("停用旧版","Retire the previous edition"));
        retire.Enabled=!busy;
        Put(retire,page==0 && (held || check || legacy && !Cut && state.Kind==Kind.Protected && !Uncertain && Exposed<0),X+Wide-190,340,190,26);
        primary.Invalidate();
    }
    void PaintHome(Sketch s) {
        var t=Look.Now;
        bool cut=Cut,fault=state.Kind==Kind.Fault || state.Kind==Kind.Stopped,on=state.Kind==Kind.Protected && !cut;
        int exposed=Exposed,straight=Straight;
        string title,about;
        if(Checking) {
            title=T("正在检查…","Checking…");
            about=state.Active?T("正在核对运行中的应用和虚拟网卡。","Checking running apps and the adapter."):
                T("正在等待后台服务确认。","Waiting for the background service.");
        } else if(exposed>=0) {
            title=T("需要处理","Needs attention");
            about=T(Called(exposed)+" 的运行位置不在保护范围内，可能直接联网。\n请先退出应用，检查安装位置。",
                    Called(exposed)+" may connect directly. Close the app and check its installation folder.");
        } else if(state.Held) {
            title=T("AI 已断网","AI apps are offline");
            about=state.RuleBlock?T("发现 AI 分流直连，已阻断。修正规则并切回 Rule 模式后，选择复核并重试。",
                "Direct AI traffic was blocked. Fix the rule, return to Rule mode and choose Recheck rules."):
                state.Observed==false || state.Inspected==false?T("上次检测到直连，尚未核实新的出口。请保持代理开启，确认后自动恢复。","Direct traffic was blocked. Keep the proxy on while AI Latch verifies the new route."):
                T("Clash 正在直连，已阻断。切回代理节点后自动恢复。","Clash is direct. Switch back to a proxy node to reconnect.");
        } else if(straight>=0) {
            title=T("需要处理","Needs attention");
            about=AllDirect?T("Clash 正在直连，AI 应用会直接联网。\n请在 Clash 切回 Rule（规则）模式。",
                    "Clash uses no node, so AI apps connect directly. Switch Clash back to Rule mode."):
                T(Called(straight)+" 的连接被 Clash 规则直接发出。\n请先暂停使用，再检查 Clash 的分流规则。",
                    "A Clash rule sends "+Called(straight)+" out directly. Pause use and check the rules in Clash.");
        } else if(Uncertain) {
            title=T("需要处理","Needs attention");
            about=state.Limited?T("暂时无法完整更新目录。已保留原有规则，新安装的应用可能尚未覆盖。",
                "Previous rules kept. Newly installed apps may not be covered until the next successful scan."):
                running==null?T("暂时无法读取运行中的应用，将自动重试。","Cannot read running apps. AI Latch will retry."):
                on && adapterCount!=1?AdapterHint(true):
                state.Incomplete?T("运行程序扫描未完成或已达范围上限。请先核对应用位置。","App scan incomplete or limit reached. Check the app locations."):
                state.NotificationsMissing?T("系统变更通知暂不可用。服务正定期复核并重试订阅。","Change notifications unavailable. The service is checking periodically and retrying."):
                NoRoute?T("本机规则已就绪，暂时无法核实 Clash 的出口。请检查模式和分流规则。","Local rules are ready. Clash routing is unverified. Check the mode and rules."):
                state.FamilyProblem?T("应用身份规则未能启用，目录保护仍在。更换安装位置后请核对应用列表。",
                    "Package rules unavailable. Folder rules remain active. Check the list after moving an app."):
                state.Gap?T("部分应用缺少可确认的目录规则。请查看下方列表。","Some app rules could not be confirmed. Review the list below."):
                PackageOnly>=0 && System.Array.IndexOf(coverage,Cover.Unknown)<0?
                    T(Called(PackageOnly)+" 仅匹配身份规则，安装目录尚未确认。请先暂停使用，等待目录复核。",
                      Called(PackageOnly)+" matches only a package rule. Pause use until its folder is confirmed."):
                T("部分应用的运行位置无法核实，请先暂停使用这些应用。","Some app paths could not be verified. Pause use of those apps.");
        } else if(on && state.Basic) {
            title=T("基础保护中","Basic protection");
            about=T("Clash 断开时，AI 应用会停网。当前客户端没有提供查询通道，\n无法识别 Clash 自己的直连，请保持 Rule（规则）模式。",
                "AI apps go offline if Clash stops. This client offers no way to ask its core, so direct routes inside Clash go unnoticed. Stay in Rule mode.");
        } else if(on) {
            title=T("保护中","Protected");
            about=Idle?T("当前未发现运行中的 AI 应用。关闭窗口后保护仍然有效。","No AI apps detected. Protection stays on when you close this window."):
                T("已核对运行中的应用。Clash 断开时，受保护应用将停止联网。","Running apps checked. Protected apps go offline if Clash stops.");
        } else if(cut) {
            title=T("AI 已断网","AI apps are offline");
            about=AdapterHint(true)+T("\n虚拟网卡就绪后自动恢复连接，无需暂停保护。"," Connectivity resumes when the adapter is ready. Leave protection on.");
        } else if(fault) {
            title=T("需要处理","Needs attention");
            about=T("暂时无法确认保护是否有效，请先不要使用 AI 应用。\n点击修复即可重新检查，不需要联网。",
                    "Protection cannot be confirmed. Avoid AI apps until it is repaired. Repair works offline.");
        } else if(!Installed) {
            title=T("尚未安装","Not installed");
            about=!Supported?T("需要 64 位 Windows 10 22H2 或更新版本。","Requires 64-bit Windows 10 22H2 or later."):
                adapterCount==1?T("已找到 Clash 虚拟网卡，可以安装。\n安装一次即可，之后随 Windows 自动保护。",
                    "Clash adapter found, ready to install. Install once and it protects whenever Windows starts."):
                T("使用前请先打开 Clash 的 Tun Mode（虚拟网卡模式），否则 AI 应用会停网。\n安装一次即可，之后随 Windows 自动保护。",
                  "First turn on Tun Mode in Clash, or AI apps go offline. Install once and it protects whenever Windows starts.");
        } else {
            title=T("保护未开启","Protection is off");
            about=T("AI 应用现在可能直接联网。\n开启后，Clash 断开时它们会停网，不会改走直连。",
                    "AI apps may connect directly right now. Once on, they go offline when Clash stops.");
        }
        if(busy) {
            title=T("正在处理…","Working…");
            about=T("完成后将重新核对保护状态。","The status is checked again when finished.");
        }
        s.Card(X,48,Wide,276);
        s.Emblem(X+30,75,80,Tone);
        s.Text(title,X+136,98,28,t.Ink,true,0,Wide-330);
        s.Wrap(about,X+137,121,Wide-335,62,14,t.Muted);
        canvas.AccessibleName=title+". "+about;
        s.Line(X+28,192,X+Wide-28,192);

        // The way out, as the rules see it. Grey means unknown or not controlled.
        bool clash=adapterCount==1;
        float y=242,a=X+Wide*.12f,b=X+Wide*.373f,c=X+Wide*.627f,d=X+Wide*.88f;
        bool warned=(state.Held || straight>=0) && exposed<0;
        Color line=busy || Checking || exposed>=0 || Uncertain && !warned?t.Line:on?Look.Green:warned?Look.Red:cut?Look.Gray:t.Line;
        s.Link(a+38,b-34,y,line,false);
        s.Link(b+34,c-34,y,line,cut);
        s.Link(c+34,d-34,y,warned?Look.Red:on?line:t.Line,false);
        s.Fill(a-25,y-25,50,50,13,t.Dark?t.Track:t.Pill);
        for(int i=0;i<4;i++) s.App(i,a-19+i%2*20.5f,y-19+i/2*20.5f,17.5f);
        s.Emblem(b-20,y-20,40,Tone);
        s.Clash(c-21,y-21,42,clash);
        s.Glyph(0xE774,d,y+.5f,34,cut?t.Faint:Look.Accented);
        s.Text(T("AI 应用","AI apps"),a,y+42,12.5f,t.Muted,false,1,160);
        bool settled=state.Active || Checking || !Installed;
        s.Text(!Installed?T("AI Latch 未安装","Not installed"):settled?Product:Off?T("AI Latch 未开启","AI Latch is off"):T("AI Latch 需要处理","Check AI Latch"),b,y+42,12.5f,
            settled?t.Muted:t.Red,!settled,1,160);
        bool quiet=clash && !warned || !scanComplete;
        s.Text(warned && state.Held?T("已阻断直连","Direct blocked"):warned?T("Clash 正在直连","Clash is direct"):quiet?"Clash":!adapterCount.HasValue?T("网卡状态未知","Adapter unknown"):adapterCount>1?T("多块虚拟网卡","Multiple adapters"):
            T("Clash 未连接","Clash not connected"),c,y+42,12.5f,quiet || PlainOffline?t.Muted:t.Red,!quiet,1,160);
        s.Text(T("互联网","Internet"),d,y+42,12.5f,t.Muted,false,1,140);

        s.Text(T("应用保护状态","App protection"),X+6,353,15,t.Ink,true,0,300);
        float tall=(330+Spare)/Names.Length,half=tall/2;
        s.Card(X,376,Wide,Names.Length*tall);
        for(int i=0;i<Names.Length;i++) {
            float top=376+i*tall;
            // Green needs a running program whose own file lies in a protected folder.
            var cover=coverage[i];
            bool ready=state.Active && state.Apps[i]>0,closed=cover==Cover.Closed;
            bool direct=straight>=0 && !closed && Sent(i);
            bool wrong=!state.Active?!Off:cover==Cover.Outside || direct || cover==Cover.Unknown || cover==Cover.PackageOnly ||
                state.Limited || !closed && (state.Degraded || NoRoute) || closed && !ready || on && adapterCount!=1;
            string word=busy?T("正在处理","Working"):Checking?T("正在检查","Checking"):Off?T("未开启","Off"):
                wrong?T("需要处理","Needs attention"):closed?T("未运行","Not running"):cut?T("已断网","Offline"):T("保护中","Protected");
            // The line below the name says why.
            string why=Checking?"":running==null?T("暂时无法读取运行状态","Activity could not be read"):
                !state.Active?closed?T("未检测到运行","Not running"):T("正在运行","Running"):
                cover==Cover.Outside?T("不在受保护的文件夹里，请先退出","Not in a protected folder. Close it first"):
                direct?T("Clash 正在让它直连","Clash sends it out directly"):
                cover==Cover.PackageOnly?T("安装位置尚未确认，请先暂停使用","Its folder is not confirmed yet. Pause use"):
                cover==Cover.Unknown?T("程序位置无法核实，请先暂停使用","Its folder could not be verified. Pause use"):
                state.Limited?T("安装位置未能完整扫描","Folders were not fully scanned"):
                !closed && NoRoute?T("规则已就绪，出口未核实","Rules ready, routing unverified"):
                !closed && state.Degraded?T("保护状态待复核","Protection needs verification"):
                closed && !ready?T("没有可用的保护规则","No rules for this app"):
                on && adapterCount!=1?T("虚拟网卡状态未知","Adapter state unknown"):
                closed?T("规则已就绪，打开后自动保护","Rules ready for when it opens"):state.Basic?T("断网保护有效，无法识别 Clash 直连","Offline protection works. Clash direct routes go unnoticed"):T("正在运行","Running");
            bool calm=busy || Checking || Off || !wrong && (closed || PlainOffline);
            var ink=calm?t.Muted:wrong || cut?t.Red:t.Muted;
            s.App(i,X+24,top+half-21,42);
            s.Text(i==0?T("ChatGPT 与 Codex","ChatGPT and Codex"):Names[i],X+84,why==""?top+half:top+half-10,15,t.Ink,true,0,330);
            if(why!="") s.Text(why,X+84,top+half+12,12.5f,t.Faint,false,0,430);
            s.Text(word,X+Wide-24,top+half,13.5f,ink,false,2,200);
            s.Badge(X+Wide-41-s.Width(word,13.5f),top+half,calm?Mark.Off:wrong || cut?Mark.Bad:Mark.Good);
            if(i<Names.Length-1) s.Line(X+84,top+tall,X+Wide-24,top+tall);
        }
    }
}
