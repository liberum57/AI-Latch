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
            else if(state.Active) Pause();
            else if(Off) Enable();
            else Do("--repair");
        };
        retire.Click+=(s,e)=> {
            if(Ask(T("将移除旧版的防火墙规则、计划任务和程序，由新版继续保护。",
                     "Remove the previous edition with its firewall rules and scheduled tasks? The new edition keeps protecting.")))
                Do("--retire-previous");
        };
    }
    void LayoutHome() {
        bool pause=state.Active && !Newer;
        string action=Newer?T("更新到 ","Update to ")+Package.ToString(3):pause?T("暂停保护","Pause protection"):
            Off?Installed?T("开启保护","Turn on protection"):T("安装","Install"):
            state.Kind==Kind.Starting?"":T("修复","Repair");
        Set(primary,action);
        primary.Style=pause?Style.Plain:Style.Main;
        primary.Pause=pause;
        primary.Enabled=!busy && (Installed || Supported);
        Put(primary,page==0 && action!="",X+Wide-184,92,158,36);
        Set(retire,T("停用旧版","Retire the previous edition"));
        retire.Enabled=!busy;
        Put(retire,page==0 && legacy && state.Kind==Kind.Protected && !Uncertain && Exposed<0,X+Wide-190,340,190,26);
        primary.Invalidate();
    }
    void PaintHome(Sketch s) {
        var t=Look.Now;
        bool cut=state.Kind==Kind.Waiting,fault=state.Kind==Kind.Fault || state.Kind==Kind.Stopped,on=state.Kind==Kind.Protected;
        int exposed=Exposed;
        string title,about;
        Color light=Look.Gray,deep=Look.DeepGray;
        if(exposed>=0) {
            title=T("有应用未覆盖","An app is not covered"); light=Look.Red; deep=Look.DeepRed;
            about=T(Called(exposed)+" 的运行位置不在保护范围内，可能直接联网。\n请先退出应用，检查安装位置。",
                    Called(exposed)+" may connect directly. Close the app and check its installation folder.");
        } else if(Uncertain) {
            title=T("保护待确认","Protection unconfirmed"); light=Look.Amber; deep=Look.DeepAmber;
            about=state.Limited?T("暂时无法完整更新目录。已保留原有规则，新安装的应用可能尚未覆盖。",
                "Previous rules kept. Newly installed apps may not be covered until the next successful scan."):
                !scanComplete?T("正在核对运行中的应用和虚拟网卡…","Checking running apps and the adapter…"):
                running==null?T("暂时无法读取运行中的应用，将自动重试。","Cannot read running apps. Guard will retry."):
                on && adapterCount!=1?AdapterHint():
                state.FamilyError!=0?T("应用身份规则未能启用，目录保护仍在。更换安装位置后请核对应用列表。",
                    "Package rules unavailable. Folder rules remain active. Check the list after moving an app."):
                MissingGroup?T("部分应用缺少可确认的目录规则。请查看下方列表。","Some app rules could not be confirmed. Review the list below."):
                PackageOnly>=0 && System.Array.IndexOf(coverage,Cover.Unknown)<0?
                    T(Called(PackageOnly)+" 仅匹配身份规则，安装目录尚未确认。请先暂停使用，等待目录复核。",
                      Called(PackageOnly)+" matches only a package rule. Pause use until its folder is confirmed."):
                T("部分应用的运行位置无法核实，请先暂停使用这些应用。","Some app paths could not be verified. Pause use of those apps.");
        } else if(on) {
            title=Idle?T("保护已就绪","Protection ready"):T("保护中","Protected"); light=Look.Green; deep=Look.DeepGreen;
            about=Idle?T("当前未发现运行中的 AI 应用。关闭窗口后保护仍然有效。","No AI apps detected. Protection stays on when you close this window."):
                T("已核对运行中的应用。Clash 断开时，受保护应用将停止联网。","Running apps checked. Protected apps go offline if Clash stops.");
        } else if(cut) {
            title=T("直连已阻断","Direct access blocked"); light=Look.Amber; deep=Look.DeepAmber;
            about=AdapterHint();
        } else if(fault) {
            title=T("需要处理","Needs attention"); light=Look.Red; deep=Look.DeepRed;
            about=T("暂时无法确认保护是否有效，请先不要使用 AI 应用。\n点击修复即可重新检查，不需要联网。",
                    "Protection cannot be confirmed. Avoid AI apps until it is repaired. Repair works offline.");
        } else if(state.Kind==Kind.Starting) {
            title=T("请稍候","One moment"); about=T("正在等待后台服务确认。","Waiting for the background service.");
        } else if(!Installed) {
            title=T("尚未安装","Not installed");
            about=!Supported?T("需要 64 位 Windows 11 24H2 或更新版本。","Requires 64-bit Windows 11 24H2 or later."):
                T("安装一次即可，之后随 Windows 自动保护。","Install once and it protects whenever Windows starts.");
        } else {
            title=T("保护未开启","Protection is off");
            about=T("AI 应用现在可能直接联网。\n开启后，Clash 断开时它们会停网，不会改走直连。",
                    "AI apps may connect directly right now. Once on, they go offline when Clash stops.");
        }
        if(busy) {
            title=T("正在处理…","Working…");
            about=T("完成后将重新核对保护状态。","Guard will check the status again when finished.");
            light=Look.Gray; deep=Look.DeepGray;
        }
        s.Card(X,48,Wide,276);
        s.Shield(X+30,74,82,light,deep,!busy && on && exposed<0 && !Uncertain);
        s.Text(title,X+136,98,28,t.Ink,true,0,Wide-330);
        s.Wrap(about,X+137,121,Wide-335,62,14,t.Muted);
        canvas.AccessibleName=title+". "+about;
        s.Line(X+28,192,X+Wide-28,192);

        // The way out, as the rules see it. Grey means unknown or not controlled.
        bool clash=adapterCount==1;
        float y=242,a=X+Wide*.12f,b=X+Wide*.373f,c=X+Wide*.627f,d=X+Wide*.88f;
        Color line=busy || exposed>=0 || Uncertain?t.Line:on?Look.Green:cut?Look.Amber:t.Line;
        s.Link(a+38,b-34,y,line,false);
        s.Link(b+34,c-34,y,line,cut);
        s.Link(c+34,d-34,y,on?line:t.Line,false);
        s.Fill(a-25,y-25,50,50,13,t.Dark?t.Track:t.Pill);
        for(int i=0;i<4;i++) s.App(i,a-19+i%2*20.5f,y-19+i/2*20.5f,17.5f);
        s.Shield(b-21,y-21,42,state.Active?Look.Brand:Look.Gray,state.Active?Look.DeepBrand:Look.DeepGray,!busy && state.Active && !Uncertain && exposed<0);
        s.Clash(c-21,y-21,42,clash);
        s.Glyph(0xE774,d,y+.5f,34,cut?t.Faint:Look.Accented);
        s.Text(T("AI 应用","AI apps"),a,y+42,12.5f,t.Muted,false,1,160);
        s.Text(state.Active?"Guard":Off?T("Guard 未开启","Guard is off"):T("Guard 未确认","Guard unconfirmed"),b,y+42,12.5f,
            state.Active?t.Muted:t.Red,!state.Active,1,160);
        s.Text(clash?"Clash":!adapterCount.HasValue?T("网卡待确认","Adapter unknown"):adapterCount>1?T("多块虚拟网卡","Multiple adapters"):
            T("Clash 未连接","Clash not connected"),c,y+42,12.5f,clash?t.Muted:t.Orange,!clash,1,160);
        s.Text(T("互联网","Internet"),d,y+42,12.5f,t.Muted,false,1,140);

        s.Text(T("应用保护状态","App protection"),X+6,353,15,t.Ink,true,0,300);
        float tall=(330+Spare)/Names.Length,half=tall/2;
        s.Card(X,376,Wide,Names.Length*tall);
        for(int i=0;i<Names.Length;i++) {
            float top=376+i*tall;
            // Green needs a running program whose own file lies in a protected folder.
            var cover=coverage[i];
            bool ready=state.Active && state.Apps[i]>0;
            bool bad=state.Active && cover==Cover.Outside;
            bool unsure=state.Active && !bad && (cover==Cover.Unknown || cover==Cover.PackageOnly || state.Limited ||
                cover==Cover.Closed && !ready || on && adapterCount!=1);
            string word=busy?T("正在处理","Working"):!state.Active?Off?T("未保护","Not protected"):T("待确认","Unconfirmed"):bad?T("未覆盖","Not covered"):
                cover==Cover.PackageOnly?T("仅匹配身份规则","Package match only"):
                unsure?T("无法确认","Unconfirmed"):cover==Cover.Closed?T("规则已就绪","Rules ready"):
                cut?T("已阻断直连","Direct blocked"):T("已保护","Protected");
            var ink=busy?t.Muted:bad?t.Red:unsure || cut && cover==Cover.Inside?t.Orange:t.Muted;
            s.App(i,X+24,top+half-21,42);
            s.Text(i==0?T("ChatGPT 与 Codex","ChatGPT and Codex"):Names[i],X+84,top+half-10,15,t.Ink,true,0,330);
            s.Text(running==null?T("运行状态待确认","Activity unknown"):cover!=Cover.Closed?T("正在运行","Running"):T("未检测到运行","Not running"),
                X+84,top+half+12,12.5f,t.Faint,false,0,330);
            s.Text(word,X+Wide-24,top+half,13.5f,ink,false,2,200);
            s.Badge(X+Wide-41-s.Width(word,13.5f),top+half,busy?Mark.Off:bad?Mark.Bad:unsure?Mark.Warn:
                !state.Active || cover==Cover.Closed?Mark.Off:cut?Mark.Warn:Mark.Good);
            if(i<Names.Length-1) s.Line(X+84,top+tall,X+Wide-24,top+tall);
        }
    }
}
