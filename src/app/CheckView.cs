using System;
using System.Collections.Generic;
using System.Drawing;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;
using Timer=System.Windows.Forms.Timer;

// AI risk check: what the sites see, compared with the settings of this computer.
// It runs only after a click, with or without protection. Green needs evidence, a difference is
// amber, only a clear problem is red, and what was not or cannot be verified stays grey.
sealed partial class MainWindow {
    Pill probe;
    Toggle reveal;
    LocalSettings local;
    // One result per application. Clash may send each service to a different node.
    readonly ExitLocation[] results=new ExitLocation[Target.All.Length];
    readonly bool[] failures=new bool[Target.All.Length];
    readonly Segment[] picks=new Segment[Target.All.Length];
    readonly DateTime[] taken=new DateTime[Target.All.Length];
    readonly bool[] outdated=new bool[Target.All.Length]; // the network changed since
    static readonly TimeSpan Fresh=TimeSpan.FromMinutes(10);
    CancellationTokenSource request;
    int target,asked,phase,network;
    bool expired; // as last drawn
    readonly Timer beat=new Timer { Interval=180 }; // the three dots, only while a check runs
    bool Running { get { return request!=null && asked==target; } }
    ExitLocation location { get { return results[target]; } }
    bool failed { get { return failures[target]; } }
    // Another node in Clash leaves no trace on this computer, so an answer only counts for a while.
    bool Expired { get {
        if(location==null || Running) return false;
        var age=DateTime.UtcNow-taken[target];
        return outdated[target] || age>Fresh || age<TimeSpan.Zero;
    } }
    void Outdate() { network++; for(int i=0;i<outdated.Length;i++) outdated[i]=true; }

    void InitChecks() {
        beat.Tick+=(s,e)=> {
            phase=(phase+1)%3;
            if(page==1 && Running && Motion.On) canvas.Invalidate(new Rectangle((int)((X+20)*Zoom),(int)((64-Caption)*Zoom),(int)(68*Zoom),(int)(68*Zoom)));
        };
        probe=Add(new Pill());
        probe.Click+=(s,e)=>Measure();
        for(int i=0;i<picks.Length;i++) {
            int index=i;
            picks[i]=Add(new Segment(i,picks.Length) { Text=Target.All[i].Name });
            picks[i].Click+=(s,e)=> { target=index; Draw(); };
        }
        reveal=Add(new Toggle());
        reveal.CheckedChanged+=(s,e)=>canvas.Invalidate();
    }
    void ReadLocal() { try { local=LocalSettings.Read(); } catch(Exception) { local=null; } }
    void ClearChecks() {
        if(request!=null) { request.Cancel(); request=null; beat.Stop(); }
        Array.Clear(results,0,results.Length);
        Array.Clear(failures,0,failures.Length);
        Array.Clear(outdated,0,outdated.Length);
        if(reveal!=null && !reveal.IsDisposed) reveal.Checked=false;
    }
    void Front() {
        if(WindowState==FormWindowState.Minimized) WindowState=FormWindowState.Normal;
        Show(); Activate();
    }
    // An alert opens the status page and starts nothing.
    internal void OpenHome() { Front(); ShowPage(0); }
    // The user chose to run a check in the reminder. That was the click.
    internal void OpenCheck(int index) {
        Front();
        if(request==null) target=index;
        ShowPage(1);
        Draw();
        Measure();
    }
    async void Measure() {
        if(request!=null || busy) return;
        adapterCount=ExitCheck.AdapterCount();
        if(adapterCount!=1) { ClearChecks(); Draw(); return; }
        int index=target;
        Invite.Done(); // no need to offer it any more
        results[index]=null; failures[index]=false;
        ReadLocal();
        int before=network;
        using(var source=new CancellationTokenSource(12000)) {
            request=source; asked=index;
            beat.Start();
            Draw();
            ExitLocation found=null;
            try {
                found=await Task.Run(()=>ExitCheck.Run(index,source.Token,part=>Later(()=> {
                    if(request==source) {
                        results[index]=part;
                        if(page==1 && target==index) canvas.Invalidate();
                    }
                })));
                if(source.IsCancellationRequested) found=null;
            } catch(Exception) {
                // Do not display remote content or raw network errors.
            }
            if(request!=source || IsDisposed) return;
            beat.Stop();
            request=null; results[index]=found; failures[index]=found==null;
            taken[index]=DateTime.UtcNow; outdated[index]=network!=before;
            Draw();
        }
    }

    // Four settings and whether each occurs in the territory of the exit. Null means not compared.
    sealed class Row { public string Name,Value; public bool? Fits; }
    // Asking Windows for all this is slow, so it happens once per result and not per painting.
    Row[] rows;
    object[] compared;
    Row[] Rows() {
        var now=new object[]{location==null?null:location.Country,local,chinese};
        if(rows==null || !Object.Equals(now[0],compared[0]) || !Object.Equals(now[1],compared[1]) || !Object.Equals(now[2],compared[2])) {
            rows=Compare(); compared=now;
        }
        return rows;
    }
    Row[] Compare() {
        string zh=chinese?"zh":"en";
        bool have=location!=null;
        var l=local??new LocalSettings();
        var rows=new[]{
            new Row { Name=T("时区","Time zone"),Value=Friendly.Zone(l.Zone,zh),Fits=have?location.ZoneFits(l.Zone):null },
            new Row { Name=T("显示语言","Language"),Value=Friendly.Locale(l.Language,zh),Fits=have?location.LanguageFits(l.Language):null },
            new Row { Name=T("国家或地区","Region"),Value=Friendly.Region(l.Region,zh),
                Fits=have && !String.IsNullOrEmpty(l.Region)?(bool?)String.Equals(l.Region,location.Country,StringComparison.OrdinalIgnoreCase):null },
            new Row { Name=T("区域格式","Format"),Value=Friendly.Locale(l.Format,zh),Fits=have?location.FormatFits(l.Format):null }
        };
        foreach(var r in rows) if(String.IsNullOrEmpty(r.Value)) r.Value=T("未知","Unknown");
        return rows;
    }
    void LayoutChecks() {
        bool here=page==1;
        expired=Expired;
        for(int i=0;i<picks.Length;i++) {
            picks[i].Checked=target==i;
            Put(picks[i],here,X+i*120,162,120,32);
            picks[i].Invalidate();
        }
        Set(probe,request!=null?T("检测中…","Checking…"):location!=null || failed?T("重新检测","Check again"):T("开始检测","Run check"));
        probe.Style=location!=null && !Running && !expired?Style.Plain:Style.Main;
        probe.Enabled=!busy && request==null;
        Put(probe,here,X+Wide-142,80,118,36);
        reveal.AccessibleName=T("显示 IP","Show IP");
        reveal.Enabled=location!=null;
        Put(reveal,here,X+Wide-48,164,44,28);
        probe.Invalidate(); reveal.Invalidate();
    }
    void PaintChecks(Sketch s) {
        var t=Look.Now;
        string zh=chinese?"zh":"en";
        bool have=location!=null,checking=Running;
        var rows=Rows();
        var now=Target.All[target];
        string region=have?Friendly.Region(location.Country,zh):"",time=taken[target].ToLocalTime().ToString("HH:mm");

        string title,about;
        Color tone=Look.Blue;
        var mark=Mark.Warn;
        if(checking) {
            title=T("正在检测…","Checking…"); about=T("经 Clash 虚拟网卡访问，不会更改电脑设置。","Through the Clash adapter. No settings will change."); mark=Mark.Off;
        } else if(have) {
            var odd=new List<string>();
            bool gaps=!location.Refused.HasValue || location.Status=="" || location.UdpCountry=="" ||
                location.DnsCountry=="" || location.Home=="" || location.General=="" || location.GeneralCountry=="";
            foreach(var r in rows) { if(r.Fits==false) odd.Add(r.Name); gaps|=!r.Fits.HasValue; }
            bool trouble=location.Status!="" && location.Status!="none",udpOff=location.UdpOff,dnsOff=location.DnsOff;
            int count=(location.SameExit?1:0)+(udpOff?1:0)+(dnsOff?1:0)+odd.Count+(trouble?1:0);
            about=T(now.Name+" 看到的出口在"+region+"，",now.Name+" sees an exit in "+region+". ");
            if(expired) {
                tone=Look.Gray; mark=Mark.Off;
                title=T("结果可能已过期","This result may be out of date");
                about=T("检测于 "+time+"。切换节点或网络后，请重新检测。","Checked at "+time+". Check again after changing the node or network.");
            } else if(location.Country=="CN") {
                tone=Look.Red; mark=Mark.Bad;
                title=T("出口在中国大陆","The exit is in mainland China");
                about+=T("可能正在直连。\n请先停用，检查 Clash 的模式和分流规则。","This may be a direct connection.\nStop using it and check the mode and rules in Clash.");
            } else if(location.Refused==true) {
                tone=Look.Red; mark=Mark.Bad;
                title=T("官方接口拒绝了这个地区","The service refuses this region");
                about+=T("请换一个节点再检测。","Use another node and check again.");
            } else if(count>0) {
                tone=Look.Amber;
                title=T("有 "+count+" 项需要留意",count==1?"1 item to review":count+" items to review");
                about+=location.SameExit?T("与访问国内网站的出口相同。\n可能是 Clash 全局模式，也可能是直连，请确认。","Sites in China see the same one.\nEither Clash uses one node for all sites, or this is direct."):
                    udpOff || dnsOff?T((udpOff && dnsOff?"UDP 和 DNS":udpOff?"UDP":"DNS")+"走了其他地区。",(udpOff && dnsOff?"UDP and DNS use":udpOff?"UDP uses":"DNS uses")+" another region."):
                    odd.Count>0?T(String.Join("、",odd)+"与出口地区不同。",String.Join(", ",odd)+(odd.Count==1?" differs.":" differ.")):
                    T("官方服务目前有异常。","The service reports problems right now.");
            } else if(gaps) {
                tone=Look.Gray; mark=Mark.Off;
                title=T("部分项目未能验证","Some items could not be verified");
                about+=T("已查到的项目没有发现差异。","No differences in the others.");
            } else {
                tone=Look.Green; mark=Mark.Good;
                title=T("未发现明显异常","No obvious issues");
                about+=location.General!=location.Address || location.Udp!=location.Address || location.DnsCountry!=location.Country?
                    T("部分请求的出口不同，请对照下方结果。","Some requests used different exits. See the details below."):
                    T("仅代表本次检测。","This applies to this check only.");
            }
        } else if(adapterCount!=1) {
            tone=Look.Amber;
            title=adapterCount==0?T("请先打开 Clash","Open Clash first"):T("请确认虚拟网卡","Check the adapter");
            about=AdapterHint(true);
        } else if(failed) {
            tone=Look.Gray; mark=Mark.Off;
            title=T("没能完成检测","Check not completed");
            about=T("没能从 "+now.Site+" 得到结果。请确认 Clash 节点可用，而且没有切到 Direct（直连）模式。",now.Site+" gave no result. Make sure the Clash node works and Clash is not in Direct mode.");
        } else {
            title=T("检测 "+now.Name+" 的使用环境","Check the environment for "+now.Name); mark=Mark.None;
            about=T((target==0?"包括 Codex。":"")+"点击后才联网，结果不保存。\n"+now.Owner+"、Cloudflare、Akamai、IPinfo 会看到出口 IP，ipip.net 通常会看到本地 IP。",
                (target==0?"Covers Codex as well. ":"")+"Goes online only after a click, nothing is saved.\n"+now.Owner+", Cloudflare, Akamai and IPinfo see an exit IP, ipip.net usually your local one.");
        }
        s.Card(X,48,Wide,100);
        if(mark==Mark.None) {
            using(var disc=new SolidBrush(tone)) s.G.FillEllipse(disc,X+26,70,56,56);
            s.Glyph(0xE721,X+54,98.5f,25,Color.White);
        } else if(checking) {
            using(var disc=new SolidBrush(tone)) s.G.FillEllipse(disc,X+26,70,56,56);
            for(int i=-1;i<2;i++) using(var dot=new SolidBrush(Color.FromArgb(!Motion.On || i+1==phase?255:120,Color.White))) s.G.FillEllipse(dot,X+51+i*11,95,6,6);
        } else s.Badge(X+54,98,tone,mark,56);
        s.Text(title,X+104,79,22,t.Ink,true,0,Wide-264);
        s.Wrap(about,X+105,98,Wide-265,42,13.5f,t.Muted);
        canvas.AccessibleName=title+". "+about;
        s.Text(T("显示 IP","Show IP"),X+Wide-56,178,13,t.Muted,false,2,120);

        string none=have && !checking?T("未能验证","Not verified"):"—";
        bool show=reveal.Checked;

        // The three exits, large: sites in China, other sites, and the service itself.
        bool home=have && location.Home!="",other=have && location.General!="";
        Exit(s,0,T("中国出口 IP","Exit for China"),!home?none:ExitLocation.Display(location.Home,show),
            !home?"":chinese?location.HomePlace:location.HomePlace.StartsWith("中国")?"China":"");
        Exit(s,1,T("Cloudflare 出口 IP","Cloudflare exit IP"),!other?none:ExitLocation.Display(location.General,show),
            !other?"":Friendly.Region(location.GeneralCountry,zh)+(location.General==location.Address?T(" · 与 "+now.Name+" 相同"," · same as "+now.Name):T(" · 与 "+now.Name+" 不同"," · differs from "+now.Name)));
        Exit(s,2,T(now.Name+" 出口 IP",now.Name+" exit IP"),!have?none:ExitLocation.Display(location.Address,show),region);

        Panel(s,0,Upper,T(now.Name+" 出口信息",now.Name+" exit details"));
        Fact(s,0,Upper,0,T("地区","Region"),have?region:none,!have?Mark.None:location.Country=="CN"?Mark.Bad:Mark.None);
        Fact(s,0,Upper,1,T("城市（约）","City, roughly"),have && location.City!=""?location.City:none,Mark.None);
        Fact(s,0,Upper,2,"ASN",have && location.Asn!=""?location.Asn:none,Mark.None);
        Fact(s,0,Upper,3,T("运营商","Operator"),have && location.Network!=""?location.Network:none,Mark.None);

        // An answer without an account. It cannot tell whether an account works.
        Panel(s,1,Upper,T(now.Name+" 连接",now.Name+" connection"));
        Fact(s,1,Upper,0,now.Site,have?location.Delay+T(" 毫秒"," ms"):none,have?Mark.Good:Mark.None);
        Fact(s,1,Upper,1,now.Api,have && location.ApiDelay>0?location.ApiDelay+T(" 毫秒"," ms"):none,!have?Mark.None:location.ApiDelay>0?Mark.Good:Mark.Off);
        Fact(s,1,Upper,2,T("接口对地区","Region at the API"),!have || !location.Refused.HasValue?none:location.Refused.Value?T("拒绝","Refused"):T("没有拒绝","Not refused"),
            !have || location.Refused==false?Mark.None:!location.Refused.HasValue?Mark.Off:Mark.Bad);
        Fact(s,1,Upper,3,T("官方服务状态","Official status"),!have || location.Status==""?none:location.Status=="none"?T("正常","Operational"):
            location.Status=="maintenance"?T("维护中","Maintenance"):T("有异常","Reports problems"),
            !have?Mark.None:location.Status==""?Mark.Off:location.Status=="none"?Mark.Good:Mark.Warn);

        Panel(s,2,Upper,T("本机设置与出口地区","This computer and the exit"));
        for(int i=0;i<4;i++) {
            var r=rows[i];
            Fact(s,2,Upper,i,r.Name,r.Value,!have?Mark.None:!r.Fits.HasValue?Mark.Off:r.Fits.Value?Mark.Good:Mark.Warn);
        }

        // One lookup and one UDP question. The same region is no proof against a leak, so only
        // the very same address earns a green mark.
        bool udp=have && location.UdpCountry!="",dns=have && location.DnsCountry!="";
        Panel(s,0,Lower,T("DNS 出口（一次查询）","DNS exit, one lookup"));
        Fact(s,0,Lower,0,T("与出口地区","Exit region"),!dns?none:location.DnsCountry==location.Country?T("相同，仅供参考","Same, a hint only"):
            location.DnsOff?T("不同","Different"):T("公共 DNS，地区不同","Public DNS elsewhere"),!have || dns && !location.DnsOff?Mark.None:!dns?Mark.Off:Mark.Warn);
        Fact(s,0,Lower,1,T("DNS 服务器","DNS server"),have && location.Dns!=""?ExitLocation.Display(location.Dns,show):none,Mark.None);
        Fact(s,0,Lower,2,T("归属地","Location"),dns?Friendly.Region(location.DnsCountry,zh):none,Mark.None);
        Fact(s,0,Lower,3,T("服务商","Provider"),have && location.DnsNetwork!=""?location.DnsNetwork:none,Mark.None);
        Panel(s,1,Lower,T("UDP 出口（WebRTC 同类请求）","UDP exit, as WebRTC asks"));
        bool match=have && location.Udp!="" && location.Udp==location.Address;
        Fact(s,1,Lower,0,T("与出口 IP","Exit IP"),!have || location.Udp==""?none:match?T("相同","Same"):T("不同","Different"),
            !have?Mark.None:match?Mark.Good:location.UdpOff?Mark.Warn:location.Udp==""?Mark.Off:Mark.None);
        Fact(s,1,Lower,1,T("UDP 出口","UDP exit"),!have?none:location.Udp==""?T("没有回应","No answer"):ExitLocation.Display(location.Udp,show),Mark.None);
        Fact(s,1,Lower,2,T("归属地","Location"),udp?Friendly.Region(location.UdpCountry,zh):none,Mark.None);
        Fact(s,1,Lower,3,T("与出口地区","Exit region"),!udp?none:location.UdpOff?T("不同","Different"):T("相同","Same"),Mark.None);

        Panel(s,2,Lower,T("这次检测","This check"));
        bool done=have && !checking;
        Fact(s,2,Lower,0,T("检测时间","Checked at"),done?time:"—",Mark.None);
        Fact(s,2,Lower,1,T("结果","Result"),!done?"—":expired?T("可能已过期","May be out of date"):T("10 分钟内参考","For 10 minutes"),done && expired?Mark.Off:Mark.None);
        Fact(s,2,Lower,2,T("与国内出口","Exit for China"),!home?none:location.SameExit?T("相同，请确认","Same, please check"):T("不同","Different"),
            !have?Mark.None:!home?Mark.Off:location.SameExit?Mark.Warn:Mark.None);
        Fact(s,2,Lower,3,T("检测范围","Covers"),T("仅本次请求","This request only"),Mark.None);
        s.Text(T("由 AI Latch 代为访问，桌面软件的实际线路可能不同。切换节点后请重新检测。结果不代表账号安全，也不能证明没有泄露。",
            "Requested by AI Latch, apps may take another route. Check again after changing the node. No proof of account safety or against leaks."),
            X+6,Lower+66+4*Step,12,t.Faint,false,0,Wide-10);
    }
    const float Gap=14,Upper=314,Pad=18;
    float Step { get { return 33.75f+Spare/8; } } // two panels of four rows
    float Lower { get { return Upper+46+4*Step+Gap; } }
    float Third { get { return (Wide-2*Gap)/3; } }
    float Head(Sketch s,int column,float y,float height,string title) {
        float left=X+column*(Third+Gap);
        s.Card(left,y,Third,height);
        s.Text(title,left+Pad,y+22,12.5f,Look.Now.Muted,true,0,Third-2*Pad);
        return left+Pad;
    }
    void Exit(Sketch s,int column,string title,string value,string about) {
        float left=Head(s,column,208,92,title);
        if(Running && value=="—") value="…";
        s.Text(value,left,257,20,value=="—"?Look.Now.Faint:Look.Now.Ink,true,0,Third-2*Pad);
        s.Text(about,left,281,12.5f,Look.Now.Muted,false,0,Third-2*Pad);
    }
    void Panel(Sketch s,int column,float y,string title) { Head(s,column,y,46+4*Step,title); }
    void Fact(Sketch s,int column,float top,int row,string name,string value,Mark mark) {
        var t=Look.Now;
        if(Running && (value=="—" || value==T("未能验证","Not verified") || value==T("没有回应","No answer"))) { mark=Mark.None; value="…"; } // may still come
        if(expired && mark!=Mark.None) mark=Mark.Off; // true at that time, unknown now
        float left=X+column*(Third+Gap)+Pad,right=left+Third-2*Pad,y=top+39+Step/2+row*Step,used=s.Width(name,14)+10;
        s.Text(name,left,y,14,t.Ink,false,0,Third-2*Pad);
        if(mark!=Mark.None) { s.Badge(right-9,y,mark); right-=25; }
        float size=13.5f; // long names get a little smaller before they are cut
        while(size>11 && s.Width(value,size)>right-left-used) size-=.5f;
        s.Text(value,right,y,size,mark==Mark.Bad?t.Red:mark==Mark.Warn?t.Orange:value=="—"?t.Faint:t.Muted,false,2,right-left-used);
    }
}
