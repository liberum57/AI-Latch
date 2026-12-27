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
        if(request!=null || busy || state.Direct || Straight>=0) return;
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
        probe.Enabled=!busy && request==null && !state.Direct && Straight<0;
        Put(probe,here,X+Wide-142,80,118,36);
        reveal.AccessibleName=T("显示 IP","Show IP");
        reveal.Enabled=location!=null;
        Put(reveal,here,X+Wide-48,164,44,28);
        probe.Invalidate(); reveal.Invalidate();
    }
    // Where it is, and by its colour whether that is where the service sees this computer.
    Mark Place(string country) {
        return location==null?Mark.None:country==""?Mark.Off:country==location.Country?Mark.Good:country=="CN"?Mark.Bad:Mark.Warn;
    }
    void PaintChecks(Sketch s) {
        var t=Look.Now;
        string zh=chinese?"zh":"en";
        bool have=location!=null,checking=Running;
        var rows=Rows();
        var now=Target.All[target];
        string region=have?Friendly.Region(location.Country,zh):"",time=taken[target].ToLocalTime().ToString("HH:mm");
        // UDP past the proxy: it leaves from the address that sites in China see.
        var udpMark=have && location.UdpDirect?Mark.Bad:Place(have?location.UdpCountry:"");
        var dnsMark=Place(have?location.DnsCountry:"");

        string title,about;
        Color tone=Look.Blue;
        var mark=Mark.Warn;
        if(state.Direct || Straight>=0) {
            tone=Look.Red; mark=Mark.Bad;
            title=state.Held?T("已阻断直连","Direct traffic blocked"):T("检测到直连","Direct route detected");
            about=T("检测已停用。请先在保护页确认状态，恢复代理后再检测。","Check Protection first. Run another check after restoring the proxy.");
        } else if(checking) {
            title=T("正在检测…","Checking…"); about=T("经 Clash 访问，不改任何设置。","Through Clash. No settings change."); mark=Mark.Off;
        } else if(have) {
            var odd=new List<string>();
            bool gaps=!location.Refused.HasValue || location.Status=="" || udpMark==Mark.Off || dnsMark==Mark.Off ||
                location.Home=="" || location.General=="";
            if(dnsMark==Mark.Warn) odd.Add("DNS");
            if(udpMark==Mark.Warn) odd.Add("UDP");
            var said=location.Known;
            if(said.Vpn==true) odd.Add("VPN");
            if(said.Proxy==true) odd.Add(T("代理","Proxy"));
            if(said.Tor==true) odd.Add("Tor");
            if(said.Crawler==true) odd.Add(T("机器人","Crawler"));
            if(said.Abuse==true) odd.Add(T("滥用记录","Abuse record"));
            gaps|=!said.Vpn.HasValue;
            foreach(var r in rows) { if(r.Fits==false) odd.Add(r.Name); gaps|=!r.Fits.HasValue; }
            if(location.Status!="" && location.Status!="none") odd.Add(T("官方服务状态","Official status"));
            about=T("出口在"+region+"，"+time+" 检测。","Exit in "+region+", checked at "+time+". ");
            if(expired) {
                tone=Look.Gray; mark=Mark.Off;
                title=T("结果可能已过期","This result may be out of date");
                about=T(time+" 检测。切换节点或网络后，请重新检测。","Checked at "+time+". Check again after changing the node or network.");
            } else if(location.Country=="CN") {
                tone=Look.Red; mark=Mark.Bad;
                title=T("出口在中国大陆","The exit is in mainland China");
                about=T("可能正在直连。请先停用，检查 Clash 的模式和分流规则。","This may be a direct connection. Stop using it and check the mode and rules in Clash.");
            } else if(location.Refused==true) {
                tone=Look.Red; mark=Mark.Bad;
                title=T("官方不支持这个地区","The service refuses this region");
                about+=T("请换一个节点再检测。","Use another node and check again.");
            } else if(dnsMark==Mark.Bad || udpMark==Mark.Bad) {
                tone=Look.Red; mark=Mark.Bad;
                string which=dnsMark!=Mark.Bad?"UDP":udpMark!=Mark.Bad?"DNS":T("DNS 和 UDP","DNS and UDP");
                title=T(which+" 可能没有走代理",which+" may bypass the proxy");
                about+=T("请检查 Clash 的 DNS 设置和分流规则。","Check the DNS settings and rules in Clash.");
            } else if(location.SameExit) {
                tone=Look.Amber;
                title=T("国内网站也走这个出口","Sites in China use the same exit");
                about+=T("可能开了全局模式，也可能是直连，请确认。","Clash is in Global mode, or this is direct. Please check.");
            } else if(odd.Count>0) {
                tone=Look.Amber;
                title=T("有 "+odd.Count+" 项需要留意",odd.Count==1?"1 item to review":odd.Count+" items to review");
                about+=T("请看："+String.Join("、",odd)+"。","See: "+String.Join(", ",odd)+".");
            } else if(gaps) {
                tone=Look.Gray; mark=Mark.Off;
                title=T("部分项目未能验证","Some items could not be verified");
                about+=T("其余都相符。","The others match.");
            } else {
                tone=Look.Green; mark=Mark.Good;
                title=T("未发现明显异常","No obvious issues");
            }
        } else if(adapterCount!=1) {
            tone=Look.Amber;
            title=adapterCount==0?T("请先打开 Clash","Open Clash first"):T("请确认虚拟网卡","Check the adapter");
            about=AdapterHint(true);
        } else if(failed) {
            tone=Look.Gray; mark=Mark.Off;
            title=T("没能完成检测","Check not completed");
            about=T("没能连上 "+now.Site+"。请确认 Clash 节点可用，而且没有切到 Direct（直连）模式。",now.Site+" gave no result. Make sure the Clash node works and Clash is not in Direct mode.");
        } else {
            title=T("检测 "+now.Name+" 的网络环境","Check the network for "+now.Name); mark=Mark.None;
            about=T("点击后才联网，结果不保存。","Goes online only after a click. Nothing is saved.");
        }
        s.Card(X,48,Wide,100);
        if(mark==Mark.None) {
            using(var disc=new SolidBrush(tone)) s.G.FillEllipse(disc,X+26,70,56,56);
            s.Glyph(0xE721,X+54,98.5f,25,Color.White);
        } else if(checking) {
            using(var disc=new SolidBrush(tone)) s.G.FillEllipse(disc,X+26,70,56,56);
            for(int i=-1;i<2;i++) using(var dot=new SolidBrush(Color.FromArgb(!Motion.On || i+1==phase?255:120,Color.White))) s.G.FillEllipse(dot,X+51+i*11,95,6,6);
        } else s.Badge(X+54,98,tone,mark,56);
        s.Text(title,X+104,83,22,t.Ink,true,0,Wide-264);
        s.Wrap(about,X+105,103,Wide-265,42,13.5f,t.Muted);
        canvas.AccessibleName=title+". "+about;
        s.Text(T("显示 IP","Show IP"),X+Wide-56,178,13,t.Muted,false,2,120);

        string none=have && !checking?T("未能验证","Not verified"):"—";
        bool show=reveal.Checked;
        Func<string,string> ip=value=>have && value!=""?ExitLocation.Display(value,show):none;
        Func<string,string> text=value=>have && value!=""?value:none;
        Func<string,string> land=code=>have && code!=""?Friendly.Region(code,zh):none;

        // The three exits, large: sites in China, other sites, and the service itself.
        Exit(s,0,T("中国出口 IP","Exit for China"),have?ip(location.Home):none,!have || location.Home==""?"":
            chinese?location.HomePlace:location.HomePlace.StartsWith("中国")?"China":"",have && location.SameExit?Mark.Warn:Mark.None);
        Exit(s,1,T("Cloudflare 出口 IP","Cloudflare exit IP"),have?ip(location.General):none,have && location.General!=""?Friendly.Region(location.GeneralCountry,zh):"",Mark.None);
        Exit(s,2,T(now.Name+" 出口 IP",now.Name+" exit IP"),have?ip(location.Address):none,region,Mark.None);

        var known=have?location.Known:new Repute();
        string kind=known.Type;
        Panel(s,0,Upper,5,T(now.Name+" 出口 IP 属性",now.Name+" exit IP"));
        Fact(s,0,Upper,0,T("地区","Region"),have?region:none,!have?Mark.None:location.Country=="CN" || location.Refused==true?Mark.Bad:Mark.None);
        Fact(s,0,Upper,1,T("城市（约）","City, roughly"),have?text(location.City):none,Mark.None);
        Fact(s,0,Upper,2,T("IP 属性","IP type"),kind=="Hosting"?T("机房 IP","Data center"):kind=="Residential"?T("住宅 IP","Residential"):kind=="Wireless"?T("移动网络","Mobile"):
            kind=="Business"?T("企业网络","Business"):have?text(kind):none,!have?Mark.None:kind==""?Mark.Off:kind=="Hosting"?Mark.Warn:kind=="Residential" || kind=="Wireless"?Mark.Good:Mark.None);
        Fact(s,0,Upper,3,"ASN",have?text(location.Asn):none,Mark.None);
        Fact(s,0,Upper,4,T("运营商","Operator"),have?text(location.Network):none,Mark.None);

        // The answer of one database. A clean entry is no proof, a node is often found late.
        Panel(s,1,Upper,5,T(now.Name+" 出口 IP 安全检测",now.Name+" exit IP records"));
        Action<int,string,bool?,string,string,Mark> record=(row,name,hit,yes,no,bad)=>
            Fact(s,1,Upper,row,name,hit.HasValue?hit.Value?yes:no:none,!have?Mark.None:!hit.HasValue?Mark.Off:hit.Value?bad:Mark.Good);
        string found=T("检测到","Detected"),clean=T("未检测到","Not detected");
        record(0,"VPN",known.Vpn,found,clean,Mark.Warn);
        record(1,T("代理（Proxy）","Proxy"),known.Proxy,found,clean,Mark.Warn);
        record(2,"Tor",known.Tor,found,clean,Mark.Bad);
        record(3,T("机器人（Crawler）","Crawler"),known.Crawler,T("是","Yes"),T("否","No"),Mark.Warn);
        record(4,T("滥用记录","Abuse record"),known.Abuse,T("有记录","On record"),T("无记录","None"),Mark.Bad);

        Panel(s,2,Upper,5,T("地区与本机设置","Region and this computer"));
        Fact(s,2,Upper,0,T(now.Name+" 支持地区",now.Name+" region"),!have?none:location.Refused==true?T("不支持","Refused"):location.Refused==false?T("正常","Supported"):none,
            !have?Mark.None:location.Refused==true?Mark.Bad:location.Refused==false?Mark.Good:Mark.Off);
        for(int i=0;i<4;i++) {
            var r=rows[i];
            Fact(s,2,Upper,i+1,r.Name,r.Value,!have?Mark.None:!r.Fits.HasValue?Mark.Off:r.Fits.Value?Mark.Good:Mark.Warn);
        }

        // An answer without an account. It cannot tell whether an account works.
        Panel(s,0,Lower,3,T(now.Name+" 连接",now.Name+" connection"));
        Fact(s,0,Lower,0,now.Site,have?location.Delay+T(" 毫秒"," ms"):none,have?Mark.Good:Mark.None);
        Fact(s,0,Lower,1,now.Api,have && location.ApiDelay>0?location.ApiDelay+T(" 毫秒"," ms"):none,!have?Mark.None:location.ApiDelay>0?Mark.Good:Mark.Off);
        Fact(s,0,Lower,2,T("官方服务状态","Official status"),!have || location.Status==""?none:location.Status=="none"?T("正常","Operational"):
            location.Status=="maintenance"?T("维护中","Maintenance"):T("有异常","Reports problems"),
            !have?Mark.None:location.Status==""?Mark.Off:location.Status=="none"?Mark.Good:Mark.Warn);

        // One lookup and one UDP question.
        Panel(s,1,Lower,3,"DNS");
        Fact(s,1,Lower,0,T("DNS 出口","DNS exit"),have?ip(location.Dns):none,Mark.None);
        Fact(s,1,Lower,1,T("归属地","Location"),have?land(location.DnsCountry):none,dnsMark);
        Fact(s,1,Lower,2,T("服务商","Provider"),have?text(location.DnsNetwork):none,Mark.None);
        Panel(s,2,Lower,3,T("UDP（WebRTC）","UDP (WebRTC)"));
        Fact(s,2,Lower,0,T("UDP 出口","UDP exit"),have && location.Udp=="" && !checking?T("没有回应","No answer"):have?ip(location.Udp):none,Mark.None);
        Fact(s,2,Lower,1,T("归属地","Location"),have?land(location.UdpCountry):none,udpMark);
        Fact(s,2,Lower,2,T("服务商","Provider"),have?text(location.UdpNetwork):none,Mark.None);
        s.Text(T("只代表本次检测，不代表账号安全。桌面应用的线路可能不同。","This check only, no proof of account safety. Apps may take another route."),
            X+6,Lower+61+3*Step,12,t.Faint,false,0,Wide-10);
    }
    const float Gap=14,Upper=314,Pad=18;
    float Step { get { return 34+Spare/8; } } // panels of five rows above panels of three
    float Lower { get { return Upper+44+5*Step+Gap; } }
    float Part { get { return (Wide-2*Gap)/3; } } // three panels side by side
    float Head(Sketch s,int column,float y,float height,string title) {
        float left=X+column*(Part+Gap);
        s.Card(left,y,Part,height);
        s.Text(title,left+Pad,y+22,12.5f,Look.Now.Muted,true,0,Part-2*Pad);
        return left+Pad;
    }
    void Exit(Sketch s,int column,string title,string value,string about,Mark mark) {
        float left=Head(s,column,208,92,title);
        if(Running && value=="—") value="…";
        if(expired && mark!=Mark.None) mark=Mark.Off;
        s.Text(value,left,257,20,value=="—"?Look.Now.Faint:Look.Now.Ink,true,0,Part-2*Pad);
        s.Text(about,left,281,12.5f,mark==Mark.Warn?Look.Now.Orange:Look.Now.Muted,false,0,Part-2*Pad);
        if(mark!=Mark.None) s.Badge(left+Part-2*Pad-9,257,mark);
    }
    void Panel(Sketch s,int column,float y,int count,string title) { Head(s,column,y,44+count*Step,title); }
    void Fact(Sketch s,int column,float top,int row,string name,string value,Mark mark) {
        var t=Look.Now;
        if(Running && (value=="—" || value==T("未能验证","Not verified") || value==T("没有回应","No answer"))) { mark=Mark.None; value="…"; } // may still come
        if(expired && mark!=Mark.None) mark=Mark.Off; // true at that time, unknown now
        float left=X+column*(Part+Gap)+Pad,right=left+Part-2*Pad,y=top+37+Step/2+row*Step,used=s.Width(name,14)+10;
        s.Text(name,left,y,14,t.Ink,false,0,Part-2*Pad);
        if(mark!=Mark.None) { s.Badge(right-9,y,mark); right-=25; }
        float size=13.5f; // long names get a little smaller before they are cut
        while(size>11 && s.Width(value,size)>right-left-used) size-=.5f;
        s.Text(value,right,y,size,mark==Mark.Bad?t.Red:mark==Mark.Warn?t.Orange:value=="—"?t.Faint:t.Muted,false,2,right-left-used);
    }
}
