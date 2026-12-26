using System;
using System.Drawing;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;

sealed partial class MainWindow {
    readonly Panel checkPage=new Panel();
    readonly Label[] checkNames=new Label[8],values=new Label[8],expected=new Label[8];
    readonly Panel[] cards=new Panel[3];
    readonly Label[] headings=new Label[3],addresses=new Label[3],badges=new Label[3];
    Button probe;
    CheckBox reveal;
    Label summary,network,hint;
    LocalSettings local;
    ExitLocation location;
    CancellationTokenSource request;
    bool riskPage,failed;
    bool? hasTunnel;
    readonly ToolTip tips=new ToolTip();

    void InitChecks() {
        page.Controls.Add(checkPage);
        for(int i=0;i<8;i++) {
            checkNames[i]=Say(12.5f,false,checkPage);
            values[i]=Say(12.5f,true,checkPage);
            expected[i]=Say(12.5f,false,checkPage);
            expected[i].TextAlign=ContentAlignment.MiddleRight;
        }
        string[] names={"TUN","ChatGPT","Claude"};
        for(int i=0;i<3;i++) {
            var panel=cards[i]=new Panel { BackColor=Look.Tint(Look.Blue,5) };
            checkPage.Controls.Add(panel);
            Place(panel,i*202,2,194,88);
            headings[i]=Say(12,false,panel);
            headings[i].Text=names[i];
            addresses[i]=Say(15,true,panel);
            addresses[i].ForeColor=Look.Ink;
            badges[i]=Say(12,false,panel);
            Place(headings[i],12,5,171,21);
            Place(addresses[i],12,26,171,29);
            Place(badges[i],12,55,171,26);
        }
        summary=Say(13,true,checkPage);
        summary.ForeColor=Look.Ink;
        network=Say(12.5f,false,checkPage);
        Place(network,0,94,598,24);
        probe=ActionButton();
        probe.Parent=checkPage;
        Place(probe,436,121,161,34);
        probe.Click+=(s,e)=>Measure();
        reveal=new CheckBox { AutoSize=false,Font=page.Font,ForeColor=Look.Muted };
        reveal.CheckedChanged+=(s,e)=>{ if(checks && location!=null && !IsDisposed) Draw(); };
        checkPage.Controls.Add(reveal);
        Place(reveal,320,122,116,32);
        hint=Say(12,false,checkPage);
    }
    void ShowPage(int index) {
        checks=index!=0; riskPage=index==2;
        ClearChecks();
        if(checks) ReadChecks();
        Draw();
    }
    void ReadChecks() {
        try { local=LocalSettings.Read(); } catch { local=null; }
        try { hasTunnel=ExitCheck.Adapter()!=null; } catch { hasTunnel=null; }
    }
    void ClearChecks() {
        if(request!=null) { request.Cancel(); request=null; }
        location=null; failed=false;
        if(reveal!=null && !reveal.IsDisposed) reveal.Checked=false;
        foreach(var box in addresses) if(box!=null && !box.IsDisposed) {
            Set(box,""); tips.SetToolTip(box,"");
        }
    }
    async void Measure() {
        if(request!=null || busy || state.Kind!=Kind.Protected) return;
        if(!Ask(T("通过 Clash 虚拟网卡访问 ipwho.is、chatgpt.com 和 claude.ai。这些网站会看到本次出口 IP。不会发送本机设置或账号信息，也不会保存结果。继续？",
            "Contact ipwho.is, chatgpt.com and claude.ai via the Clash adapter? They will see the exit IP. No Windows settings or account data are sent. Results are not saved."))) return;
        ClearChecks();
        ReadChecks();
        using(var source=new CancellationTokenSource(12000)) {
            request=source;
            Draw();
            try {
                var found=await Task.Run(()=>ExitCheck.Run(source.Token));
                if(request==source && !source.IsCancellationRequested) location=found;
            } catch(Exception) {
                // Do not display remote content or raw network errors.
            }
            if(request!=source || IsDisposed) return;
            request=null; failed=location==null;
            Reload();
        }
    }
    void Fit(Label label,string text) {
        if(label.Text==text) return;
        label.AutoEllipsis=true;
        tips.SetToolTip(label,text);
        Set(label,text);
    }
    void CheckLine(int i,string label,string value,string other,bool? match) {
        int y=riskPage?160+(i-4)*28:i*29;
        Place(checkNames[i],0,y,124,27);
        Place(values[i],126,y,210,27);
        Place(expected[i],337,y,261,27);
        Set(checkNames[i],label);
        Fit(values[i],String.IsNullOrEmpty(value)?T("未知","Unknown"):value);
        values[i].ForeColor=!match.HasValue?Look.Ink:match.Value?Look.Green:Look.Red;
        Fit(expected[i],other);
        expected[i].ForeColor=i>=4 && match.HasValue?values[i].ForeColor:Look.Muted;
    }
    void Compare(int i,string name,string value,string suggestion,bool? match) {
        if(String.IsNullOrEmpty(value) || String.IsNullOrEmpty(suggestion)) match=null;
        string other=!riskPage?"":!match.HasValue?T("未比较","Not compared"):
            match.Value?T("符合","Matches"):T("建议 ","Try ")+suggestion;
        CheckLine(i,name,value,other,match);
    }
    void DrawLocal() {
        bool installed=state.Kind!=Kind.Missing;
        CheckLine(0,T("系统兼容性","Windows"),Environment.Is64BitOperatingSystem?"Windows x64":"Windows x86",
            Supported?T("版本符合要求","Supported"):T("需要 11 24H2 或更高","Requires 11 24H2+"),Supported);
        CheckLine(1,T("后台服务","Service"),!installed?T("未安装","Not installed"):
            state.Running?T("正在运行","Running"):T("未运行","Not running"),
            !state.Configurable?"":state.Auto?T("开机自动启动","Automatic startup"):T("手动启动","Manual startup"),
            !installed || state.Kind==Kind.Paused || state.Kind==Kind.Manual?(bool?)null:state.Running);
        CheckLine(2,T("Clash 虚拟网卡","Clash adapter"),
            hasTunnel==true?T("已识别","Detected"):hasTunnel==false?T("不可用","Unavailable"):"",
            hasTunnel==false?T("请检查虚拟网卡模式","Check Tun Mode"):"Mihomo",hasTunnel);
        CheckLine(3,T("阻断规则","Block rules"),state.Active?T(state.Filters+" 条",state.Filters+" filters"):
            state.Kind==Kind.Paused?T("已移除","Removed"):T("无法核实","Unconfirmed"),
            T("来自服务报告","Service report"),state.Active?(bool?)true:state.Kind==Kind.Fault?(bool?)false:null);
        Place(hint,0,233,598,40);
        hint.ForeColor=Look.Muted;
        Set(hint,T("本机自检不联网。切换至 AI 风险检测，可手动查询出口并对照 Windows 设置。",
                   "Local checks are offline. Open AI risk check to compare Windows settings with the exit."));
    }
    void DrawRisk() {
        bool found=location!=null;
        string[] ips=found?new[]{location.Address,location.Chat,location.Claude}:new string[3];
        Set(headings[0],T("TUN 查询出口","TUN lookup"));
        Set(headings[1],T("ChatGPT 网站","ChatGPT web"));
        Set(headings[2],T("Claude 网站","Claude web"));
        string unknown=T("未验证","Unverified");
        for(int i=0;i<3;i++) {
            bool known=!String.IsNullOrEmpty(ips[i]);
            Fit(addresses[i],ExitLocation.Display(ips[i],reveal.Checked));
            bool same=known && ips[i]==ips[0];
            string text=!known?unknown:i==0?location.Country+"  ·  "+location.When.ToString("HH:mm:ss"):
                same?T("出口一致","Same IP"):T("出口不同","Different IP");
            Set(badges[i],text);
            var tone=!known || i==0?Look.Blue:same?Look.Green:Look.Red;
            badges[i].ForeColor=known?tone:Look.Muted;
            cards[i].BackColor=Look.Tint(tone,6);
        }
        string details="";
        if(found) {
            foreach(string field in new[]{location.City,location.Zone,location.Asn,location.Network,
                location.Type=="hosting"?T("托管网络","Hosting"):location.Type})
                if(field!="") details+=(details==""?"":"   ·   ")+field;
        }
        Fit(network,found?details:T("比较这三个网站看到的 IP。默认隐藏完整地址。","Compare the IPs seen by these sites. Full addresses are hidden by default."));
        Place(summary,0,121,317,34);
        Set(summary,found?T("本机设置与查询地区对照","Windows vs. lookup region"):T("Windows 设置","Windows settings"));
        Set(probe,request!=null?T("检测中…","Checking…"):found?T("重新检测","Check again"):T("开始检测","Run check"));
        probe.Enabled=!busy && request==null && state.Kind==Kind.Protected && hasTunnel==true;
        Set(reveal,T("显示 IP","Show IP")); reveal.Enabled=found;
        Place(hint,0,275,598,49);
        hint.ForeColor=failed?Look.Red:Look.Muted;
        Set(hint,failed?T("无法确认出口。请检查 Clash 或稍后重试。不会改走其他网卡检测。",
                        "Check Clash and try later. No other adapter will be tried."):
             request!=null?T("正在通过虚拟网卡检测，不会更改系统设置。","Checking through the virtual adapter. No settings will change."):
             !probe.Enabled?T("需要保护生效并启用 Clash 虚拟网卡才能检测。","Enable protection and the Clash adapter before testing."):
             found?T("颜色表示与 TUN 查询结果是否一致。网站出口可能与客户端不同。结果不代表账号风险或 IP 信誉。",
                     "Colors compare with the TUN lookup. Desktop apps may use other routes. This is not an account or IP reputation score."):
             T("点击开始检测并确认后才会联网。仅比较网站出口和区域设置，不检测账号，不更改设置。",
               "Only runs after confirmation. Compares website exits and regional settings. No account checks or system changes."));
    }
    int DrawChecks(int top) {
        Place(checkPage,24,top,598,riskPage?325:275);
        foreach(var c in cards) c.Visible=riskPage;
        summary.Visible=network.Visible=probe.Visible=reveal.Visible=riskPage;
        for(int i=0;i<4;i++) checkNames[i].Visible=values[i].Visible=expected[i].Visible=!riskPage;
        if(riskPage) DrawRisk(); else DrawLocal();
        string lang=local==null?"":local.Language,format=local==null?"":local.Format;
        string region=local==null?"":local.Region,zone=local==null?"":local.Zone;
        bool measured=location!=null;
        Compare(4,T("显示语言","Display language"),lang,measured?location.Locale:null,
            measured?location.LanguageFits(lang):null);
        Compare(5,T("国家或地区","Home region"),region,measured?location.Country:null,
            measured?(bool?)String.Equals(region,location.Country,StringComparison.OrdinalIgnoreCase):null);
        Compare(6,T("区域格式","Regional format"),format,measured?location.Locale:null,
            measured?location.FormatFits(format):null);
        Compare(7,T("系统时区","Time zone"),zone,measured?location.WindowsZone:null,
            measured && location.WindowsZone!=null?(bool?)String.Equals(zone,location.WindowsZone,StringComparison.OrdinalIgnoreCase):null);
        return top+(riskPage?325:275);
    }
}
