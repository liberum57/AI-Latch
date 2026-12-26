using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Globalization;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using System.Windows.Forms;

public class AppRow { public string App, Result; public int Paths, Matched, StableCandidates, Running, Unresolved, ServiceHints, FamilyMatched, Unpackaged, IdentityUnavailable; public bool ScanFailed, PathPlanReady; }
public class RouteInfo { public int[] Connections; public string State,Adapter; public int Via, Direct, Other, TunSamples; }
public class Snapshot { internal HashSet<string> Known; internal HashSet<string>[] Groups; public AppRow[] Apps; public string Firewall; public RouteInfo Route; }

class Preview : Form {
    bool zh = CultureInfo.CurrentUICulture.TwoLetterISOLanguageName == "zh";
    readonly Button refresh = new Button(), locale = new Button();
    readonly Label headline, sub, title, note, liveHeading, countHeading, pathHeading, updated, traffic, detail, adapter, foot;
    readonly Label[,] rows = new Label[4,4];
    readonly Color ink = Color.FromArgb(27,45,59), muted = Color.FromArgb(77,99,116);
    readonly Color teal = Color.FromArgb(0,103,97), red = Color.FromArgb(171,55,35);
    bool pending, sawDirect;
    DateTime routeTime;
    DateTime last;
    Snapshot data;
    string T(string cn,string en) { return zh ? cn : en; }

    Label Line(int x,int y,int w,int h,float size,Color c, bool bold) {
        var label = new Label { Bounds = new Rectangle(x,y,w,h), ForeColor=c, AutoEllipsis=true,
            Font = new Font("Microsoft YaHei UI",size,bold ? FontStyle.Bold : FontStyle.Regular,GraphicsUnit.Pixel),
            TextAlign = ContentAlignment.MiddleLeft, BackColor = Color.Transparent };
        Controls.Add(label);
        return label;
    }
    void ButtonStyle(Button b,int x,int y,int w,bool primary) {
        b.Bounds=new Rectangle(x,y,w,36);
        b.FlatStyle=FlatStyle.Flat;
        b.ForeColor=primary ? Color.White : teal;
        b.BackColor=primary ? teal : Color.White;
        b.FlatAppearance.BorderSize=primary?0:1;
        b.FlatAppearance.BorderColor=Color.FromArgb(198,212,220);
        b.Cursor=Cursors.Hand;
        Controls.Add(b);
    }
    Preview() {
        Text="AI-TUN-Guard";
        AutoScaleMode=AutoScaleMode.None;
        FormBorderStyle=FormBorderStyle.FixedSingle;
        MaximizeBox=false;
        StartPosition=FormStartPosition.CenterScreen;
        BackColor=Color.White;
        Font=new Font("Microsoft YaHei UI",14,GraphicsUnit.Pixel);
        ClientSize=new Size(604,613);
        title=Line(28,16,400,34,18,ink,true);
        ButtonStyle(locale,482,16,94,false);
        locale.Click+=delegate {zh=!zh; Render();};
        headline=Line(28,73,550,37,23,teal,true);
        sub=Line(28,111,550,34,14,muted,false);
        note=Line(28,151,164,28,13,muted,true);
        liveHeading=Line(185,151,95,28,13,muted,true);
        liveHeading.TextAlign=ContentAlignment.MiddleCenter;
        countHeading=Line(282,151,132,28,13,muted,true);
        countHeading.TextAlign=ContentAlignment.MiddleCenter;
        pathHeading=Line(420,151,156,28,13,muted,true);
        for (int i=0;i<4;i++) {
            int y=184+42*i;
            rows[i,0]=Line(28,y,157,40,15,ink,true);
            rows[i,3]=Line(185,y,95,40,14,muted,false);
            rows[i,3].TextAlign=ContentAlignment.MiddleCenter;
            rows[i,1]=Line(282,y,132,40,14,muted,false);
            rows[i,1].TextAlign=ContentAlignment.MiddleCenter;
            rows[i,2]=Line(420,y,156,40,14,teal,true);
        }
        traffic=Line(28,369,550,29,16,ink,true);
        detail=Line(28,400,550,51,14,muted,false);
        adapter=Line(28,448,550,32,14,muted,true);
        foot=Line(28,486,550,59,13,muted,false);
        updated=Line(28,558,376,36,13,muted,false);
        ButtonStyle(refresh,441,558,135,true);
        refresh.Click+=async delegate { await Reload(true); };
        AcceptButton=refresh;
        Render();
    }
    protected override void OnPaint(PaintEventArgs e) {
        base.OnPaint(e);
        foreach (int y in new[]{64,182,225,267,309,352,548}) e.Graphics.DrawLine(Pens.Gainsboro,28,y,576,y);
    }
    static Snapshot Scan() { return Inventory.Scan(); }
    async Task Reload(bool explicitCheck=false) {
        if(pending) return;
        pending=true;
        data=null;
        Render();
        try { data=await Task.Run((Func<Snapshot>)Scan); }
        catch(Exception) { data=null; }
        last=routeTime=DateTime.Now;
        sawDirect=GuardPlan.RecordDirect(sawDirect,data==null?null:data.Route,explicitCheck);
        pending=false;
        if(!IsDisposed) Render();
    }
    async Task CheckMode() {
        var current=data;
        if(current==null) return;
        string risk=await Task.Run((Func<string>)Mihomo.QuickRisk);
        if(IsDisposed || pending || current!=data || risk==null) return;
        var route=new RouteInfo{State=risk};
        current.Route=route;
        sawDirect=GuardPlan.RecordDirect(sawDirect,route,false);
        routeTime=DateTime.Now;
        Render();
    }
    async Task CheckRoute() {
        var current=data;
        if(current==null || current.Known==null) return;
        var route=await Task.Run(()=>Mihomo.Read(current.Known,current.Groups));
        if(IsDisposed || pending || current!=data) return;
        current.Route=route;
        routeTime=DateTime.Now;
        sawDirect=GuardPlan.RecordDirect(sawDirect,route,false);
        Render();
    }
    string RouteText(string state) {
        switch(state) {
            case "DIRECT_MODE":return T("内核处于直连模式，请暂停使用 AI。","Direct mode is active. Pause AI use.");
            case "DIRECT_GROUP":return T("PROXY 已选直连，请检查节点。","PROXY currently selects DIRECT. Check the selected node.");
            case "OPTION":return T("PROXY 列表含直连选项，需复核。","PROXY includes a direct option. Review the group.");
            case "NO_NODE":return T("策略组正拒绝连接，请检查订阅。","The selected policy rejects traffic. Check the subscription.");
            case "NO_TUN":return T("TUN 未开启。此处无法确认是否已阻断。","TUN is off. Blocking has not been verified.");
            case "ROUTING":return T("自动路由或严格路由关闭，请检查。","Automatic or strict routing is off.");
            case "OTHER_MODE":return T("当前不是规则模式，需要单独核验。","Not in Rule mode. Review the active policy separately.");
            case "OTHER_CHAIN":return T("发现无法确认的连接路径。","Some connection paths could not be classified.");
            case "IDLE":return T("暂无可归属到已知程序路径的连接。","No connections attributed to known application paths.");
            case "OBSERVED_DIRECT":return T("发现 DIRECT 连接。请核对目标是否为局域网或公网。","DIRECT detected. Check whether the destination is local or public.");
            case "OBSERVED_PROXY":return "";
            default:return T("无法核验内核或连接，请检查 Clash Verge。","Core or connections unavailable. Check Clash Verge.");
        }
    }
    void Render() {
        title.Text=T("AI-TUN-Guard    /    只读预览","AI-TUN-Guard    /    Read-only preview");
        locale.Text=T("English","中文");
        refresh.Text=pending?T("检查中…","Checking…"):T("重新检查","Refresh");
        refresh.Enabled=!pending;
        updated.Text=last==default(DateTime)?"":T("进程与路径  ","Local scan  ")+last.ToString("yyyy-MM-dd HH:mm:ss");
        note.Text=T("应用","Application");
        countHeading.Text=T("匹配 / 发现","Matched / Found");
        pathHeading.Text=T("路径检查","Path check");
        liveHeading.Text=T("进程 / 连接","Procs / Flows");
        int all=0, hits=0, uncertain=0, hints=0, families=0, unpackaged=0, unavailable=0;
        bool scanFailed=false;
        bool partial=false;
        for(int i=0;i<4;i++) {
            var a=data==null?null:data.Apps[i];
            rows[i,0].Text=a==null?new[]{"Codex / ChatGPT","Claude","Gemini","Antigravity"}[i]:a.App;
            rows[i,1].Text=a==null?"—":a.Matched+" / "+a.Paths;
            rows[i,3].Text=a==null || a.ScanFailed?"—":a.Running.ToString();
            if(a!=null) {
                uncertain+=a.Unresolved;
                hints+=a.ServiceHints;
                families+=a.FamilyMatched;
                unpackaged+=a.Unpackaged;
                unavailable+=a.IdentityUnavailable;
                scanFailed|=a.ScanFailed;
                if(a.Unresolved>0 && !a.ScanFailed) rows[i,3].Text+=" + ?";
            }
            var flows=data==null || data.Route==null?null:data.Route.Connections;
            rows[i,3].Text+=" / "+(flows==null || flows.Length<=i?"—":flows[i].ToString());
            rows[i,3].ForeColor=a!=null && (a.Unresolved>0 || a.ScanFailed)?red:muted;
            var s=a==null?"":a.Result;
            bool incompatible=a!=null && s=="MATCH" && !a.PathPlanReady;
            partial|=incompatible;
            rows[i,2].Text=incompatible?T("不支持的路径","Unsupported path"):s=="MATCH"?T("路径已匹配","Matched"):s=="NOT FOUND"?T("未发现","Not found"):
                s=="CHECK"?T("存在缺口","Check paths"):s=="UNKNOWN"?T("无法确认","Unknown"):"—";
            rows[i,2].ForeColor=s=="MATCH" && !incompatible?teal:s=="NOT FOUND"?muted:red;
            if(a!=null){all+=a.Paths;hits+=a.Matched;partial|=s=="UNKNOWN";}
        }
        var r=data==null?null:data.Route;
        bool trouble=data==null||uncertain>0||scanFailed||partial||all==0||hits!=all||data.Firewall!="ON";
        headline.ForeColor=pending?ink:trouble?red:teal;
        headline.Text=data==null?(pending?T("正在读取本机状态…","Reading local state…"):T("无法完成检查","Check unavailable")):
            scanFailed?T("进程检查未完成","Process scan incomplete"):
            uncertain>0?T("有待核实的同名进程","Review unverified process names"):
            partial?T("程序路径未能完整核验","Incomplete inventory"):data.Firewall!="ON"?T("请核验防火墙状态","Check firewall status"):
            T("活动阻断规则匹配  ","Active rule matches   ")+hits+" / "+all;
        sub.Text=data==null?T("仅检查本机，不会更改防护。","Local checks only. No changes to protection."):
            trouble?T("保持代理开启，使用 Verify-Guard 完整核验。","Keep TUN enabled and run Verify-Guard for a full check."):
            T("当前已知程序路径匹配。此结果不代表完整的防泄漏测试。","Known paths matched. This is not a full leak test.");
        if(!trouble && families+unpackaged+unavailable+hints>0) {
            sub.Text=T("包身份匹配 ","Package matches ")+families+T("   无包身份 ","   Unpackaged ")+unpackaged;
            if(unavailable>0) sub.Text+=T("   身份未核实 ","   Unknown ")+unavailable;
            if(hints>0) sub.Text+=T("   仅服务配置匹配 ","   Service config only ")+hints;
        }
        if(uncertain>0)
            sub.Text=uncertain+T(" 个候选进程身份无法确认，请检查版本或安装位置。",
                " processes need identity checks. Check the installation.");
        traffic.Text=T("代理路径","Route")+(routeTime==default(DateTime)?"":"  "+routeTime.ToString("HH:mm:ss"));
        if(r!=null && r.Adapter!=null && r.State!="UNKNOWN") traffic.Text+="     PROXY "+r.Via+"    DIRECT "+r.Direct+"    "+T("其他 ","Other ")+r.Other;
        detail.Text=r==null?"":RouteText(r.State);
        if(r!=null && r.State=="OBSERVED_PROXY")
            detail.Text=T("已识别的 AI 连接中，经 TUN 接入的有 ","AI connections using TUN   ")+
                r.TunSamples+" / "+(r.Via+r.Other+r.Direct)+
                T("。尚未验证专用入口或最终出口。","  ·  Dedicated ingress and public exit unverified.");
        bool alert=r!=null && GuardPlan.UnsafeRoute(r);
        detail.ForeColor=alert?red:muted;
        string nic=r==null ? null : r.Adapter;
        adapter.Text=r==null ? "" : nic=="CONSISTENT"?T("TUN 名称和地址与当前网卡一致","TUN name and address match an active adapter"):
            nic=="CONFLICT"?T("其他网卡占用了 Guard 候选地址，请复核。","Another adapter uses a Guard candidate address. Review it."):
            nic=="MISSING"?T("未发现与内核信息匹配的活动网卡。","No active interface matches the core settings."):
            nic=="OUTSIDE"?T("TUN 地址超出默认范围，请复核。","TUN address outside the default ranges."):
            T("未确认 TUN 网卡","TUN adapter not verified");
        adapter.ForeColor=nic=="CONSISTENT"?muted:red;
        if(sawDirect && !alert && r!=null) {
            headline.ForeColor=red;
            headline.Text=T("本次曾检测到直连","Direct mode or traffic seen earlier");
            sub.Text=T("确认节点并有代理连接后，请点击重新检查。","Verify the node and refresh with active proxy traffic.");
        }
        if(alert) {
            headline.ForeColor=red;
            headline.Text=T("代理路径需要核验","Check the proxy route");
            sub.Text=T("建议暂停敏感操作，确认代理和阻断规则后再继续。","Pause sensitive work until the proxy and rules are verified.");
        }
        foot.Text=T("约每 2 秒检查模式，每 16 秒复查代理路径。仅提示风险，不会阻断直连。关闭窗口不影响现有保护。",
            "Mode checks ~2s, route samples ~16s. Alerts only. Closing this window leaves existing protection running.");
    }
    [STAThread]
    static int Main(string[] args) {
        Application.EnableVisualStyles();
        Application.SetCompatibleTextRenderingDefault(false);
        using(var f=new Preview()) {
            if(args.Length==1 && args[0]=="--smoke") {
                using(var observer=new Observe()) { observer.Rebind(); }
                try {
                    f.data=Scan();
                    f.last=DateTime.Now;
                    f.Render();
                    Console.WriteLine(new JavaScriptSerializer().Serialize(f.data));
                    return 0;
                } catch(Exception e) { Console.Error.WriteLine(e.GetType().Name);return 1; }
            }
            using(var observer=new Observe())
            using(var timer=new Timer {Interval=2000}) {
                long seen=0;
                var sinceRoute=Stopwatch.StartNew();
                bool reading=false;
                bool first=false;
                DateTime recheck=DateTime.MaxValue;
                f.Shown+=async delegate {timer.Start();await f.Reload();};
                timer.Tick+=async delegate {
                    if(f.pending || f.IsDisposed || reading) return;
                    long stamp=observer.LastChange;
                    if(stamp!=seen) {
                        seen=stamp;
                        first=true;
                        recheck=DateTime.UtcNow.AddSeconds(55);
                    }
                    if(first && (Stopwatch.GetTimestamp()-stamp)/Stopwatch.Frequency>=4) {
                        first=false;
                        observer.Rebind();
                        await f.Reload();
                    } else if(DateTime.UtcNow>=recheck) {
                        recheck=DateTime.MaxValue;
                        await f.Reload();
                    } else if(sinceRoute.ElapsedMilliseconds>=15000) {
                        reading=true;
                        try { await f.CheckRoute(); }
                        finally { reading=false; sinceRoute.Restart(); }
                    } else {
                        reading=true;
                        try { await f.CheckMode(); }
                        finally { reading=false; }
                    }
                };
                Application.Run(f);
            }
        }
        return 0;
    }
}
