// Offline only. Simulated state, hidden window, no command, service or network calls.
using System;
using System.Collections.Generic;
using System.Drawing;
using System.Drawing.Imaging;
using System.IO;
using System.Reflection;
using System.ServiceProcess;
using System.Text;
using System.Windows.Forms;

static class AppTests {
    const string Data="{\"version\":\"1.1.0\",\"state\":\"protected\",\"filters\":534,\"repairs\":0,"+
        "\"apps\":[39,37,5,8],\"changed\":1700000000,\"problem\":\"\"}";
    const string Place="{\"ret\":\"ok\",\"data\":{\"ip\":\"192.0.2.37\",\"location\":[\"A\",\"B\",\"B\",\"\",\"C\"]}}";
    static void Check(bool ok,string what) { if(!ok) throw new InvalidOperationException(what); }
    static void Invalid(Action check) {
        try { check(); } catch(InvalidDataException) { return; }
        throw new InvalidOperationException("Unexpectedly accepted invalid input");
    }
    static State Sample(string state,int startup=2) {
        return State.Parse(state=="paused"?ServiceControllerStatus.Stopped:ServiceControllerStatus.Running,
            startup,Data.Replace("protected",state).Replace("534",state=="paused"?"0":state=="waiting"?"356":"534"));
    }
    static string Stamp(string low) { // as the service writes it
        ulong h=14695981039346656037UL;
        foreach(char c in low) h=unchecked((h^c)*1099511628211UL);
        return h.ToString("x16");
    }
    const string Folder=@"\device\harddiskvolume3\apps\claude\";
    static void Coverage() {
        var live=ServiceControllerStatus.Running;
        string start="{\"version\":\"1.2.0\",\"state\":\"protected\",\"filters\":12,\"repairs\":0,\"apps\":[0,1,0,1],"+
            "\"changed\":1700000000,\"problem\":\"\",\"persistent\":true,\"interval\":60,\"ranges\":\"";
        string data=start+Stamp(Folder)+Stamp(@"\device\harddiskvolume3\apps\antigravity")+"\"}";
        var state=State.Parse(live,2,data);
        Check(state.Kind==Kind.Protected && state.Ranges.Count==2,"report with ranges");
        const string family="Claude_pzs8sxrjxfjjc";
        string identity=data.Replace("\"filters\":12","\"filters\":30").Replace("\"interval\":60",
            "\"interval\":60,\"families\":[\"OpenAI.Codex_2p2nqsd0c76g0\",\"OpenAI.ChatGPT-Desktop_2p2nqsd0c76g0\",\""+family+"\"],\"familyError\":0");
        var both=State.Parse(live,2,identity);
        Check(both.Active && both.Families.Count==3 && both.Ranges.Count==2,"directory and package rules");
        Check(State.Parse(live,2,identity.Replace("protected","waiting").Replace("\"filters\":30","\"filters\":20")).Kind==Kind.Waiting,"package rules without tunnel");
        Check(State.Parse(live,2,identity.Replace("\"filters\":30","\"filters\":24")).Kind==Kind.Fault,"missing package rules");
        var fallback=State.Parse(live,2,data.Replace("\"interval\":60","\"interval\":60,\"families\":[],\"familyError\":5"));
        Check(fallback.Active && fallback.FamilyError==5 && !fallback.SameAs(state),"folder-only fallback is visible");
        const string moved=@"\device\harddiskvolume3\other\claude.exe";
        var copies=new HashSet<RunningFile>{new RunningFile(moved,family)};
        Check(Programs.Coverage(both,copies)==Cover.PackageOnly && Programs.Coverage(fallback,copies)==Cover.Outside,"moved package");
        copies.Add(new RunningFile(moved,family+"x"));
        Check(Programs.Coverage(both,copies)==Cover.Outside,"similar family and mixed copies");
        Check(state.Covers(Folder+@"app-2\claude.exe")==true,"inside a protected folder");
        Check(state.Covers(@"\device\harddiskvolume3\other\claude.exe")==false,"same name elsewhere");
        Check(state.Covers(@"\device\harddiskvolume3\apps\claude2\claude.exe")==false,"similar folder");
        Check(state.Covers(@"\device\harddiskvolume3\apps\antigravity ide\x.exe")==true,"name prefix");
        Check(state.Covers("")==null && Sample("protected").Covers(Folder+"claude.exe")==null,"cannot tell");
        Check(State.Parse(live,2,data,150).Kind==Kind.Protected,"recent confirmation");
        Check(State.Parse(live,2,data,200).Kind==Kind.Fault,"service without a sign of life");
        Check(State.Parse(live,2,data,-90).Kind==Kind.Fault,"future confirmation");
        Check(State.Parse(live,2,data,State.Age(30000,20)).Kind==Kind.Protected,"time asleep is not a missed confirmation");
        Check(State.Parse(live,2,data,State.Age(30000,200)).Kind==Kind.Fault,"but it has to confirm after waking up");
        Check(State.Age(90,5000)==90 && State.Age(90,-1)==90 && State.Age(-90,20)==-90,"sleep before the confirmation does not matter");
        Alerts();
        var legacy=State.Parse(live,2,data.Replace("[0,1,0,1]","[0,0,0,1],\"unassigned\":1,\"limited\":true"));
        Check(legacy.Active && legacy.Limited && legacy.Unassigned==1 && legacy.Covers(Folder+"tool.exe")==true,"unlabelled rules");
        Check(Programs.Problem(legacy,Cover.Inside)==Alert.Unconfirmed,"limited scan warns");
        Check(Programs.Problem(state,Cover.Inside)==Alert.None && Programs.Problem(state,Cover.Closed)==Alert.None,"normal use stays quiet");
        Check(Programs.Problem(state,Cover.Outside)==Alert.Outside && Programs.Problem(state,Cover.Unknown)==Alert.Unconfirmed,"path alerts");
        Check(Programs.Problem(Sample("paused"),Cover.Unknown)==Alert.Off,"paused alert");
        Check(Programs.Problem(Sample("waiting"),Cover.Inside)==Alert.Blocked,"blocked alert");
        Check(State.Parse(live,2,Data,9999).Kind==Kind.Protected,"version 1.1 does not confirm");
        Check(State.Parse(live,2,start+Stamp(Folder)+"\"}").Kind==Kind.Fault,"ranges do not add up");
        Check(!state.SameAs(State.Parse(live,2,data.Replace(Stamp(Folder),Stamp("x")))),"other folders are a change");
        // Not a real command, so that a mistake here could never reach the installed protection.
        Check(Setup.Preview && Setup.Run("--nothing")==3 && Setup.Elevate("--nothing")==3,"a preview refuses commands");
    }
    static void Alerts() {
        var incident=new Incident();
        var now=new DateTime(2030,1,1,0,0,0,DateTimeKind.Utc);
        Func<int,Alert,double,Incident.Step> look=(index,problem,seconds)=>incident.Next(index,problem,now.AddSeconds(seconds));
        const Incident.Step keep=Incident.Step.Keep,close=Incident.Step.Close,show=Incident.Step.Show;
        Check(look(1,Alert.Unconfirmed,0)==keep && look(-1,Alert.None,5)==keep,"a moment after waking up stays quiet");
        Check(look(1,Alert.Blocked,10)==keep && look(1,Alert.Blocked,15)==show && look(1,Alert.Blocked,20)==keep,"once per incident");
        Check(look(-1,Alert.None,25)==close,"recovery closes the reminder");
        Check(look(1,Alert.Blocked,30)==keep && look(1,Alert.Blocked,35)==close && look(1,Alert.Blocked,40)==close,"Clash off and on again");
        Check(look(1,Alert.Outside,45)==keep && look(1,Alert.Outside,50)==show,"a possible direct connection is never held back");
        Check(look(-1,Alert.None,55)==close && look(1,Alert.Outside,60)==keep && look(1,Alert.Outside,65)==show,"not even repeatedly");
        Check(look(1,Alert.Blocked,600)==keep && look(1,Alert.Blocked,610)==close && look(1,Alert.Blocked,616)==show,"a lasting problem is reported again");
    }
    static void Logic() {
        var live=ServiceControllerStatus.Running;
        var off=ServiceControllerStatus.Stopped;
        foreach(int mode in new[]{2,3}) {
            Check(Sample("protected",mode).Kind==Kind.Protected,"protected");
            Check(Sample("waiting",mode).Kind==Kind.Waiting,"waiting");
            Check(Sample("paused",mode).Kind==Kind.Paused,"paused");
            Check(Sample("paused",mode).Auto==(mode==2),"pause independent of startup");
            Check(Sample("protected",mode).SameAs(Sample("protected",mode)),"stable window");
            Check(!Sample("protected",mode).SameAs(Sample("protected",5-mode)),"startup button refresh");
            Check(!State.Parse(off,mode,Data).Active,"stale report");
            Check(State.Parse(live,mode,"{").Kind==Kind.Fault,"broken report");
            Check(State.Parse(live,mode,Data.Replace("534","533")).Kind==Kind.Fault,"missing rule");
            Check(State.Parse(live,mode,Data.Replace("protected","paused")).Kind==Kind.Fault,"stale pause");
        }
        Coverage();
        var found=ExitLocation.At("192.0.2.37","SG");
        Check(found.Locale=="en-SG" && found.ZoneFits("Singapore Standard Time")==true && found.ZoneFits("Pacific Standard Time")==false,"Windows ICU");
        Check(ExitLocation.At("192.0.2.37","US").ZoneFits("Pacific Standard Time")==true && found.ZoneFits("")==null,"several time zones");
        Check(found.LanguageFits("en-GB")==true && found.LanguageFits("zh-CN")==true,"multilingual region");
        Check(found.LanguageFits("it-IT")==false && found.FormatFits("en-GB")==false,"different");
        Check(found.LanguageFits("")==null && found.FormatFits("")==null,"missing");
        Check(!ExitLocation.Display(found.Address,false).Contains("192.0.2"),"hidden by default");
        Check(!ExitLocation.Display("2001:db8::1",false).Contains("db8"),"IPv6 masked");
        Check(ExitLocation.Display(found.Address,true)==found.Address,"reveal");
        string trace="h=claude.ai\nip=192.0.2.37\nloc=SG\n",country;
        Check(ExitCheck.TraceAddress(trace,"claude.ai",out country)==found.Address && country=="SG","trace");
        Check(ExitCheck.TraceAddress(trace,"chatgpt.com",out country)=="","wrong website");
        Check(ExitCheck.TraceAddress("<html></html>","claude.ai",out country)=="","challenge");
        Invalid(()=>ExitLocation.At("127.0.0.1","SG"));
        Invalid(()=>ExitLocation.At("192.0.2.37","INVALID"));
        Check(String.Join(",",Registrar.Home(Place))=="192.0.2.37,A B C","exit for China");
        Invalid(()=>Registrar.Home(Place.Replace("192.0.2.37","127.0.0.1")));
        var route=ExitLocation.At("192.0.2.37","SG");
        Check(!route.SameExit,"route unknown");
        route.Home=route.Address;
        Check(route.SameExit,"one exit for everything");
        route.Home="198.51.100.20";
        Check(!route.SameExit,"separate exits");
        Check(!route.UdpOff,"UDP unknown");
        route.UdpCountry="HK";
        Check(route.UdpOff,"UDP elsewhere");
        found.DnsCountry="HK"; found.DnsNetwork="Google LLC";
        Check(!found.DnsOff,"public resolver");
        found.DnsNetwork="Example Network";
        Check(found.DnsOff,"resolver elsewhere");
        var info=Registrar.Parse("{\"country\":\"SG\",\"city\":\"Singapore\",\"org\":\"AS64512 Example Network\"}");
        Check(info.Country=="SG" && info.Asn=="AS64512" && info.Network=="Example Network","IPinfo");
        Invalid(()=>Registrar.Parse("{\"bogon\":true}"));
        Check(Updates.Parse("{\"tag_name\": \"v1.2.0\"}")==new Version(1,2,0),"release");
        Invalid(()=>Updates.Parse("{\"tag_name\": \"latest\"}"));
        Invalid(()=>Response("HTTP/1.1 302 Found\r\n\r\n"+Place));
        Invalid(()=>Response("HTTP/1.1 200 OK\r\nContent-Length: 5000\r\n\r\n"+Place));
        Invalid(()=>Response("HTTP/1.0 200 OK\r\n\r\n"+new string('x',17000)));
        Check(Response("HTTP/1.0 200 OK\r\n\r\n"+Place)==Place,"response");
        var ask=Leaks.Question(new byte[]{1,2,3,4,5,6,7,8,9,10,11,12});
        var reply=new byte[32];
        Array.Copy(ask,reply,20);
        reply[0]=reply[1]=1; reply[3]=12; reply[21]=0x20; reply[23]=8; reply[25]=1;
        byte[] seen={192,0,2,37};
        for(int i=0;i<4;i++) reply[28+i]=(byte)(seen[i]^ask[4+i]);
        Check(Leaks.Answer(reply,32,ask)=="192.0.2.37" && Leaks.Answer(reply,30,ask)=="","UDP answer");
        reply[8]^=1;
        Check(Leaks.Answer(reply,32,ask)=="","UDP answer to someone else");
        Check(ExitCheck.Refusal("{}",401)==false && ExitCheck.Refusal("{}",403)==null && ExitCheck.Refusal("{}",500)==null,"region unknown");
        Check(ExitCheck.Refusal("Request not allowed",403)==null,"generic denial does not establish a region restriction");
        Check(ExitCheck.Refusal("{\"code\":\"unsupported_country_region_territory\"}",403)==true,"region refused");
        Check(Target.All.Length==2 && Target.All[0].Name==MainWindow.Names[0] && Target.All[1].Name==MainWindow.Names[1],"same order as the applications");
    }
    static string Response(string message) {
        using(var stream=new MemoryStream(Encoding.UTF8.GetBytes(message))) { int code; return ExitCheck.ReadResponse(stream,out code); }
    }
    const BindingFlags Private=BindingFlags.NonPublic|BindingFlags.Instance;
    static FieldInfo Field(string name) { return typeof(MainWindow).GetField(name,Private); }
    static void Prepare(Control control) {
        var handle=control.Handle;
        foreach(Control child in control.Controls) Prepare(child);
    }
    static void Draw(MainWindow window,string folder,string name) {
        typeof(MainWindow).GetMethod("Draw",Private).Invoke(window,null);
        if(folder==null) return;
        Prepare(window);
        using(var bitmap=new Bitmap(window.Width,window.Height)) {
            window.DrawToBitmap(bitmap,new Rectangle(Point.Empty,bitmap.Size));
            bitmap.Save(Path.Combine(folder,name+".png"),ImageFormat.Png);
        }
    }
    static T Get<T>(MainWindow window,string name) { return (T)Field(name).GetValue(window); }
    static void Window(string folder,bool chinese) {
        var state=Sample("protected");
        state.Version=Assembly.GetExecutingAssembly().GetName().Version.ToString(3);
        string prefix=chinese?"zh-":"en-";
        using(var window=new MainWindow(()=>state,()=>false)) {
            Field("chinese").SetValue(window,chinese);
            Field("adapterCount").SetValue(window,1);
            Field("scanComplete").SetValue(window,true);
            var files=new HashSet<RunningFile>[Programs.Count];
            for(int i=0;i<files.Length;i++) files[i]=new HashSet<RunningFile>();
            Field("running").SetValue(window,files);
            Check((int)Field("page").GetValue(window)==0,"protection comes first");
            Draw(window,folder,prefix+"home");
            var primary=Get<Pill>(window,"primary");
            Check(primary.Text==(chinese?"暂停保护":"Pause protection") && primary.Pause,"pause action");
            foreach(var k in new[]{Kind.Missing,Kind.Stopped,Kind.Waiting,Kind.Fault,Kind.Manual,Kind.Paused}) {
                state.Kind=k;
                Draw(window,folder,prefix+k);
            }
            Check(primary.Text==(chinese?"开启保护":"Turn on protection"),"one click turns it on");

            // A running program decides about the green mark, not its name.
            state=State.Parse(ServiceControllerStatus.Running,2,Data.Replace("534","24").Replace("[39,37,5,8]","[1,1,1,1]")
                .Replace("\"problem\":\"\"","\"problem\":\"\",\"interval\":60,\"ranges\":\""+Stamp(Folder)+Stamp("x")+Stamp("y")+Stamp("z")+"\""));
            state.Version=Assembly.GetExecutingAssembly().GetName().Version.ToString(3);
            Field("state").SetValue(window,state);
            var exposed=typeof(MainWindow).GetProperty("Exposed",Private);
            var uncertain=typeof(MainWindow).GetProperty("Uncertain",Private);
            Draw(window,null,"idle");
            Check((int)exposed.GetValue(window,null)==-1 && !(bool)uncertain.GetValue(window,null),"nothing runs");
            files[1].Add(new RunningFile(Folder+"claude.exe"));
            Draw(window,null,"inside");
            Check((int)exposed.GetValue(window,null)==-1,"runs inside");
            files[1].Add(new RunningFile(@"\device\harddiskvolume3\other\claude.exe"));
            Draw(window,folder,prefix+"exposed");
            Check((int)exposed.GetValue(window,null)==1,"runs elsewhere");
            files[1].Clear();
            files[0].Add(new RunningFile(Folder+"codex.exe"));
            files[0].Add(new RunningFile(""));
            Draw(window,null,"unknown");
            Check((bool)uncertain.GetValue(window,null) && Get<Cover[]>(window,"coverage")[0]==Cover.Unknown,"one unknown copy is enough");
            files[0].Clear();
            Field("running").SetValue(window,null);
            Draw(window,null,"scan-failed");
            Check((bool)uncertain.GetValue(window,null),"scan failed");
            Field("running").SetValue(window,files);
            Field("adapterCount").SetValue(window,2);
            Draw(window,null,"two-adapters");
            Check((bool)uncertain.GetValue(window,null),"adapter disagrees with protected report");
            Field("adapterCount").SetValue(window,1);
            Draw(window,null,"recovered");
            Check(!(bool)uncertain.GetValue(window,null),"scan recovered");

            Field("page").SetValue(window,1);
            Field("local").SetValue(window,new LocalSettings {
                Language="en-GB",Format="en-SG",Region="SG",Zone="Pacific Standard Time" });
            Draw(window,folder,prefix+"ready");
            var probe=Get<Pill>(window,"probe");
            Check(probe.Style==Style.Main,"run a check");
            var sample=ExitLocation.At("192.0.2.37","SG");
            sample.Refused=false;
            sample.Status="none";
            sample.Home="198.51.100.20";
            sample.Udp=sample.Dns=sample.Address;
            sample.UdpCountry=sample.DnsCountry="SG";
            Get<ExitLocation[]>(window,"results")[0]=sample;
            var taken=Get<DateTime[]>(window,"taken");
            var expired=typeof(MainWindow).GetProperty("Expired",Private);
            taken[0]=DateTime.UtcNow;
            Draw(window,folder,prefix+"risk");
            Check(!(bool)expired.GetValue(window,null) && probe.Style==Style.Plain,"fresh result");
            typeof(MainWindow).GetMethod("Outdate",Private).Invoke(window,null);
            Draw(window,folder,prefix+"expired");
            Check((bool)expired.GetValue(window,null) && probe.Style==Style.Main,"the network changed");
            Get<bool[]>(window,"outdated")[0]=false;
            taken[0]=DateTime.UtcNow.AddMinutes(-11);
            Check((bool)expired.GetValue(window,null),"too old");
            var rows=(Array)typeof(MainWindow).GetMethod("Compare",Private).Invoke(window,null);
            var fits=rows.GetType().GetElementType().GetField("Fits");
            Check((bool?)fits.GetValue(rows.GetValue(1))==true && (bool?)fits.GetValue(rows.GetValue(0))==false,"settings comparison");
            var reveal=Get<Toggle>(window,"reveal");
            Check(!reveal.Checked,"masked by default");
            reveal.Checked=true;
            typeof(MainWindow).GetMethod("ClearChecks",Private).Invoke(window,null);
            Check(!reveal.Checked && Get<ExitLocation[]>(window,"results")[0]==null,"forget results");
            Check(Friendly.Region("SG",chinese?"zh":"en")==(chinese?"新加坡":"Singapore"),"translated names");

            Field("page").SetValue(window,2);
            state.Kind=Kind.Protected;
            state.Startup=3;
            Draw(window,folder,prefix+"settings");
            Check(!Get<Toggle>(window,"startup").Checked,"manual startup control");
            state.Startup=2;
            Field("look").SetValue(window,2);
            typeof(MainWindow).GetMethod("ApplyTheme",Private).Invoke(window,null);
            Draw(window,folder,prefix+"dark");
            Check(Get<Toggle>(window,"startup").Checked && window.BackColor==Theme.Night.Back,"dark theme");
            Field("page").SetValue(window,0);
            state.Version="1.0.0";
            Draw(window,folder,prefix+"update");
            Check(primary.Text==(chinese?"更新到 ":"Update to ")+Assembly.GetExecutingAssembly().GetName().Version.ToString(3),"upgrade action");
        }
    }
    [STAThread]
    static void Main(string[] args) {
        Application.EnableVisualStyles();
        Application.SetCompatibleTextRenderingDefault(false);
        Logic();
        string folder=args.Length>0?args[0]:null;
        Window(folder,true);
        Window(folder,false);
        Console.WriteLine("Offline window, state and diagnostic checks passed.");
    }
}
