// Offline only. Simulated state, hidden window, no command, service or network calls.
using System;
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
    const string Example="{\"ip\":\"192.0.2.37\",\"success\":true,\"country_code\":\"SG\",\"city\":\"Singapore\","+
        "\"connection\":{\"asn\":64512,\"isp\":\"Example Network\",\"type\":\"hosting\"},\"timezone\":{\"id\":\"Asia/Singapore\"}}";
    static void Check(bool ok,string what) { if(!ok) throw new InvalidOperationException(what); }
    static void Invalid(Action check) {
        try { check(); } catch(InvalidDataException) { return; }
        throw new InvalidOperationException("Unexpectedly accepted invalid input");
    }
    static State Sample(string state,int startup=2) {
        return State.Parse(state=="paused"?ServiceControllerStatus.Stopped:ServiceControllerStatus.Running,
            startup,Data.Replace("protected",state).Replace("534",state=="paused"?"0":state=="waiting"?"356":"534"));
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
        var found=ExitLocation.Parse(Example);
        Check(found.Locale=="en-SG" && found.WindowsZone=="Singapore Standard Time","Windows ICU");
        Check(found.LanguageFits("en-GB")==true && found.LanguageFits("zh-CN")==true,"multilingual region");
        Check(found.LanguageFits("it-IT")==false && found.FormatFits("en-GB")==false,"different");
        Check(found.LanguageFits("")==null && found.FormatFits("")==null,"missing");
        Check(!ExitLocation.Display(found.Address,false).Contains("192.0.2"),"hidden by default");
        Check(!ExitLocation.Display("2001:db8::1",false).Contains("db8"),"IPv6 masked");
        Check(ExitLocation.Display(found.Address,true)==found.Address,"reveal");
        string trace="h=claude.ai\nip=192.0.2.37\n";
        Check(ExitCheck.TraceAddress(trace,"claude.ai")==found.Address,"trace");
        Check(ExitCheck.TraceAddress(trace,"chatgpt.com")=="","wrong website");
        Check(ExitCheck.TraceAddress("<html></html>","claude.ai")=="","challenge");
        Invalid(()=>ExitLocation.Parse("{\"success\":false}"));
        Invalid(()=>ExitLocation.Parse(Example.Replace("192.0.2.37","127.0.0.1")));
        Invalid(()=>ExitLocation.Parse(Example.Replace("SG","INVALID")));
        Invalid(()=>Response("HTTP/1.1 302 Found\r\n\r\n"+Example));
        Invalid(()=>Response("HTTP/1.1 200 OK\r\nContent-Length: 5000\r\n\r\n"+Example));
        Invalid(()=>Response("HTTP/1.0 200 OK\r\n\r\n"+new string('x',17000)));
        Check(Response("HTTP/1.0 200 OK\r\n\r\n"+Example)==Example,"response");
    }
    static string Response(string message) {
        using(var stream=new MemoryStream(Encoding.UTF8.GetBytes(message))) return ExitCheck.ReadResponse(stream);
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
    static void Window(string folder,bool chinese) {
        var state=Sample("protected");
        string prefix=chinese?"zh-":"en-";
        using(var window=new MainWindow(()=>state,()=>false)) {
            Field("chinese").SetValue(window,chinese);
            Draw(window,folder,prefix+"home");
            var primary=(Button)Field("primary").GetValue(window);
            Check(primary.Text==(chinese?"暂停保护":"Pause protection"),"pause action");
            Field("expanded").SetValue(window,0);
            Draw(window,folder,prefix+"expanded");
            Field("expanded").SetValue(window,-1);
            Field("checks").SetValue(window,true);
            Field("local").SetValue(window,new LocalSettings {
                Language="en-GB",Format="en-SG",Region="SG",Zone="Pacific Standard Time" });
            Field("hasTunnel").SetValue(window,true);
            Draw(window,folder,prefix+"local");
            Field("riskPage").SetValue(window,true);
            Draw(window,folder,prefix+"ready");
            var sample=ExitLocation.Parse(Example);
            sample.Chat=sample.Address;
            sample.Claude="192.0.2.53";
            sample.When=new DateTime(2026,1,1,12,0,0);
            Field("location").SetValue(window,sample);
            Draw(window,folder,prefix+"risk");
            var addresses=(Label[])Field("addresses").GetValue(window);
            Check(addresses[0].Text!=sample.Address,"masked on screen");
            var badges=(Label[])Field("badges").GetValue(window);
            Check(badges[1].ForeColor==Look.Green && badges[2].ForeColor==Look.Red,"route comparison");
            var actual=(Label[])Field("values").GetValue(window);
            Check(actual[4].ForeColor==Look.Green && actual[7].ForeColor==Look.Red,"locale comparison");
            var reveal=(CheckBox)Field("reveal").GetValue(window);
            reveal.Checked=true;
            Check(addresses[0].Text==sample.Address,"opt in to reveal");
            typeof(MainWindow).GetMethod("ClearChecks",Private).Invoke(window,null);
            Check(!reveal.Checked && addresses[0].Text=="" && Field("location").GetValue(window)==null,"forget results");
            Field("riskPage").SetValue(window,false);
            Field("checks").SetValue(window,false);
            foreach(var k in new[]{Kind.Missing,Kind.Stopped,Kind.Waiting,Kind.Fault,Kind.Manual,Kind.Paused}) {
                state.Kind=k;
                Draw(window,folder,prefix+k);
                if(k==Kind.Paused) Check(primary.Text==(chinese?"恢复保护":"Resume protection"),"resume action");
            }
            state.Kind=Kind.Protected;
            state.Startup=3;
            Draw(window,folder,prefix+"manual-start");
            Check(((GuardButton)Field("startup").GetValue(window)).Switch==false,"manual startup control");
            state.Startup=2;
            state.Version="1.0.0";
            Draw(window,folder,prefix+"update");
            Check(primary.Text==(chinese?"更新到 1.1.0":"Update to 1.1.0"),"upgrade action");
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
