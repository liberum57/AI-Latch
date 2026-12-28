// Offline only. Simulated state, hidden window, no command, service or network calls.
using System;
using System.Collections.Generic;
using System.Drawing;
using System.Drawing.Imaging;
using System.IO;
using System.IO.Pipes;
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
        string single=Folder+"claude.exe";
        var exact=State.Parse(live,2,data.Replace(Stamp(Folder),Stamp(single+"\0")));
        Check(exact.Covers(single)==true && exact.Covers(single+".helper.exe")==false,"single image includes the terminator");
        string details=data.Replace("\"interval\":60","\"interval\":60,\"observed\":false,\"watching\":true,\"incomplete\":false");
        var unavailable=State.Parse(live,2,details);
        Check(unavailable.Degraded && unavailable.Observed==false && !state.SameAs(unavailable),"core not observed");
        Check(State.Parse(live,2,details.Replace("\"watching\":true","\"watching\":false")).NotificationsMissing,"subscription failure");
        Check(State.Parse(live,2,details.Replace("\"incomplete\":false","\"incomplete\":true")).Incomplete,"incomplete scan");
        Check(State.Parse(live,2,details.Replace("\"watching\":true,","")).Kind==Kind.Fault,"partial evidence report");
        const string family="Claude_pzs8sxrjxfjjc";
        string identity=data.Replace("\"filters\":12","\"filters\":30").Replace("\"interval\":60",
            "\"interval\":60,\"families\":[\"OpenAI.Codex_2p2nqsd0c76g0\",\"OpenAI.ChatGPT-Desktop_2p2nqsd0c76g0\",\""+family+"\"],\"familyError\":0");
        var both=State.Parse(live,2,identity);
        Check(both.Active && both.Families.Count==3 && both.Ranges.Count==2,"directory and package rules");
        Check(State.Parse(live,2,identity.Replace("protected","waiting").Replace("\"filters\":30","\"filters\":20")).Kind==Kind.Waiting,"package rules without tunnel");
        string halted=identity.Replace("protected","waiting").Replace("\"filters\":30","\"filters\":40").Replace("\"familyError\"","\"direct\":true,\"ports\":2,\"familyError\"");
        var direct=State.Parse(live,2,halted);
        Check(direct.Kind==Kind.Waiting && direct.Direct,"report of version 1.2.1");
        string locked=halted.Replace("\"ports\":2","\"ports\":2,\"ruleBlock\":true,\"inspected\":true");
        var trip=State.Parse(live,2,locked);
        Check(trip.Held && trip.RuleBlock && Programs.Problem(trip,Cover.Inside)==Alert.Halted,"direct rule is blocked");
        Check(!trip.SameAs(direct) && Tray.Word(trip,Alert.Halted,false).Contains("rules"),"the tray explains recovery");
        var notice=new Incident();
        Check(notice.Next(1,Alert.Halted,DateTime.UtcNow,true)==Incident.Step.Show &&
              notice.Next(2,Alert.Halted,DateTime.UtcNow,true)==Incident.Step.Keep,"one immediate notification for all apps");
        Check(!State.Parse(live,2,locked.Replace("\"direct\":true","\"direct\":false")).Active,"invalid block rejected");
        Check(State.Parse(live,2,identity.Replace("\"familyError\"","\"ruleBlock\":false,\"inspected\":false,\"familyError\"")).Degraded,
              "no green when connection evidence is unavailable");
        var open=State.Parse(live,2,identity.Replace("\"familyError\"","\"direct\":true,\"familyError\""));
        Check(open.Kind==Kind.Protected && open.Direct && !open.SameAs(both),"direct is reported while the rules stay");
        Check(Tray.Word(open,Alert.Direct,false).Contains("direct") && Tray.Of(open,Alert.Direct)==Mood.Bad,"the icon says why");
        Check(State.Parse(live,2,halted.Replace("true,\"ports\"","false,\"ports\"")).Kind==Kind.Fault,"closed ports need a reason");
        const string clean="{\"status\":\"ok\",\"192.0.2.7\":{\"network\":{\"type\":\"Residential\"},\"detections\":{\"proxy\":false,\"vpn\":true,\"compromised\":false,\"scraper\":false,\"tor\":false,\"hosting\":false},\"attack_history\":null}}";
        var known=Registrar.Judge(clean,"192.0.2.7");
        Check(known.Type=="Residential" && known.Vpn==true && known.Tor==false && known.Abuse==false,"what the database says");
        known=Registrar.Judge(clean.Replace("\"hosting\":false","\"hosting\":true").Replace("\"attack_history\":null","\"attack_history\":{\"login_attempt\":2}"),"192.0.2.7");
        Check(known.Type=="Hosting" && known.Abuse==true,"data center and an attack on record");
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
        Icons();
        var legacy=State.Parse(live,2,data.Replace("[0,1,0,1]","[0,0,0,1],\"unassigned\":1,\"limited\":true"));
        Check(legacy.Active && legacy.Limited && legacy.Unassigned==1 && legacy.Covers(Folder+"tool.exe")==true,"unlabelled rules");
        Check(Programs.Problem(legacy,Cover.Inside)==Alert.Unconfirmed,"limited scan warns");
        Check(Programs.Problem(state,Cover.Inside)==Alert.None && Programs.Problem(state,Cover.Closed)==Alert.None,"normal use stays quiet");
        Check(Programs.Problem(state,Cover.Outside)==Alert.Outside && Programs.Problem(state,Cover.Unknown)==Alert.Unconfirmed,"path alerts");
        Check(Programs.Problem(Sample("paused"),Cover.Unknown)==Alert.Off,"paused alert");
        Check(Programs.Problem(Sample("waiting"),Cover.Inside)==Alert.Blocked,"blocked alert");
        Check(Programs.Problem(state,Cover.Inside,true)==Alert.Direct && Programs.Problem(state,Cover.Closed,true)==Alert.None &&
            Programs.Problem(state,Cover.Outside,true)==Alert.Outside && Programs.Problem(Sample("waiting"),Cover.Inside,true)==Alert.Blocked,"direct alert");
        const string rule="{\"mode\":\"rule\",\"tun\":{\"enable\":true}}";
        Func<string,string,string,Route> way=(program,host,last)=>Route.Parse(rule,"{\"connections\":[{\"metadata\":{\"process\":\""+program+
            "\",\"host\":\""+host+"\"},\"chains\":[\""+last+"\",\"Group\"]}]}");
        Check(way("claude.exe","api.anthropic.com","DIRECT").Direct(1) && !way("claude.exe","api.anthropic.com","DIRECT").Direct(0),"a rule sends Claude out directly");
        Check(!way("claude.exe","api.anthropic.com","Node").Direct(1) && !way("claude.exe","mirror.example.cn","DIRECT").Direct(1) &&
            !way("claude.exe","notanthropic.com","DIRECT").Direct(1) && !way("chrome.exe","claude.ai","DIRECT").Direct(1),"normal connections");
        Check(Route.Parse(rule.Replace("rule","direct"),null).Direct(3) && !Route.Parse(rule,"{\"connections\":null}").Direct(0) &&
            Route.Parse(rule.Replace("true","false"),null)==null,"modes of Clash");
        var directSample=way("claude.exe","api.anthropic.com","DIRECT");
        Check(!directSample.CanCache && way("claude.exe","api.anthropic.com","Node").CanCache,"only normal answers cached");
        var eventLog=new Incident();
        var time=DateTime.UtcNow;
        Func<Alert,double,bool,Incident.Step> tell=(problem,seconds,all)=>eventLog.Next(problem==Alert.None?-1:1,problem,time.AddSeconds(seconds),all);
        Check(tell(Alert.Direct,0,false)==Incident.Step.Show && tell(Alert.Direct,5,false)==Incident.Step.Keep,"a direct rule is told at first sight");
        Check(tell(Alert.None,10,false)==Incident.Step.Close && tell(Alert.Direct,15,false)==Incident.Step.Close,"but not again and again");
        Check(tell(Alert.Direct,20,true)==Incident.Step.Show && tell(Alert.Direct,22,true)==Incident.Step.Keep &&
            eventLog.Next(0,Alert.Direct,time.AddSeconds(24),true)==Incident.Step.Keep,"direct mode is told at once, for all applications together");
        Check(tell(Alert.None,30,false)==Incident.Step.Close && tell(Alert.Direct,31,true)==Incident.Step.Show,"and again after every switch");
        Check(Route.Parse(rule,"{}")==null && Route.Parse(rule.Replace("rule","unknown"),null)==null,"missing route details");
        Pipes();
        Check(Route.Same(null,null) && !Route.Same(null,Route.Parse(rule,null)) && Route.Same(Route.Parse(rule,null),Route.Parse(rule,null)),"same route");
        Check(State.Parse(live,2,Data,9999).Kind==Kind.Protected,"version 1.1 does not confirm");
        Check(State.Parse(live,2,start+Stamp(Folder)+"\"}").Kind==Kind.Fault,"ranges do not add up");
        Check(!state.SameAs(State.Parse(live,2,data.Replace(Stamp(Folder),Stamp("x")))),"other folders are a change");
        // Not a real command, so that a mistake here could never reach the installed protection.
        Check(Setup.Preview && Setup.Run("--nothing")==3 && Setup.Elevate("--nothing")==3,"a preview refuses commands");
    }
    // Real pipes with names of their own. A core that runs on this computer is never asked.
    static void Pipes() {
        string name="latch-test-"+Guid.NewGuid().ToString("N");
        using(var stuck=new NamedPipeServerStream(name,PipeDirection.InOut)) {
            var clock=System.Diagnostics.Stopwatch.StartNew();
            Check(Route.Probe(name,400)==null && clock.ElapsedMilliseconds<1500,"a pipe that hangs is left in time");
        }
        Check(Route.Probe(name,200)==null,"no pipe");
        foreach(string answer in new[] { "{\"mode\":\"direct\",\"tun\":{\"enable\":true}}","{broken","" }) {
            using(var server=new NamedPipeServerStream(name,PipeDirection.InOut)) {
                var turn=System.Threading.Tasks.Task.Run(()=> {
                    server.WaitForConnection();
                    server.Read(new byte[1024],0,1024);
                    var data=Encoding.UTF8.GetBytes("HTTP/1.0 200 OK\r\n\r\n"+answer);
                    server.Write(data,0,data.Length);
                    server.WaitForPipeDrain();
                    server.Disconnect();
                });
                var found=Route.Probe(name,3000);
                Check(answer.StartsWith("{\"")?found!=null && found.All:found==null,"answer over a pipe");
                turn.Wait(3000);
            }
        }
    }
    static void Alerts() {
        var incident=new Incident();
        var now=new DateTime(2030,1,1,0,0,0,DateTimeKind.Utc);
        Func<int,Alert,double,Incident.Step> look=(index,problem,seconds)=>incident.Next(index,problem,now.AddSeconds(seconds));
        const Incident.Step keep=Incident.Step.Keep,close=Incident.Step.Close,show=Incident.Step.Show;
        Check(look(1,Alert.Unconfirmed,0)==keep && look(-1,Alert.None,5)==keep,"a moment after waking up stays quiet");
        Check(look(1,Alert.Blocked,10)==show && look(1,Alert.Blocked,15)==keep && look(1,Alert.Blocked,20)==keep,"at once, and once per incident");
        Check(look(-1,Alert.None,25)==close,"recovery closes the reminder");
        Check(look(1,Alert.Blocked,30)==close && look(1,Alert.Blocked,35)==close,"Clash off and on again");
        Check(look(1,Alert.Outside,45)==keep && look(1,Alert.Outside,50)==show,"a possible direct connection is never held back");
        Check(look(-1,Alert.None,55)==close && look(1,Alert.Outside,60)==keep && look(1,Alert.Outside,65)==show,"not even repeatedly");
        var files=new HashSet<RunningFile>();
        var state=State.Parse(ServiceControllerStatus.Running,2,"{\"version\":\"1.2.0\",\"state\":\"protected\",\"filters\":12,\"repairs\":0,"+
            "\"apps\":[0,1,0,1],\"changed\":1700000000,\"problem\":\"\",\"persistent\":true,\"interval\":60,\"ranges\":\""+
            Stamp(Folder)+Stamp(@"\device\harddiskvolume3\apps\antigravity")+"\"}");
        Check(state.Kind==Kind.Protected && !Invite.Fits(state,files),"nothing open, no offer");
        files.Add(new RunningFile(Folder+"claude.exe"));
        Check(Invite.Fits(state,files) && !Invite.Fits(Sample("waiting"),files) && !Invite.Fits(Sample("paused"),files),"offer behind confirmed protection only");
        files.Add(new RunningFile(@"\device\harddiskvolume3\elsewhere\claude.exe"));
        Check(!Invite.Fits(state,files),"no offer for an uncovered copy");
        var opening=new Opening();
        Func<bool,bool,bool,int> see=(chat,claude,ready)=>opening.Next(new[] { chat,claude,true,true },i=>ready);
        Check(see(false,true,true)==-1 && see(false,true,true)==-1,"open before the first look");
        Check(see(false,false,true)==-1 && see(false,true,true)==1 && see(false,true,true)==-1,"opened by the user");
        Check(see(true,true,false)==-1 && see(true,true,true)==0,"waits for protection");
        Check(see(false,true,true)==-1 && see(true,true,false)==-1 && see(false,true,true)==-1,"closed again meanwhile");
        see(true,true,false);
        for(int i=0;i<12;i++) see(true,true,false);
        Check(see(true,true,true)==-1,"not much later");
        Invite.Again();
        Check(Invite.Due,"first time");
        Invite.Done();
        Check(!Invite.Due,"once");
        Check(look(1,Alert.Blocked,600)==show && look(1,Alert.Unconfirmed,610)==keep && look(1,Alert.Unconfirmed,615)==show,"a later problem is reported again");
        Outage();
    }
    // Clash is off. Order of the applications: ChatGPT and Codex, Claude, Gemini, Antigravity.
    static void Outage() {
        var time=new DateTime(2030,1,1,0,0,0,DateTimeKind.Utc);
        Func<string,bool[]> run=apps=>Array.ConvertAll(apps.ToCharArray(),c=>c=='1');
        const Incident.Step keep=Incident.Step.Keep,show=Incident.Step.Show,close=Incident.Step.Close;
        var arrivals=new Arrivals();
        Func<string,bool,double,int> look=(apps,cut,seconds)=>arrivals.Next(run(apps),cut,time.AddSeconds(seconds));
        Check(look("1000",false,0)==-1 && look("1000",true,5)==-1,"open before the outage");
        Check(look("1001",true,6)==3 && look("1001",true,7)==-1,"opened during the outage, told at once and once");
        Check(look("1000",true,8)==-1 && look("1001",true,30)==-1 && look("1001",true,90)==-1,"opened again within a minute");
        Check(look("1000",true,92)==-1 && look("1001",true,94)==3,"opened again later");
        Check(look("1111",true,96)==1 && look("1111",true,97)==2 && look("1111",true,98)==-1,"two at once, one after the other");
        Check(look("1111",false,105)==-1 && look("1111",true,300)==-1,"off and on again is no new application");
        arrivals=new Arrivals();
        Check(look("0001",true,0)==-1 && look("0001",true,20)==-1,"open before the first look");
        arrivals=new Arrivals();
        look("0000",false,0); arrivals.Told(3,run("0001"),time.AddSeconds(4));
        Check(look("0001",true,5)==-1,"already told by the ordinary reminder");
        // Both parts together: one reminder for the outage, one for the application opened later.
        var incident=new Incident();
        Func<int,double,Incident.Step> next=(index,seconds)=>incident.Next(index,Alert.Blocked,time.AddSeconds(seconds));
        Check(next(0,0)==show && next(0,1)==keep && next(1,2)==keep,"told at first sight, and another first application is the same outage");
        incident.Told(3,time.AddSeconds(20));
        Check(next(0,22)==keep && next(3,24)==keep,"the reminder about the new application stays");
        Check(incident.Next(-1,Alert.None,time.AddSeconds(30))==close && next(0,35)==close && next(0,79)==close && next(0,81)==show,"on and off within a minute stays quiet, unless it lasts");
        incident=new Incident();
        int shown=0;
        for(int t=0;t<600;t++) if(incident.Next(t/5%2==1?0:-1,t/5%2==1?Alert.Blocked:Alert.None,time.AddSeconds(t))==show) shown++;
        Check(shown>=9 && shown<=10,"switched every five seconds, once a minute");
        // Sign-in and waking up.
        Check(Watcher.Early(false,5,-1) && !Watcher.Early(false,31,-1) && !Watcher.Early(true,5,-1),"Clash may start after us");
        Check(Watcher.Early(true,9999,3) && !Watcher.Early(true,9999,16),"a moment after waking up");
        // The record of what was shown.
        string folder=Path.Combine(Path.GetTempPath(),"AILatchTest-"+Guid.NewGuid().ToString("N"));
        try {
            Notices.Append(folder,"shown Blocked",time); Notices.Append(folder,"cleared",time.AddDays(1));
            Check(Directory.GetFiles(folder).Length==2 && File.ReadAllText(Path.Combine(folder,"notices-"+(time.Ticks/TimeSpan.TicksPerDay)%7+".log"))=="2030-01-01T00:00:00.000Z shown Blocked\r\n","one file a day");
            Notices.Append(folder,"next week",time.AddDays(7));
            Check(Directory.GetFiles(folder).Length==2 && !File.ReadAllText(Path.Combine(folder,"notices-"+(time.Ticks/TimeSpan.TicksPerDay)%7+".log")).Contains("Blocked"),"a week later the file starts anew");
        } finally { if(Directory.Exists(folder)) Directory.Delete(folder,true); }
        // Why nothing was shown.
        Check(Notices.Reason(Alert.Blocked,close,false,null)=="held limit Blocked" && Notices.Reason(Alert.Blocked,keep,false,"Claude")=="held limit Blocked Claude opened","told a moment ago");
        Check(Notices.Reason(Alert.Unconfirmed,keep,true,null)=="held second-look Unconfirmed" && Notices.Reason(Alert.Blocked,keep,false,null)=="" &&
            Notices.Reason(Alert.Blocked,show,false,null)=="" && Notices.Reason(Alert.None,close,false,null)=="","uncertain, already on the screen, shown now, all well");
        // No application is open: the outage itself is told, once a minute at most, also in Direct mode.
        foreach(var kind in new[]{Alert.Blocked,Alert.Halted}) {
            incident=new Incident();
            Check(incident.Next(-1,kind,time,true)==show && incident.Next(-1,kind,time.AddSeconds(1),true)==keep && incident.Next(2,kind,time.AddSeconds(2),true)==keep,"told once, and an application changes nothing");
            shown=0;
            for(int t=3;t<603;t++) if(incident.Next(-1,t/5%2==1?kind:Alert.None,time.AddSeconds(t),true)==show) shown++;
            Check(shown>=9 && shown<=10,"switched every five seconds, still once a minute");
        }
        Doors(time);
        incident=new Incident();
        Check(incident.Next(1,Alert.Unconfirmed,time)==keep && incident.Unsure && incident.Next(1,Alert.Unconfirmed,time.AddSeconds(5))==show && !incident.Unsure,"the second look");
        arrivals=new Arrivals();
        Check(look("0000",true,400)==-1 && look("0001",true,401)==3 && arrivals.Skipped==-1 && look("0000",true,402)==-1 && look("0001",true,403)==-1 && arrivals.Skipped==3 && look("0001",true,404)==-1 && arrivals.Skipped==-1,"opened again too soon, said once");
        folder=Path.Combine(Path.GetTempPath(),"AILatchTest-"+Guid.NewGuid().ToString("N"));
        try {
            string file=Path.Combine(folder,"notices-"+(time.Ticks/TimeSpan.TicksPerDay)%7+".log");
            Directory.CreateDirectory(folder);
            File.WriteAllText(file,new string('x',Notices.Most-600)+"\r\n"); File.SetLastWriteTimeUtc(file,time);
            for(int i=0;i<9;i++) { Notices.Append(folder,"cleared cleared cleared",time); File.SetLastWriteTimeUtc(file,time); }
            string end=File.ReadAllText(file).TrimStart('x');
            Check(new FileInfo(file).Length<=Notices.Most && end.EndsWith("full, nothing more until the next UTC day\r\n") && end.IndexOf("full")==end.LastIndexOf("full"),"a full day says so once");
        } finally { if(Directory.Exists(folder)) Directory.Delete(folder,true); }
        // Both kinds look and read differently.
        using(var gone=new Reminder(1,Alert.Blocked,true)) using(var opened=new Reminder(3,Alert.Blocked,true,false,true)) using(var direct=new Reminder(1,Alert.Halted,true)) {
            Check(gone.AccessibleName.Contains("Clash 已断开") && opened.AccessibleName.Contains("没有网络") && direct.AccessibleName.Contains("检测到直连"),"three reminders");
            string save=Environment.GetEnvironmentVariable("LATCH_REMINDERS");
            var tones=new List<int>();
            foreach(var card in new[]{gone,opened,direct}) using(var image=new Bitmap(card.Width,card.Height)) {
                card.DrawToBitmap(image,new Rectangle(Point.Empty,card.Size));
                tones.Add(image.GetPixel(card.Width/2,1).ToArgb());
                foreach(Control button in card.Controls) button.DrawToBitmap(image,button.Bounds);
                if(!String.IsNullOrEmpty(save)) image.Save(Path.Combine(save,"reminder"+tones.Count+".png"),ImageFormat.Png);
            }
            using(var kept=new Reminder(1,Alert.Blocked,true,false,false,Reminder.Kept.Closed)) using(var late=new Reminder(1,Alert.None,true,false,false,Reminder.Kept.Late)) using(var all=new Reminder(-1,Alert.Blocked,true)) {
                Check(kept.AccessibleName.Contains("Claude 没有打开") && kept.Controls.Count==3 && late.AccessibleName.Contains("现在可以打开 Claude") && late.Controls.Count==2 && all.AccessibleName.Contains("Clash 已断开"),"not opened, offered later, nothing open");
                foreach(var card in new[]{kept,late,all}) using(var image=new Bitmap(card.Width,card.Height)) {
                    card.DrawToBitmap(image,new Rectangle(Point.Empty,card.Size));
                    tones.Add(image.GetPixel(card.Width/2,1).ToArgb());
                foreach(Control button in card.Controls) button.DrawToBitmap(image,button.Bounds);
                    if(!String.IsNullOrEmpty(save)) image.Save(Path.Combine(save,"reminder"+tones.Count+".png"),ImageFormat.Png);
                }
                Check(tones[3]==Look.Amber.ToArgb() && tones[5]==tones[3],"still amber");
            }
            Check(tones[0]==Look.Amber.ToArgb() && tones[1]==tones[0] && tones[2]==Look.Red.ToArgb(),"amber for offline, red for direct");
        }
    }
    // An application that is opened while Clash is off.
    static void Doors(DateTime time) {
        foreach(string path in new[]{@"C:\Program Files\WindowsApps\OpenAI.Codex_1.0_x64__2p2nqsd0c76g0\app\ChatGPT.exe|0",@"C:\Program Files\WindowsApps\Claude_20.0_x64__pzs8sxrjxfjjc\app\Claude.exe|1",
            @"C:\Users\a\AppData\Local\AnthropicClaude\app-1\claude.exe|1",@"C:\Users\a\AppData\Local\Google\Gemini\app-1.2\Gemini.exe|2",@"\device\harddiskvolume3\users\a\appdata\local\programs\antigravity\antigravity.exe|3",
            @"C:\Users\a\AppData\Local\Claude-Data\claude_x\claude-code\2.1\h\claude.exe|-1",@"C:\Users\a\.local\bin\claude.exe|-1",@"C:\Program Files\WindowsApps\Claude_20.0_x64__pzs8sxrjxfjjc\app\resources\claude.exe|-1",
            @"C:\Program Files\WindowsApps\OpenAI.Codex_1.0_x64__2p2nqsd0c76g0\app\resources\codex.exe|-1",@"C:\Temp\Gemini.exe|-1",@"C:\Temp\ChatGPT.exe|-1",@"C:\Users\a\AppData\Local\Programs\Antigravity\resources\bin\language_server.exe|-1","|-1"}) {
            var part=path.Split('|');
            Check(Desktops.Which(part[0])==int.Parse(part[1]),"which program: "+part[0]);
        }
        Check(!Desktops.Open(@"C:\Windows\System32\cmd.exe") && !Desktops.Open("shell:startup") && !Desktops.Open(""),"opens nothing else");
        Func<double,DateTime> at=seconds=>time.AddSeconds(seconds);
        Func<int,double,Desk> desk=(app,start)=>new Desk { App=app,Id=100+app,Start=at(start),Entry="entry"+app };
        Func<Desk[],List<Desk>> list=x=>new List<Desk>(x);
        var none=list(new Desk[0]);
        var door=new Door();
        // Open before the outage, or in the second in which it began.
        Check(door.Look(list(new[]{desk(1,-50)}),false,time,at(0),true).Count==0,"open at the first look");
        Check(door.Look(list(new[]{desk(1,-50),desk(3,9.5)}),true,at(10),at(10.2),true).TrueForAll(s=>!s.Closing) && !door.Handles(1) && !door.Handles(3),"open before the outage");
        Check(door.Look(list(new[]{desk(1,-50),desk(1,20),desk(3,9.5)}),true,at(10),at(20.2),true).Count==0,"a further window of it");
        // Opened during the outage. What its first process left behind is the same attempt.
        var step=door.Look(list(new[]{desk(1,-50),desk(2,30),desk(2,30.1)}),true,at(10),at(30.2),true);
        Check(step.Count==1 && step[0].App==2 && step[0].Closing && !step[0].Again && step[0].All.Count==2 && door.Waiting && door.Handles(2),"closed at once");
        step=door.Look(list(new[]{desk(2,30.3)}),true,at(10),at(30.4),true);
        Check(step.Count==1 && step[0].Closing && step[0].Again,"its helpers too, without another reminder");
        step=door.Look(list(new[]{desk(2,40)}),true,at(10),at(40.2),true);
        Check(step.Count==1 && step[0].Closing && !step[0].Again,"opened again, told again");
        // Back again: opened once, soon or on request.
        var back=door.Release(at(60));
        Check(back.Count==1 && back[0].App==2 && back[0].Name=="entry2" && !back[0].Late && !door.Waiting && door.Release(at(61)).Count==0,"opened once");
        Check(door.Look(none,true,at(10),at(62),true).Count==0 && door.Look(list(new[]{desk(0,70)}),true,at(10),at(70.1),true)[0].Closing && door.Release(at(671))[0].Late,"after a long time it is only offered");
        // Opened all the same, not wanted any more, opened in another way.
        door.Look(list(new[]{desk(0,700)}),true,at(10),at(700.1),true);
        Check(door.Allow(0)=="entry0" && !door.Waiting && door.Look(none,true,at(10),at(700.2),true).Count==0 && !door.Look(list(new[]{desk(0,701)}),true,at(10),at(701.1),true)[0].Closing,"left alone after Open anyway");
        door.Look(none,true,at(10),at(702),true);
        Check(!door.Look(list(new[]{desk(0,703)}),true,at(10),at(703.1),true)[0].Closing,"for the whole outage");
        door.Look(none,false,at(10),at(704),true);
        Check(door.Look(list(new[]{desk(0,706)}),true,at(705),at(706.1),true)[0].Closing,"the next outage starts anew");
        door.Drop(0);
        Check(!door.Waiting,"not wanted any more");
        door.Look(list(new[]{desk(3,707)}),true,at(705),at(707.1),true);
        door.Look(list(new[]{desk(3,709)}),false,at(705),at(709.1),true);
        Check(!door.Waiting,"already opened by the user");
        Check(!new Door().Look(list(new[]{desk(3,707)}),true,at(705),at(707.1),true).Exists(s=>s.Closing),"open when this program starts");
        door=new Door();
        door.Look(none,false,time,at(0),false);
        step=door.Look(list(new[]{desk(3,20)}),true,at(10),at(20.1),false);
        Check(step.Count==1 && !step[0].Closing && Notices.Opened(step[0],at(20.1))=="Antigravity start=00:00:20.000Z seen-after=100ms","turned off, only recorded");
    }
    static void Icons() {
        var good=Sample("protected");
        Check(Tray.Of(good,Alert.None)==Mood.Good && Tray.Of(good,Alert.Unconfirmed)==Mood.Bad && Tray.Of(good,Alert.Outside)==Mood.Bad && Tray.Of(good,Alert.Direct)==Mood.Bad,"icon follows the applications");
        Check(Tray.Of(Sample("waiting"),Alert.None)==Mood.Bad && Tray.Of(Sample("paused"),Alert.None)==Mood.Bad &&
            Tray.Of(new State { Kind=Kind.Starting },Alert.None)==Mood.Wait,"icon follows the service");
        good.Observed=false;
        Check(Tray.Of(good,Alert.None)==Mood.Bad && Programs.Problem(good,Cover.Inside)==Alert.Unconfirmed,"no green on unknown");
        good.Observed=true;
        good.FamilyError=50;
        Check(!good.FamilyProblem && Tray.Of(good,Alert.None)==Mood.Good,"no package rules before Windows 11 24H2");
        good.FamilyError=5;
        Check(good.FamilyProblem && Tray.Of(good,Alert.None)==Mood.Bad,"rejected package rules");
        foreach(Mood mood in Enum.GetValues(typeof(Mood))) foreach(bool bright in new[]{false,true}) using(var icon=Tray.Draw(mood,24,bright)) using(var image=icon.ToBitmap()) {
            var core=image.GetPixel(12,12);
            Color line=bright?Emblem.Ink:Color.White;
            Check(icon.Width==24 && image.GetPixel(0,0).A==0,"icon without a tile");
            Check(mood==Mood.Wait?core.ToArgb()==line.ToArgb():mood==Mood.Good?core.G>core.R+80 && core.G>core.B+80:core.R>core.G+80 && core.R>core.B+80,"the core shows the state");
            bool ring=false; // the shape itself never takes the colour of the state
            for(int x=0;x<7;x++) ring|=image.GetPixel(x,12).ToArgb()==line.ToArgb();
            Check(ring,"the line stays visible on this taskbar");
        }
        good.FamilyError=0; good.Apps[2]=0;
        Check(good.Gap && Tray.Of(good,Alert.None)==Mood.Bad,"an application without rules, as in the window");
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
        Check(!route.UdpDirect,"UDP unknown");
        route.Udp=route.Address;
        Check(!route.UdpDirect,"UDP through the same exit");
        route.Udp=route.Home;
        Check(route.UdpDirect,"UDP past the proxy");
        var info=Registrar.Parse("{\"country\":\"SG\",\"city\":\"Singapore\",\"org\":\"AS64512 Example Network\"}");
        Check(info.Country=="SG" && info.Asn=="AS64512" && info.Network=="Example Network","IPinfo");
        Invalid(()=>Registrar.Parse("{\"bogon\":true}"));
        var bare=Updates.Parse("{\"tag_name\": \"v1.2.0\"}");
        Check(bare.Version==new Version(1,2,0) && bare.Hash=="","release without a package");
        string hash=new string('a',64),listed="{\"tag_name\":\"v1.3.0\",\"assets\":[{\"name\":\"other.exe\",\"size\":9,\"digest\":\"sha256:"+
            new string('b',64)+"\"},{\"name\":\"AI-Latch.exe\",\"size\":5,\"digest\":\"sha256:"+hash+"\"}]}";
        var full=Updates.Parse(listed);
        Check(full.Version==new Version(1,3,0) && full.Size==5 && full.Hash==hash,"release with a package");
        Check(Updates.Parse(listed.Replace("sha256:"+hash,"sha256:short")).Hash=="","invalid hash");
        Check(Updates.Parse(listed.Replace("\"size\":5","\"size\":99999999")).Hash=="","oversized package");
        Check(Updates.Parse(listed.Replace("AI-Latch.exe","Guard.exe")).Hash=="","another file");
        Invalid(()=>Updates.Parse("not json"));
        Check(Updates.Storage("https://release-assets.githubusercontent.com/a?b=c%2F").Value=="/a?b=c%2F","storage address");
        foreach(string wrong in new[] { "","http://release-assets.githubusercontent.com/a","https://example.com/a",
            "https://a.githubusercontent.com.example.com/a","https://a.githubusercontent.com"+"@example.com/a","https://a.githubusercontent.com/a b" })
            Invalid(()=>Updates.Storage(wrong));
        string next;
        Func<string,Stream> served=text=>new MemoryStream(Encoding.ASCII.GetBytes(text));
        Check(Encoding.ASCII.GetString(ExitCheck.ReadFile(served("HTTP/1.1 200 OK\r\nA: b\r\n\r\n12345"),5,out next))=="12345" && next=="","package body");
        Check(ExitCheck.ReadFile(served("HTTP/1.1 302 Found\r\nLocation: https://x/y\r\n\r\n"),5,out next)==null && next=="https://x/y","package moved");
        foreach(string wrong in new[] { "","HTTP/1.1 200 OK\r\n\r\n1234","HTTP/1.1 200 OK\r\n\r\n123456","HTTP/1.1 404 Not Found\r\n\r\n12345" })
            Invalid(()=> { string place; ExitCheck.ReadFile(served(wrong),5,out place); });
        Check(Updates.Hash(served("abc"))=="ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad","hash");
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
            var area=Screen.FromControl(window).WorkingArea;
            Check(Math.Abs(window.Left+window.Right-area.Left-area.Right)<=2 &&
                Math.Abs(window.Top+window.Bottom-area.Top-area.Bottom)<=2,"opens in the middle of the screen");
            Field("chinese").SetValue(window,chinese);
            Field("adapterCount").SetValue(window,1);
            Field("scanComplete").SetValue(window,true);
            var files=new HashSet<RunningFile>[Programs.Count];
            for(int i=0;i<files.Length;i++) files[i]=new HashSet<RunningFile>();
            Field("running").SetValue(window,files);
            Check((int)Field("page").GetValue(window)==0,"protection comes first");
            Draw(window,folder,prefix+"home");
            Check(Get<string>(window,"worn").StartsWith("Good"),"green on the taskbar");
            var primary=Get<Pill>(window,"primary");
            Check(primary.Text==(chinese?"暂停保护":"Pause protection") && primary.Pause,"pause action");
            foreach(var k in new[]{Kind.Missing,Kind.Stopped,Kind.Waiting,Kind.Fault,Kind.Manual,Kind.Paused}) {
                state.Kind=k;
                Draw(window,folder,prefix+k);
                Check(Get<string>(window,"worn").StartsWith(k==Kind.Missing?"Wait":"Bad"),"taskbar icon follows the state");
            }
            Check(primary.Text==(chinese?"开启保护":"Turn on protection"),"one click turns it on");
            state.Kind=Kind.Waiting;
            state.Direct=true;
            state.RuleBlock=true;
            Draw(window,folder,prefix+"rule-block");
            Check(primary.Text==(chinese?"复核并重试":"Recheck rules") && !primary.Pause,"retry without pausing protection");
            state.RuleBlock=false;
            Draw(window,folder,prefix+"direct-block");
            Check(primary.Pause && Get<string>(window,"worn").StartsWith("Bad"),"whole core recovers automatically");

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
            sample.Known=new Repute { Type="Hosting",Vpn=false,Proxy=false,Tor=false,Crawler=false,Abuse=false };
            sample.Udp=sample.Dns=sample.Address;
            sample.UdpCountry=sample.DnsCountry="SG";
            Get<ExitLocation[]>(window,"results")[0]=sample;
            var taken=Get<DateTime[]>(window,"taken");
            var expired=typeof(MainWindow).GetProperty("Expired",Private);
            taken[0]=DateTime.UtcNow;
            Draw(window,folder,prefix+"risk");
            Check(!(bool)expired.GetValue(window,null) && probe.Style==Style.Plain,"fresh result");
            var previous=state;
            state=State.Parse(ServiceControllerStatus.Running,2,Data);
            state.Direct=true;
            state.Changed=previous.Changed;
            typeof(MainWindow).GetMethod("Reload",Private).Invoke(window,new object[]{false});
            Draw(window,null,"direct invalidates exit");
            Check(!probe.Enabled && (bool)expired.GetValue(window,null),"direct mode invalidates a fresh result");
            state=previous;
            typeof(MainWindow).GetMethod("Reload",Private).Invoke(window,new object[]{false});
            Draw(window,folder,prefix+"expired");
            Check((bool)expired.GetValue(window,null) && probe.Style==Style.Main,"the network changed");
            Get<bool[]>(window,"outdated")[0]=false;
            taken[0]=DateTime.UtcNow.AddMinutes(-11);
            Check((bool)expired.GetValue(window,null),"too old");
            var rows=(Array)typeof(MainWindow).GetMethod("Compare",Private).Invoke(window,null);
            var fits=rows.GetType().GetElementType().GetField("Fits");
            var place=typeof(MainWindow).GetMethod("Place",Private);
            Func<string,Mark> colour=code=>(Mark)place.Invoke(window,new object[]{code});
            Check(colour("SG")==Mark.Good && colour("HK")==Mark.Warn && colour("CN")==Mark.Bad && colour("")==Mark.Off,"the colour says whether the place matches");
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
            Field("part").SetValue(window,1);
            Draw(window,folder,prefix+"care");
            Check(Get<Pill>(window,"repair").Enabled && Get<Pill>(window,"update").Enabled,"maintenance");
            Field("part").SetValue(window,0);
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
