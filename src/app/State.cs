using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.ServiceProcess;
using System.Web.Script.Serialization;
using Microsoft.Win32;

enum Kind { Missing, Stopped, Starting, Waiting, Protected, Fault, Paused, Manual }

// What the background service last reported, plus whether it is alive right now.
// A stale file never counts as protection.
class State {
    public Kind Kind;
    public string Version="",Problem="";
    public int Filters,Repairs;
    public int[] Apps=new int[4];
    public DateTime Changed;
    DateTime? blockedSince;
    // Older reports only know the second. Never close a process from that ambiguous interval.
    public DateTime OutageStart { get { return blockedSince ?? Changed.ToUniversalTime().AddSeconds(1); } }
    public bool Running,Limited,Modern;
    public bool Direct,RuleBlock;
    public bool Held { get { return Kind==Kind.Waiting && Direct; } }
    public bool? Inspected; // available with service 1.3 and later
    public bool? Observed; // null for a previous service
    public bool Incomplete,NotificationsMissing;
    public bool Degraded { get { return Incomplete || NotificationsMissing || Kind==Kind.Protected && !Basic && (Observed==false || Inspected==false); } }
    // This client gives its core no local pipe. The rules hold, but a direct exit of Clash stays unseen.
    public bool NoController;
    public bool Basic { get { return Kind==Kind.Protected && NoController && Observed==false; } }
    public bool Former; // installed under the name used before, AI-TUN-Guard
    public int Unassigned;
    public uint FamilyError;
    // Windows before 11 24H2 has no package rules. That is known and not a fault: 50, ERROR_NOT_SUPPORTED.
    public bool FamilyProblem { get { return FamilyError!=0 && FamilyError!=50; } }
    public HashSet<string> Families; // null for an older service, empty if Windows rejected the rules
    int interval;
    public int Startup;
    // Stamps of the folders the service protects right now. Null when it does not tell,
    // which is the case up to version 1.1.
    public HashSet<ulong> Ranges;
    string ranges="";
    public bool Gap { get { return Active && Array.IndexOf(Apps,0)>=0; } } // an application without any folder rule
    public bool Active { get { return Kind==Kind.Protected || Kind==Kind.Waiting; } }
    public bool Configurable { get { return Startup==2 || Startup==3; } }
    public bool Auto { get { return Startup==2; } }
    public bool SameAs(State other) {
        if(Former!=other.Former || Kind!=other.Kind || Version!=other.Version || Running!=other.Running || Startup!=other.Startup ||
           Problem!=other.Problem || Limited!=other.Limited || Modern!=other.Modern || Unassigned!=other.Unassigned ||
           FamilyError!=other.FamilyError || (Families==null)!=(other.Families==null) ||
           Families!=null && !Families.SetEquals(other.Families) ||
           ranges!=other.ranges || Filters!=other.Filters || Repairs!=other.Repairs ||
           Observed!=other.Observed || Incomplete!=other.Incomplete || NotificationsMissing!=other.NotificationsMissing || NoController!=other.NoController ||
            Direct!=other.Direct || RuleBlock!=other.RuleBlock || Inspected!=other.Inspected || Changed!=other.Changed || blockedSince!=other.blockedSince || Apps.Length!=other.Apps.Length) return false;
        for(int i=0;i<Apps.Length;i++) if(Apps[i]!=other.Apps[i]) return false;
        return true;
    }

    // Is this program inside a protected folder? The path has the form the rules use. Every
    // beginning of it is compared, as in stamp() of Catalog.h. Null means it is unknown.
    public bool? Covers(string file) {
        if(Ranges==null || String.IsNullOrEmpty(file)) return null;
        ulong h=14695981039346656037UL;
        foreach(char c in file) {
            h=unchecked((h^c)*1099511628211UL);
            if(Ranges.Contains(h)) return true;
        }
        // Single-image stamps also include the terminating NUL, never a prefix.
        return Ranges.Contains(unchecked(h*1099511628211UL));
    }

    static int StartMode(string service) {
        try { return (int)Registry.GetValue(@"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\"+service,"Start",0); }
        catch { return 0; }
    }

    // The service replaces the file or updates its timestamp on confirmation. Share only
    // parsed data, never a cached service status or a permanent "healthy" verdict.
    static readonly object gate=new object();
    static State cached;
    static string origin; // the service it belongs to
    static DateTime written;
    static long length;
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("kernel32.dll")] static extern ulong GetTickCount64();
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("powrprof.dll")] static extern int CallNtPowerInformation(int level,IntPtr input,int inputSize,out ulong output,int outputSize);
    // The service sleeps with the computer, so after waking up its time to confirm starts anew.
    public static double Age(double age,double sinceWake) { return sinceWake>=0 && sinceWake<age?sinceWake:age; }
    public static double SinceWake() { // seconds, or -1 when it has not slept since the start of Windows
        ulong woke; // level 14: last wake time, in units of 100 ns since the start
        if(CallNtPowerInformation(14,IntPtr.Zero,0,out woke,8)!=0 || woke==0) return -1;
        return GetTickCount64()/1000.0-woke/1e7;
    }
    bool Fresh(double age) { return interval==0 || age>=-5 && age<=3.0*interval; }
    public static State Read() {
        var now=Read("AILatch",Setup.Folder);
        if(now.Kind!=Kind.Missing) return now;
        now=Read("AITunGuard",Setup.FormerFolder);
        now.Former=now.Kind!=Kind.Missing;
        return now;
    }
    static State Read(string service,string folder) {
        ServiceControllerStatus status;
        try { using(var c=new ServiceController(service)) status=c.Status; }
        catch(InvalidOperationException e) {
            var error=e.InnerException as System.ComponentModel.Win32Exception;
            if(error!=null && error.NativeErrorCode==1060) return new State();
            return new State { Kind=Kind.Fault,Problem="Service query" };
        }
        int startup=StartMode(service);
        lock(gate) {
            try {
                var file=new FileInfo(Path.Combine(folder,"status.json"));
                var time=file.LastWriteTimeUtc;
                long size=file.Length;
                double age=Age((DateTime.UtcNow-time).TotalSeconds,SinceWake());
                if(cached!=null && origin==service && status==(cached.Running?ServiceControllerStatus.Running:ServiceControllerStatus.Stopped) && cached.Startup==startup &&
                   written==time && length==size && cached.Fresh(age)) return (State)cached.MemberwiseClone();
                string json;
                using(var input=file.Open(FileMode.Open,FileAccess.Read,FileShare.ReadWrite|FileShare.Delete))
                using(var reader=new StreamReader(input)) json=reader.ReadToEnd();
                var result=Parse(status,startup,json,age);
                written=time; length=size; origin=service;
                cached=result.Active || result.Kind==Kind.Paused || result.Kind==Kind.Manual?(State)result.MemberwiseClone():null;
                return result;
            } catch(IOException) { } catch(UnauthorizedAccessException) { }
            cached=null;
            return Parse(status,startup,"");
        }
    }
    // age: seconds since the service last confirmed its report
    public static State Parse(ServiceControllerStatus status,int startup,string json,double age=0) {
        var s=new State { Running=status==ServiceControllerStatus.Running,Startup=startup,Kind=Kind.Stopped };
        if(status!=ServiceControllerStatus.Stopped && !s.Running) { s.Kind=Kind.Starting; return s; }
        try {
            var d=(Dictionary<string,object>)new JavaScriptSerializer().DeserializeObject(json);
            s.Version=(string)d["version"];
            s.Problem=(string)d["problem"];
            s.Filters=(int)d["filters"];
            s.Repairs=(int)d["repairs"];
            s.Apps=Array.ConvertAll((object[])d["apps"],x=>(int)x);
            s.Changed=new DateTime(1970,1,1,0,0,0,DateTimeKind.Utc).AddSeconds(Convert.ToDouble(d["changed"])).ToLocalTime();
            var state=(string)d["state"];
            s.Modern=d.ContainsKey("interval") && d.ContainsKey("ranges");
            if(!s.Running) {
                if(state=="paused" && s.Filters==0) s.Kind=Kind.Paused;
                else if(startup==3) s.Kind=Kind.Manual;
                return s;
            }
            if(state=="starting") { s.Kind=Kind.Starting; return s; }
            s.Kind=state=="protected"?Kind.Protected:state=="waiting"?Kind.Waiting:Kind.Fault;
            if(s.Active) {
                if(s.Apps.Length!=4 || !String.IsNullOrEmpty(s.Problem)) throw new InvalidDataException();
                object extra,limited,direct,ports,stamp;
                if(s.Kind==Kind.Waiting && d.TryGetValue("blockedSince",out stamp)) {
                    var start=DateTime.FromFileTimeUtc(Convert.ToInt64(stamp,CultureInfo.InvariantCulture));
                    var reported=s.Changed.ToUniversalTime();
                    if(start<=reported.AddSeconds(1) && start>=reported.AddMinutes(-1)) s.blockedSince=start;
                }
                if(d.ContainsKey("observed") || d.ContainsKey("watching") || d.ContainsKey("incomplete")) {
                    s.Observed=(bool)d["observed"];
                    s.Incomplete=(bool)d["incomplete"];
                    s.NotificationsMissing=!(bool)d["watching"];
                    object controller;
                    if(d.TryGetValue("controller",out controller)) s.NoController=!(bool)controller;
                }
                if(d.TryGetValue("direct",out direct)) s.Direct=(bool)direct;
                if(d.ContainsKey("ruleBlock") || d.ContainsKey("inspected")) {
                    s.RuleBlock=(bool)d["ruleBlock"];
                    s.Inspected=(bool)d["inspected"];
                    if(s.RuleBlock && !s.Direct || s.Direct && s.Kind!=Kind.Waiting) throw new InvalidDataException();
                }
                int closed=d.TryGetValue("ports",out ports)?(int)ports:0;
                if(closed<0 || closed>3 || s.Kind!=Kind.Waiting && closed>0) throw new InvalidDataException();
                if(d.TryGetValue("unassigned",out extra)) s.Unassigned=(int)extra;
                if(d.TryGetValue("limited",out limited)) s.Limited=(bool)limited;
                if(s.Unassigned<0) throw new InvalidDataException();
                long ranges=s.Unassigned;
                foreach(int n in s.Apps) { if(n<0) throw new InvalidDataException(); ranges+=n; }
                object families;
                if(d.TryGetValue("families",out families)) {
                    if(!s.Modern || d["familyError"]==null) throw new InvalidDataException();
                    s.FamilyError=Convert.ToUInt32(d["familyError"],CultureInfo.InvariantCulture);
                    s.Families=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                    foreach(string name in (object[])families) {
                        if(String.IsNullOrEmpty(name) || name.Length>64 || name.IndexOf('_')<1 ||
                           !s.Families.Add(name)) throw new InvalidDataException();
                    }
                    if((s.Families.Count==0)!=(s.FamilyError!=0)) throw new InvalidDataException();
                } else if(d.ContainsKey("familyError")) throw new InvalidDataException();
                long targets=ranges+(s.Families==null?0:s.Families.Count);
                if(ranges==0 || s.Filters!=targets*(state=="protected"?6:4+2*closed)) throw new InvalidDataException();
                object every,stamps;
                if(d.TryGetValue("interval",out every)) {
                    s.interval=(int)every;
                    if(s.interval<=0 || s.interval>60 || !s.Fresh(age)) throw new System.TimeoutException();
                }
                if((s.interval!=0)!=d.ContainsKey("ranges")) throw new InvalidDataException();
                if(d.TryGetValue("ranges",out stamps)) {
                    s.ranges=(string)stamps;
                    if(s.ranges.Length!=ranges*16) throw new InvalidDataException();
                    s.Ranges=new HashSet<ulong>();
                    for(int i=0;i<s.ranges.Length;i+=16)
                        s.Ranges.Add(ulong.Parse(s.ranges.Substring(i,16),NumberStyles.AllowHexSpecifier,CultureInfo.InvariantCulture));
                    if(s.Ranges.Count!=ranges) throw new InvalidDataException();
                }
            }
        } catch(Exception e) {
            // Missing or half-written report from a running service.
            if(s.Running) { s.Kind=Kind.Fault; s.Problem=e.GetType().Name; }
        }
        return s;
    }
}
