using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using Microsoft.Win32;

// This data stays in the window. Neither the service nor a web site needs it.
class LocalSettings {
    public string Language,Region,Format,Zone;

    public static LocalSettings Read() {
        TimeZoneInfo.ClearCachedData();
        return new LocalSettings {
            Language=CultureInfo.CurrentUICulture.Name,
            Region=Registry.GetValue(@"HKEY_CURRENT_USER\Control Panel\International\Geo","Name","") as string ?? "",
            Format=Registry.GetValue(@"HKEY_CURRENT_USER\Control Panel\International","LocaleName","") as string ?? "",
            Zone=TimeZoneInfo.Local.Id
        };
    }
}

// Readable names in the language of the window. Windows supplies the translations.
static class Friendly {
    const string Icu="icu.dll";
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport(Icu,CharSet=CharSet.Unicode,ExactSpelling=true)] static extern int uloc_getDisplayName(
        [MarshalAs(UnmanagedType.LPStr)] string id,[MarshalAs(UnmanagedType.LPStr)] string shown,StringBuilder text,int capacity,ref int error);
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport(Icu,CharSet=CharSet.Unicode,ExactSpelling=true)] static extern int uloc_getDisplayCountry(
        [MarshalAs(UnmanagedType.LPStr)] string id,[MarshalAs(UnmanagedType.LPStr)] string shown,StringBuilder text,int capacity,ref int error);
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport(Icu,CharSet=CharSet.Unicode,ExactSpelling=true)] static extern int ucal_getTimeZoneIDForWindowsID(
        string id,int length,[MarshalAs(UnmanagedType.LPStr)] string region,StringBuilder text,int capacity,ref int error);
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport(Icu,CharSet=CharSet.Unicode,ExactSpelling=true)] static extern IntPtr ucal_open(
        string zone,int length,[MarshalAs(UnmanagedType.LPStr)] string locale,int type,ref int error);
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport(Icu,CharSet=CharSet.Unicode,ExactSpelling=true)] static extern int ucal_getTimeZoneDisplayName(
        IntPtr calendar,int type,[MarshalAs(UnmanagedType.LPStr)] string locale,StringBuilder text,int capacity,ref int error);
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport(Icu,ExactSpelling=true)] static extern void ucal_close(IntPtr calendar);

    public static string Locale(string tag,string shown) {
        if(String.IsNullOrEmpty(tag)) return "";
        var text=new StringBuilder(128); int error=0;
        return uloc_getDisplayName(tag,shown,text,text.Capacity,ref error)>0 && error<=0?text.ToString():tag;
    }
    public static string Language(string tag,string shown) { return String.IsNullOrEmpty(tag)?"":Locale(tag.Split('-')[0],shown); }
    public static string Region(string code,string shown) {
        if(String.IsNullOrEmpty(code)) return "";
        var text=new StringBuilder(128); int error=0;
        return uloc_getDisplayCountry("und-"+code,shown,text,text.Capacity,ref error)>0 && error<=0?text.ToString():code;
    }
    public static string Zone(string windows,string shown) {
        if(String.IsNullOrEmpty(windows)) return "";
        var id=new StringBuilder(128); int error=0;
        if(ucal_getTimeZoneIDForWindowsID(windows,windows.Length,null,id,id.Capacity,ref error)<=0 || error>0) return windows;
        IntPtr calendar=ucal_open(id.ToString(),id.Length,shown,0,ref error);
        if(calendar==IntPtr.Zero || error>0) return windows;
        try {
            var text=new StringBuilder(128); error=0;
            return ucal_getTimeZoneDisplayName(calendar,0,shown,text,text.Capacity,ref error)>0 && error<=0?text.ToString():windows;
        } finally { ucal_close(calendar); }
    }
}

class ExitLocation {
    public string Address,Country,Locale;
    public string City="",Network="",Asn="";
    public string General="",GeneralCountry=""; // the exit for other foreign sites, seen by Cloudflare
    public string Home="",HomePlace=""; // the exit for sites in China and where they place it
    // Empty, zero or null means it could not be verified.
    public int Delay,ApiDelay;   // milliseconds for one complete request
    public bool? Refused;        // the service rejects this territory
    public string Udp="",UdpCountry="",UdpNetwork=""; // the address UDP leaves from
    public string Dns="",DnsCountry="",DnsNetwork=""; // the server that finally looks up names
    public Repute Known=new Repute(); // what a database says about the address
    public string Status=""; // none, minor, major, critical or maintenance, from its status page

    // UDP leaves like the sites in China, while the service sees another address.
    public bool UdpDirect { get { return Udp!="" && Udp==Home && Udp!=Address; } }
    // One exit for sites in China and for the service. In Direct mode Clash sends everything out
    // the same way, past the block of the service. One node for all sites looks just the same.
    // Different exits prove nothing about the application.
    public bool SameExit { get { return Home!="" && Home==Address; } }
    public static bool ValidAddress(string value) {
        IPAddress address;
        return IPAddress.TryParse(value,out address) && !IPAddress.IsLoopback(address) &&
            address.ToString().Equals(value,StringComparison.OrdinalIgnoreCase) && !value.Contains("%");
    }
    public static string Display(string ip,bool reveal) {
        if(String.IsNullOrEmpty(ip)) return "—";
        if(reveal) return ip;
        if(ip.Contains(":")) return ip.Split(':')[0]+":x:x:x";
        return ip.Substring(0,ip.IndexOf('.'))+".x.x.x";
    }
    // Windows supplies the time zones and the likely language of a territory.
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("icu.dll",CharSet=CharSet.Unicode,ExactSpelling=true)]
    static extern int ucal_getWindowsTimeZoneID(string id,int length,StringBuilder win,int capacity,ref int error);
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("icu.dll",CharSet=CharSet.Ansi,ExactSpelling=true)]
    static extern int uloc_addLikelySubtags(string id,StringBuilder result,int capacity,ref int error);
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("icu.dll",CharSet=CharSet.Ansi,ExactSpelling=true)]
    static extern IntPtr ucal_openTimeZoneIDEnumeration(int type,string region,IntPtr offset,ref int error);
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("icu.dll",ExactSpelling=true)] static extern IntPtr uenum_unext(IntPtr list,out int length,ref int error);
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("icu.dll",ExactSpelling=true)] static extern void uenum_close(IntPtr list);

    public static ExitLocation At(string ip,string country) {
        if(!ValidAddress(ip) || !ValidCountry(country)) throw new InvalidDataException();
        var found=new ExitLocation { Address=ip,Country=country };
        var text=new StringBuilder(128);
        int error=0;
        if(uloc_addLikelySubtags("und_"+country,text,text.Capacity,ref error)>0 && error<=0) {
            string[] parts=text.ToString().Split('_');
            if(parts.Length==3 && parts[2]==country) found.Locale=parts[0]+"-"+country;
        }
        return found;
    }
    public static bool ValidCountry(string code) {
        if(!Regex.IsMatch(code ?? "",@"\A[A-Z]{2}\z")) return false;
        try { new RegionInfo(code); return true; } catch(ArgumentException) { return false; }
    }
    // A large territory has several time zones. Any of them fits.
    public bool? ZoneFits(string windows) {
        if(String.IsNullOrEmpty(windows)) return null;
        int error=0,length;
        IntPtr list=ucal_openTimeZoneIDEnumeration(2,Country,IntPtr.Zero,ref error),id;
        if(list==IntPtr.Zero || error>0) return null;
        try {
            bool? fits=null;
            while((id=uenum_unext(list,out length,ref error))!=IntPtr.Zero && error<=0) {
                string zone=Marshal.PtrToStringUni(id,length);
                var text=new StringBuilder(128);
                int unknown=0;
                if(ucal_getWindowsTimeZoneID(zone,zone.Length,text,text.Capacity,ref unknown)<=0 || unknown>0) continue;
                if(text.ToString()==windows) return true;
                fits=false;
            }
            return fits;
        } finally { uenum_close(list); }
    }

    // A multilingual territory may have more than one perfectly valid language.
    public bool? LanguageFits(string tag) {
        if(String.IsNullOrEmpty(tag) || Locale==null) return null;
        string language=tag.Split('-')[0];
        if(language==Locale.Split('-')[0]) return true;
        foreach(var culture in CultureInfo.GetCultures(CultureTypes.SpecificCultures))
            if(culture.TwoLetterISOLanguageName==language && culture.Name.EndsWith("-"+Country,StringComparison.OrdinalIgnoreCase))
                return true;
        return false;
    }
    public bool? FormatFits(string tag) {
        if(String.IsNullOrEmpty(tag)) return null;
        try { return new RegionInfo(tag).TwoLetterISORegionName==Country; }
        catch(ArgumentException) { return null; }
    }
}

// What is known about an address, and what a site in China reports.
sealed class Info { public string Country="",City="",Asn="",Network=""; }
// One database, passed on as it is and without a score. Null and empty mean it did not say.
sealed class Repute { public string Type=""; public bool? Vpn,Proxy,Tor,Crawler,Abuse; }
static class Registrar {
    public const string IpInfo="ipinfo.io",China="myip.ipip.net",Repute="proxycheck.io";
    static Dictionary<string,object> Read(string json) {
        return (Dictionary<string,object>)new JavaScriptSerializer { MaxJsonLength=16384,RecursionLimit=8 }.DeserializeObject(json);
    }
    static string Clean(object value) {
        string s=(value as string ?? "").Trim();
        return s.Length<=80 && !Regex.IsMatch(s,@"[\p{Cc}\p{Cf}<>]")?s:"";
    }
    public static Info Parse(string json) {
        var data=Read(json);
        object country,city,org;
        data.TryGetValue("country",out country); data.TryGetValue("city",out city); data.TryGetValue("org",out org);
        if(!ExitLocation.ValidCountry(country as string)) throw new InvalidDataException();
        var owner=Regex.Match(Clean(org),@"\A(AS[0-9]{1,10})(?: (.+))?\z");
        return new Info { Country=(string)country,City=Clean(city),Asn=owner.Groups[1].Value,Network=owner.Groups[2].Value };
    }
    public static Repute Judge(string json,string ip) {
        object row,part,value;
        if(!Read(json).TryGetValue(ip,out row)) throw new InvalidDataException(); // no free question left, for example
        var all=(Dictionary<string,object>)row;
        var found=(Dictionary<string,object>)all["detections"];
        Func<string,bool?> says=name=>found.TryGetValue(name,out value)?value as bool?:null;
        string type=all.TryGetValue("network",out part) && ((Dictionary<string,object>)part).TryGetValue("type",out value)?Clean(value):"";
        var r=new Repute { Type=says("hosting")==true?"Hosting":type,Vpn=says("vpn"),Proxy=says("proxy"),Tor=says("tor"),Crawler=says("scraper"),Abuse=says("compromised") };
        if(all.TryGetValue("attack_history",out part) && part!=null) r.Abuse=true;
        return r;
    }
    public static string[] Home(string json) { // address and place, in Chinese
        var data=(Dictionary<string,object>)Read(json)["data"];
        var parts=new List<string>();
        foreach(object part in (object[])data["location"]) {
            string one=Clean(part);
            if(one!="" && !parts.Contains(one)) parts.Add(one);
        }
        string ip=data["ip"] as string;
        if(!ExitLocation.ValidAddress(ip)) throw new InvalidDataException();
        return new[]{ip,String.Join(" ",parts)};
    }
}

// Only services that report the address they see. Google has no such page, so Gemini and
// Antigravity are protected but not checked. Same order as the protected applications.
sealed class Target {
    public string Name,Owner,Site,Api,Status;
    public static readonly Target[] All={
        new Target { Name="ChatGPT",Owner="OpenAI",Site="chatgpt.com",Api="api.openai.com",Status="status.openai.com" }, // Codex too
        new Target { Name="Claude",Owner="Anthropic",Site="claude.ai",Api="api.anthropic.com",Status="status.claude.com" }
    };
}

// The release page is only read after a click, and a package only fetched after another one.
// Without a hash the package can only be fetched by hand.
sealed class Release { public Version Version; public int Size; public string Hash=""; }
static class Updates {
    const string Project="/liberum57/AI-Latch/releases/",File="AI-Latch.exe";
    const int Most=16<<20;
    public const string Page="https://github.com"+Project+"latest";
    public static Release Latest(CancellationToken token) {
        int code;
        string body=ExitCheck.Fetch("api.github.com","/repos/liberum57/AI-Latch/releases/latest",token,out code,65536);
        if(code!=200) throw new InvalidDataException();
        return Parse(body);
    }
    public static Release Parse(string body) {
        Dictionary<string,object> data;
        try { data=new System.Web.Script.Serialization.JavaScriptSerializer().DeserializeObject(body) as Dictionary<string,object>; }
        catch(ArgumentException) { throw new InvalidDataException(); }
        var tag=Regex.Match(Field(data,"tag_name") as string ?? "",@"\Av([0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4})\z");
        if(!tag.Success) throw new InvalidDataException();
        var release=new Release { Version=new Version(tag.Groups[1].Value) };
        foreach(object item in Field(data,"assets") as object[] ?? new object[0]) {
            var asset=item as Dictionary<string,object>;
            if(Field(asset,"name") as string!=File) continue;
            object size=Field(asset,"size");
            var hash=Regex.Match(Field(asset,"digest") as string ?? "",@"\Asha256:([0-9a-f]{64})\z");
            if(!hash.Success || !(size is int) || (int)size<1 || (int)size>Most) continue;
            release.Size=(int)size;
            release.Hash=hash.Groups[1].Value;
        }
        return release;
    }
    static object Field(Dictionary<string,object> data,string name) {
        object value;
        return data!=null && data.TryGetValue(name,out value)?value:null;
    }
    // The hash comes from the same release page. It finds a damaged or mixed-up file, but
    // cannot tell whether the page itself was taken over.
    public static byte[] Download(Release release,CancellationToken token) {
        string next;
        var file=ExitCheck.FetchFile("github.com",Project+"download/v"+release.Version+"/"+File,release.Size,token,out next);
        if(file==null) {
            var place=Storage(next);
            file=ExitCheck.FetchFile(place.Key,place.Value,release.Size,token,out next);
        }
        if(file==null || Hash(new MemoryStream(file))!=release.Hash) throw new InvalidDataException();
        return file;
    }
    // GitHub keeps the files on its own storage host and nowhere else.
    public static KeyValuePair<string,string> Storage(string address) {
        var m=Regex.Match(address,@"\Ahttps://([a-z0-9-]+\.githubusercontent\.com)(/[!-~]*)\z");
        if(!m.Success) throw new InvalidDataException();
        return new KeyValuePair<string,string>(m.Groups[1].Value,m.Groups[2].Value);
    }
    public static string Hash(Stream data) {
        using(var sha=System.Security.Cryptography.SHA256.Create())
            return BitConverter.ToString(sha.ComputeHash(data)).Replace("-","").ToLowerInvariant();
    }
}

// Two ways past a proxy that the web request cannot show. Both only answer "from where", for
// this one question. Neither proves that every lookup or every UDP packet takes the same way.
static class Leaks {
    public const string Stun="stun.cloudflare.com",Names="whoami.ds.akahelp.net";

    // STUN binding request, RFC 8489. The server returns the address it sees.
    public static byte[] Question(byte[] id) {
        var q=new byte[20];
        q[1]=1; q[4]=0x21; q[5]=0x12; q[6]=0xA4; q[7]=0x42;
        Array.Copy(id,0,q,8,12);
        return q;
    }
    public static string Answer(byte[] a,int size,byte[] question) {
        if(size<20 || a[0]!=1 || a[1]!=1) return "";
        for(int i=4;i<20;i++) if(a[i]!=question[i]) return "";
        for(int at=20;at+4<=size;) {
            int type=a[at]<<8|a[at+1],length=a[at+2]<<8|a[at+3];
            if(at+4+length>size) break;
            if(type==0x20 && length==8 && a[at+5]==1) {
                var ip=new byte[4];
                for(int i=0;i<4;i++) ip[i]=(byte)(a[at+8+i]^question[4+i]);
                string text=new IPAddress(ip).ToString();
                return ExitLocation.ValidAddress(text)?text:"";
            }
            at+=4+(length+3&~3);
        }
        return "";
    }

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("dnsapi.dll",CharSet=CharSet.Unicode,ExactSpelling=true)]
    static extern int DnsQuery_W(string name,short type,int options,IntPtr extra,out IntPtr records,IntPtr reserved);
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("dnsapi.dll",ExactSpelling=true)] static extern void DnsFree(IntPtr records,int type);
    // This name answers with the server that asked. Windows sends it like any other lookup.
    public static string Resolver() {
        IntPtr first;
        if(DnsQuery_W(Names,16,8,IntPtr.Zero,out first,IntPtr.Zero)!=0) return ""; // TXT, not from the cache
        try {
            for(IntPtr r=first;r!=IntPtr.Zero;r=Marshal.ReadIntPtr(r)) {
                if(Marshal.ReadInt16(r,16)!=16 || Marshal.ReadInt32(r,32)!=2) continue;
                string key=Marshal.PtrToStringUni(Marshal.ReadIntPtr(r,40)),value=Marshal.PtrToStringUni(Marshal.ReadIntPtr(r,48));
                if(key=="ns" && ExitLocation.ValidAddress(value)) return value;
            }
        } finally { DnsFree(first,1); }
        return "";
    }
}

// Only on explicit request. No WinHTTP proxy, alternate host, redirect,
// certificate override, cookie, user-supplied URL or local settings in the request. The
// services also see the traffic of the applications, so the request does not name this product.
static class ExitCheck {
    const int UnicastInterface=31; // Winsock IP_UNICAST_IF, IPv4 in network byte order
    public static int? AdapterCount() {
        try { int count; Adapter(out count); return count; }
        catch(Exception) { return null; }
    }
    static NetworkInterface Adapter(out int count) {
        count=0;
        NetworkInterface match=null;
        foreach(var n in NetworkInterface.GetAllNetworkInterfaces()) {
            if(!n.Description.StartsWith("Meta Tunnel",StringComparison.Ordinal) ||
               (int)n.NetworkInterfaceType!=53 || n.OperationalStatus!=OperationalStatus.Up) continue;
            ++count;
            match=n;
        }
        return count==1?match:null;
    }
    // Works without protection, so the exit can be checked before turning it on.
    // Every request is bound to this adapter and never retried on another one.
    static NetworkInterface RequireTunnel() {
        int count;
        var nic=Adapter(out count);
        if(nic==null) throw new InvalidOperationException();
        return nic;
    }

    // Share a small pool of workers across checks. The website goes first because
    // the other results have no meaning without its address.
    public static ExitLocation Run(int index,CancellationToken token,Action<ExitLocation> partly=null) {
        token.ThrowIfCancellationRequested();
        var nic=RequireTunnel();
        var target=Target.All[index];
        var total=System.Diagnostics.Stopwatch.StartNew();
        string seen="",country="",status="",udp="",dns="",general="",generalCountry="";
        string[] home={"",""};
        int delay=0,apiDelay=0;
        bool? refused=null;
        Info exit=new Info(),server=new Info(),other=new Info();
        var repute=new Repute();
        object gate=new object(); // for everything above
        Func<ExitLocation> compose=()=> {
            // What the service itself says comes first.
            string land=ExitLocation.ValidCountry(country)?country:exit.Country;
            if(seen=="" || !ExitLocation.ValidCountry(land)) return null;
            var r=ExitLocation.At(seen,land);
            r.General=general; r.GeneralCountry=ExitLocation.ValidCountry(generalCountry)?generalCountry:"";
            r.Home=home[0]; r.HomePlace=home[1];
            r.City=exit.Country==land?exit.City:""; r.Asn=exit.Asn; r.Network=exit.Network;
            r.Udp=udp; r.UdpCountry=udp!="" && udp==seen?land:other.Country; r.UdpNetwork=udp!="" && udp==seen?exit.Network:other.Network;
            r.Dns=dns; r.DnsCountry=server.Country; r.DnsNetwork=server.Network;
            r.Delay=delay; r.ApiDelay=apiDelay; r.Refused=refused; r.Status=status; r.Known=repute;
            return r;
        };
        using(var own=CancellationTokenSource.CreateLinkedTokenSource(token)) try {
            var stop=own.Token;
            var known=new TaskCompletionSource<bool>(); // the service has answered, or never will
            Action tell=()=> {
                ExitLocation now;
                lock(gate) now=compose();
                if(partly!=null && now!=null && !stop.IsCancellationRequested) partly(now);
            };
            Action[] steps={
                ()=> {
                    try {
                        int code;
                        string where;
                        var clock=System.Diagnostics.Stopwatch.StartNew();
                        string body=Get(nic,target.Site,"/cdn-cgi/trace",stop,out code);
                        int took=(int)clock.ElapsedMilliseconds;
                        if(code!=200) return;
                        string ip=TraceAddress(body,target.Site,out where);
                        lock(gate) { delay=took; country=where; seen=ip; }
                    } finally { known.TrySetResult(true); }
                    tell();
                    var found=Describe(nic,seen,stop);
                    lock(gate) exit=found;
                },
                ()=> {
                    int code;
                    string where,body=Brief(nic,"www.cloudflare.com","/cdn-cgi/trace",stop,out code);
                    if(code!=200) return;
                    string ip=TraceAddress(body,"www.cloudflare.com",out where);
                    lock(gate) { generalCountry=where; general=ip; }
                },
                // Through the same adapter. Clash normally sends sites in China out directly.
                ()=> {
                    int code;
                    string body=Brief(nic,Registrar.China,"/json",stop,out code);
                    if(code!=200) return;
                    var found=Registrar.Home(body);
                    lock(gate) home=found;
                },
                ()=> {
                    string ip=Udp(nic,stop);
                    if(ip=="") return;
                    lock(gate) udp=ip;
                    known.Task.Wait(stop);
                    if(ip==seen) return;
                    var found=Describe(nic,ip,stop);
                    lock(gate) other=found;
                },
                ()=> {
                    string ip=Leaks.Resolver();
                    if(ip=="") return;
                    lock(gate) dns=ip;
                    var found=Describe(nic,ip,stop);
                    lock(gate) server=found;
                },
                ()=> {
                    int code;
                    var clock=System.Diagnostics.Stopwatch.StartNew();
                    bool? answer=Refusal(Get(nic,target.Api,"/v1/models",stop,out code),code);
                    int took=(int)clock.ElapsedMilliseconds;
                    lock(gate) { refused=answer; if(answer.HasValue) apiDelay=took; }
                },
                ()=> {
                    int code;
                    string body=Brief(nic,target.Status,"/api/v2/status.json",stop,out code);
                    if(code!=200) return;
                    string found=Regex.Match(body,"\"indicator\"\\s*:\\s*\"(none|minor|major|critical|maintenance)\"").Groups[1].Value;
                    lock(gate) status=found;
                },
                ()=> {
                    known.Task.Wait(stop);
                    if(seen=="") return;
                    int code;
                    string body=Brief(nic,Registrar.Repute,"/v3/"+seen,stop,out code);
                    if(code!=200) return;
                    var found=Registrar.Judge(body,seen);
                    lock(gate) repute=found;
                }
            };
            int next=-1;
            var all=new Task[4];
            for(int i=0;i<all.Length;i++) all[i]=Task.Run(()=> {
                while(!stop.IsCancellationRequested) {
                    int step=Interlocked.Increment(ref next);
                    if(step>=steps.Length) return;
                    Try(steps[step]);
                    if(partly!=null && !stop.IsCancellationRequested) Try(tell);
                }
            });
            if(!known.Task.Wait(10000,token)) throw new TimeoutException();
            if(seen=="") throw new InvalidDataException(); // nothing else says what this service sees
            // A lookup by Windows itself cannot be cancelled. What is missing by then stays unknown.
            Task.WaitAll(all,Math.Max(1,10000-(int)total.ElapsedMilliseconds),token);
            ExitLocation result;
            lock(gate) result=compose();
            if(result==null) throw new InvalidDataException();
            if(RequireTunnel().Id!=nic.Id) throw new InvalidOperationException();
            return result;
        } finally { own.Cancel(); } // closes every socket that is still open
    }
    public static string Fetch(string host,string path,CancellationToken token,out int code,int limit) {
        return Get(RequireTunnel(),host,path,token,out code,limit);
    }
    // Null together with an address when the server points to another place.
    public static byte[] FetchFile(string host,string path,int size,CancellationToken token,out string next) {
        string place="";
        var file=Ask(RequireTunnel(),host,path,token,s=>ReadFile(s,size,out place));
        next=place;
        return file;
    }
    static void Try(Action step) { try { step(); } catch(Exception) { } } // stays "not verified"
    static Info Describe(NetworkInterface nic,string ip,CancellationToken token) {
        if(ip=="") return new Info();
        int code;
        string body=Brief(nic,Registrar.IpInfo,"/"+ip+"/json",token,out code);
        if(code!=200) throw new InvalidDataException(); // it limits free questions per exit address
        return Registrar.Parse(body);
    }
    static string Brief(NetworkInterface nic,string host,string path,CancellationToken token,out int code) {
        using(var limit=CancellationTokenSource.CreateLinkedTokenSource(token)) {
            limit.CancelAfter(3500); // extra detail, not worth a long wait
            return Get(nic,host,path,limit.Token,out code);
        }
    }
    // Without a key the answer is "who are you" (401), unless the territory itself is refused.
    public static bool? Refusal(string body,int code) {
        if(code==401) return false;
        if(code==403 && body.Contains("unsupported_country")) return true;
        return null;
    }
    public static string TraceAddress(string body,string host,out string country) {
        string ip=Regex.Match(body,@"(?m)^ip=([0-9A-Fa-f:.]+)\r?$").Groups[1].Value;
        string domain=Regex.Match(body,@"(?m)^h=([a-z0-9.-]+)\r?$").Groups[1].Value;
        country=Regex.Match(body,@"(?m)^loc=([A-Z]{2})\r?$").Groups[1].Value;
        return domain==host && ExitLocation.ValidAddress(ip)?ip:"";
    }
    static string Udp(NetworkInterface nic,CancellationToken token) {
        IPAddress target;
        using(var socket=Bound(nic,Leaks.Stun,SocketType.Dgram,ProtocolType.Udp,token,out target))
        using(token.Register(()=>socket.Dispose())) {
            socket.ReceiveTimeout=1500;
            socket.Connect(target,3478);
            var question=Leaks.Question(Guid.NewGuid().ToByteArray());
            var answer=new byte[512];
            for(int i=0;i<2;i++) try { // UDP may lose one
                socket.Send(question);
                string ip=Leaks.Answer(answer,socket.Receive(answer),question);
                if(ip!="") return ip;
            } catch(SocketException) { }
        }
        return "";
    }
    // A socket that can only use the virtual adapter.
    static Socket Bound(NetworkInterface nic,string host,SocketType type,ProtocolType protocol,CancellationToken token,out IPAddress target) {
        token.ThrowIfCancellationRequested();
        if(RequireTunnel().Id!=nic.Id) throw new InvalidOperationException();
        int index=nic.GetIPProperties().GetIPv4Properties().Index;
        var local=Array.Find(GetV4(nic),ip=>!IPAddress.IsLoopback(ip));
        if(local==null || index<=0) throw new InvalidOperationException();
        target=Array.Find(Dns.GetHostAddresses(host),ip=>ip.AddressFamily==AddressFamily.InterNetwork);
        if(target==null || IPAddress.IsLoopback(target)) throw new InvalidOperationException();
        token.ThrowIfCancellationRequested();
        if(RequireTunnel().Id!=nic.Id) throw new InvalidOperationException();
        var socket=new Socket(AddressFamily.InterNetwork,type,protocol);
        try {
            socket.SetSocketOption(SocketOptionLevel.IP,(SocketOptionName)UnicastInterface,IPAddress.HostToNetworkOrder(index));
            socket.Bind(new IPEndPoint(local,0));
            return socket;
        } catch { socket.Dispose(); throw; }
    }
    static string Get(NetworkInterface nic,string host,string path,CancellationToken token,out int code,int limit=16384) {
        int answer=0;
        string body=Ask(nic,host,path,token,s=>ReadResponse(s,out answer,limit));
        code=answer;
        return body;
    }
    static T Ask<T>(NetworkInterface nic,string host,string path,CancellationToken token,Func<Stream,T> read) {
        IPAddress target;
        using(var socket=Bound(nic,host,SocketType.Stream,ProtocolType.Tcp,token,out target))
        using(token.Register(()=>socket.Dispose())) {
            socket.SendTimeout=socket.ReceiveTimeout=5000;
            socket.Connect(target,443);
            using(var stream=new SslStream(new NetworkStream(socket))) {
                stream.AuthenticateAsClient(host);
                var get=Encoding.ASCII.GetBytes("GET "+path+" HTTP/1.0\r\nHost: "+
                    host+"\r\nUser-Agent: connection-check/1.0\r\nConnection: close\r\n\r\n");
                stream.Write(get,0,get.Length);
                T result=read(stream);
                token.ThrowIfCancellationRequested();
                if(RequireTunnel().Id!=nic.Id) throw new InvalidOperationException();
                return result;
            }
        }
    }
    static IPAddress[] GetV4(NetworkInterface nic) {
        var list=new List<IPAddress>();
        foreach(var a in nic.GetIPProperties().UnicastAddresses)
            if(a.Address.AddressFamily==AddressFamily.InterNetwork) list.Add(a.Address);
        return list.ToArray();
    }
    public static byte[] ReadFile(Stream stream,int size,out string next) {
        next="";
        var buffer=new byte[size+16384]; // the file and its headers
        int have=0,read;
        while(have<buffer.Length && (read=stream.Read(buffer,have,buffer.Length-have))>0) have+=read;
        string head=Encoding.ASCII.GetString(buffer,0,Math.Min(have,16384));
        int split=head.IndexOf("\r\n\r\n",StringComparison.Ordinal);
        var first=Regex.Match(head,@"\AHTTP/1\.[01] ([1-5][0-9]{2})[ \r]");
        if(split<0 || !first.Success) throw new InvalidDataException();
        head=head.Substring(0,split);
        if(first.Groups[1].Value=="302") {
            next=Regex.Match(head,@"(?im)^Location:[ \t]*(\S+)\r?$").Groups[1].Value;
            return null;
        }
        if(first.Groups[1].Value!="200" || have-split-4!=size) throw new InvalidDataException();
        var file=new byte[size];
        Array.Copy(buffer,split+4,file,0,size);
        return file;
    }
    public static string ReadResponse(Stream stream,out int code,int limit=16384) {
        // HTTP/1.0, Connection: close. Reject partial, redirected or unbounded responses.
        var buffer=new byte[limit];
        int size=0,read;
        while(size<buffer.Length && (read=stream.Read(buffer,size,buffer.Length-size))>0) size+=read;
        string reply=Encoding.UTF8.GetString(buffer,0,size);
        int split=reply.IndexOf("\r\n\r\n",StringComparison.Ordinal);
        var first=Regex.Match(reply,@"\AHTTP/1\.[01] ([1-5][0-9]{2})[ \r]");
        if(size==buffer.Length || split<0 || !first.Success) throw new InvalidDataException();
        code=int.Parse(first.Groups[1].Value);
        if(code/100==3) throw new InvalidDataException();
        string headers=reply.Substring(0,split),body=reply.Substring(split+4);
        var length=Regex.Match(headers,@"(?im)^Content-Length:\s*(\d+)");
        if(length.Success && int.Parse(length.Groups[1].Value)!=Encoding.UTF8.GetByteCount(body))
            throw new InvalidDataException();
        return body;
    }
}
