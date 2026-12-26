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

class ExitLocation {
    public string Address,Country,Zone,WindowsZone,Locale;
    public string City="",Network="",Asn="",Type="",Chat="",Claude="";
    public DateTime When;

    public static bool ValidAddress(string value) {
        IPAddress address;
        return IPAddress.TryParse(value,out address) && !IPAddress.IsLoopback(address) &&
            address.ToString().Equals(value,StringComparison.OrdinalIgnoreCase) && !value.Contains("%");
    }
    public static string Display(string ip,bool reveal) {
        if(String.IsNullOrEmpty(ip)) return "—";
        if(reveal) return ip;
        if(ip.Contains(":")) return ip.Split(':')[0]+":••••";
        return ip.Substring(0,ip.IndexOf('.'))+".•••.•••.•••";
    }
    static string Field(Dictionary<string,object> data,string key) {
        object value;
        if(!data.TryGetValue(key,out value) || value==null) return "";
        var s=value.ToString().Trim();
        return s.Length<=80 && !Regex.IsMatch(s,@"[\p{Cc}\p{Cf}]")?s:"";
    }

    // Windows supplies both the time-zone mapping and likely language for a territory.
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("icu.dll",CharSet=CharSet.Unicode,ExactSpelling=true)]
    static extern int ucal_getWindowsTimeZoneID(string id,int length,StringBuilder win,int capacity,ref int error);
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("icu.dll",CharSet=CharSet.Ansi,ExactSpelling=true)]
    static extern int uloc_addLikelySubtags(string id,StringBuilder result,int capacity,ref int error);

    public static ExitLocation Parse(string json) {
        var data=new JavaScriptSerializer { MaxJsonLength=8192,RecursionLimit=8 }
            .Deserialize<Dictionary<string,object>>(json);
        if(data==null || !data.ContainsKey("success") || !Object.Equals(data["success"],true))
            throw new InvalidDataException();
        string country=data["country_code"] as string,ip=data["ip"] as string;
        string zone=((Dictionary<string,object>)data["timezone"])["id"] as string;
        if(!ValidAddress(ip) ||
           !Regex.IsMatch(country,@"\A[A-Z]{2}\z") || !Regex.IsMatch(zone,@"\A[A-Za-z0-9_+/-]{1,70}\z"))
            throw new InvalidDataException();
        new RegionInfo(country); // Reject unrecognised territory codes.
        var found=new ExitLocation { Address=ip,Country=country,Zone=zone,When=DateTime.Now };
        found.City=Field(data,"city");
        object connection;
        if(data.TryGetValue("connection",out connection) && connection is Dictionary<string,object>) {
            var c=(Dictionary<string,object>)connection;
            found.Network=Field(c,"isp");
            string asn=Field(c,"asn");
            if(Regex.IsMatch(asn,@"^[0-9]{1,10}$")) found.Asn="AS"+asn;
            found.Type=Field(c,"type");
        }
        var text=new StringBuilder(128);
        int error=0;
        if(ucal_getWindowsTimeZoneID(zone,zone.Length,text,text.Capacity,ref error)>0 && error<=0)
            found.WindowsZone=text.ToString();
        error=0;
        text.Clear();
        if(uloc_addLikelySubtags("und_"+country,text,text.Capacity,ref error)>0 && error<=0) {
            string[] parts=text.ToString().Split('_');
            if(parts.Length==3 && parts[2]==country) found.Locale=parts[0]+"-"+country;
        }
        return found;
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

// Only on explicit request. No WinHTTP proxy, alternate host, redirect,
// certificate override, cookie, user-supplied URL or local settings in the request.
static class ExitCheck {
    const int UnicastInterface=31; // Winsock IP_UNICAST_IF, IPv4 in network byte order
    public static NetworkInterface Adapter() {
        NetworkInterface match=null;
        foreach(var n in NetworkInterface.GetAllNetworkInterfaces()) {
            if(!n.Description.StartsWith("Meta Tunnel",StringComparison.Ordinal) ||
               (int)n.NetworkInterfaceType!=53 || n.OperationalStatus!=OperationalStatus.Up) continue;
            if(match!=null) return null;
            match=n;
        }
        return match;
    }
    static NetworkInterface RequireTunnel() {
        if(State.Read().Kind!=Kind.Protected) throw new InvalidOperationException();
        var nic=Adapter();
        if(nic==null) throw new InvalidOperationException();
        return nic;
    }

    public static ExitLocation Run(CancellationToken token) {
        token.ThrowIfCancellationRequested();
        var nic=RequireTunnel();
        string id=nic.Id;
        var result=ExitLocation.Parse(Get(nic,"ipwho.is","/?fields=success,ip,country_code,city,timezone,connection",token));
        // Both endpoints are optional. Neither can vouch for a desktop app's route.
        Parallel.Invoke(
            ()=>result.Chat=Trace(nic,"chatgpt.com",token),
            ()=>result.Claude=Trace(nic,"claude.ai",token));
        if(RequireTunnel().Id!=id) throw new InvalidOperationException();
        return result;
    }
    static string Trace(NetworkInterface nic,string host,CancellationToken token) {
        try { return TraceAddress(Get(nic,host,"/cdn-cgi/trace",token),host); }
        catch(Exception) { return ""; }
    }
    public static string TraceAddress(string body,string host) {
        string ip=Regex.Match(body,@"(?m)^ip=([0-9A-Fa-f:.]+)\r?$").Groups[1].Value;
        string domain=Regex.Match(body,@"(?m)^h=([a-z0-9.-]+)\r?$").Groups[1].Value;
        return domain==host && ExitLocation.ValidAddress(ip)?ip:"";
    }
    static string Get(NetworkInterface nic,string host,string path,CancellationToken token) {
        token.ThrowIfCancellationRequested();
        if(RequireTunnel().Id!=nic.Id) throw new InvalidOperationException();
        int index=nic.GetIPProperties().GetIPv4Properties().Index;
        var local=Array.Find(GetV4(nic),ip=>!IPAddress.IsLoopback(ip));
        if(local==null || index<=0) throw new InvalidOperationException();
        var target=Array.Find(Dns.GetHostAddresses(host),ip=>ip.AddressFamily==AddressFamily.InterNetwork);
        if(target==null || IPAddress.IsLoopback(target)) throw new InvalidOperationException();
        token.ThrowIfCancellationRequested();
        if(RequireTunnel().Id!=nic.Id) throw new InvalidOperationException();
        using(var socket=new Socket(AddressFamily.InterNetwork,SocketType.Stream,ProtocolType.Tcp))
        using(token.Register(()=>socket.Dispose())) {
            socket.SendTimeout=socket.ReceiveTimeout=5000;
            socket.SetSocketOption(SocketOptionLevel.IP,(SocketOptionName)UnicastInterface,IPAddress.HostToNetworkOrder(index));
            socket.Bind(new IPEndPoint(local,0));
            socket.Connect(target,443);
            using(var stream=new SslStream(new NetworkStream(socket))) {
                stream.AuthenticateAsClient(host);
                var get=Encoding.ASCII.GetBytes("GET "+path+" HTTP/1.0\r\nHost: "+
                    host+"\r\nUser-Agent: AI-TUN-Guard/1.1\r\nConnection: close\r\n\r\n");
                stream.Write(get,0,get.Length);
                string result=ReadResponse(stream);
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
    public static string ReadResponse(Stream stream) {
        // HTTP/1.0, Connection: close. Reject partial, redirected or unbounded responses.
        var buffer=new byte[16384];
        int size=0,read;
        while(size<buffer.Length && (read=stream.Read(buffer,size,buffer.Length-size))>0) size+=read;
        string reply=Encoding.UTF8.GetString(buffer,0,size);
        int split=reply.IndexOf("\r\n\r\n",StringComparison.Ordinal);
        if(size==buffer.Length || split<0 || !Regex.IsMatch(reply,@"\AHTTP/1\.[01] 200 ")) throw new InvalidDataException();
        string headers=reply.Substring(0,split),body=reply.Substring(split+4);
        var length=Regex.Match(headers,@"(?im)^Content-Length:\s*(\d+)");
        if(length.Success && int.Parse(length.Groups[1].Value)!=Encoding.UTF8.GetByteCount(body))
            throw new InvalidDataException();
        return body;
    }
}
