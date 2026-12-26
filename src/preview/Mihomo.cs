using System;
using System.IO;
using System.IO.Pipes;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using System.Security.Principal;
using System.Diagnostics;
using System.Collections.Generic;
using System.Web.Script.Serialization;

static class Mihomo {
    // Read-only local pipe. No token, no TCP fallback, no YAML evaluation.
    static string FindPipe() {
        string file=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
            @"io.github.clash-verge-rev.clash-verge-rev\clash-verge.yaml");
        foreach(string line in File.ReadLines(file)) {
            if(!line.StartsWith("external-controller-pipe:",StringComparison.Ordinal)) continue;
            Match match=Regex.Match(line,@"^external-controller-pipe:\s*\\\\\.\\pipe\\verge-mihomo-(?:sidecar-release|production)-([a-f0-9]{16,128})\s*$");
            if(match.Success) return "verge-mihomo-production-"+match.Groups[1].Value;
        }
        throw new InvalidDataException();
    }
    static Dictionary<string,object> Query(string pipe,string endpoint) {
        using(var p=new NamedPipeClientStream(".",pipe,PipeDirection.InOut,PipeOptions.Asynchronous,TokenImpersonationLevel.Anonymous))
        using(var response=new MemoryStream()) {
            p.Connect(900);
            var bytes=Encoding.ASCII.GetBytes("GET /"+endpoint+" HTTP/1.0\r\nHost: localhost\r\nConnection: close\r\n\r\n");
            if(!p.WriteAsync(bytes,0,bytes.Length).Wait(900)) throw new TimeoutException();
            var buffer=new byte[16384];
            var watch=Stopwatch.StartNew();
            const int limit=4*1024*1024;
            while(true) {
                var read=p.ReadAsync(buffer,0,buffer.Length);
                if(!read.Wait(1600)||watch.ElapsedMilliseconds>3000) throw new TimeoutException();
                if(read.Result==0) break;
                if(response.Length+read.Result>limit) throw new InvalidDataException();
                response.Write(buffer,0,read.Result);
            }
            var text=Encoding.UTF8.GetString(response.GetBuffer(),0,(int)response.Length);
            int pos=text.IndexOf("\r\n\r\n",StringComparison.Ordinal);
            if(pos<0 || !Regex.IsMatch(text,@"^HTTP/1\.[01] 200 ")) throw new InvalidDataException();
            var parser=new JavaScriptSerializer {MaxJsonLength=limit,RecursionLimit=32};
            return (Dictionary<string,object>)parser.DeserializeObject(text.Substring(pos+4));
        }
    }
    public static RouteInfo Evaluate(string mode,bool tun,bool strict,string selected,bool option,
        object[] connections,HashSet<string> paths,HashSet<string>[] groups=null) {
        var info=new RouteInfo();
        if(groups!=null && connections!=null) info.Connections=new int[groups.Length];
        if(connections!=null) foreach(Dictionary<string,object> c in connections) {
            var meta=(Dictionary<string,object>)c["metadata"];
            object source;
            if(!meta.TryGetValue("processPath",out source)||source==null||!paths.Contains((string)source)) continue;
            if(groups!=null) {
                for(int i=0;i<groups.Length;i++) {
                    if(!groups[i].Contains((string)source)) continue;
                    info.Connections[i]++;
                    break;
                }
            }
            object inbound;
            if(meta.TryGetValue("type",out inbound) && String.Equals(inbound as string,"Tun",
                StringComparison.OrdinalIgnoreCase)) info.TunSamples++;
            var chain=(object[])c["chains"];
            if(chain.Contains("DIRECT")) info.Direct++;
            else if(chain.Contains("PROXY")) info.Via++;
            else info.Other++;
        }
        info.State=info.Direct>0?"OBSERVED_DIRECT":mode=="direct"?"DIRECT_MODE":
            !tun?"NO_TUN":mode!="rule"?"OTHER_MODE":!strict?"ROUTING":
            String.IsNullOrEmpty(selected)?"UNKNOWN":selected=="DIRECT"?"DIRECT_GROUP":
            selected=="REJECT"||selected=="REJECT-DROP"?"NO_NODE":option?"OPTION":
            connections==null?"UNKNOWN":info.Other>0?"OTHER_CHAIN":info.Via>0?"OBSERVED_PROXY":"IDLE";
        return info;
    }
    // Inspect the active branch only. Neither aliases nor node names enter reports.
    public static string Resolve(Dictionary<string,object> proxies,out bool option) {
        option=false;
        var seen=new HashSet<string>(StringComparer.Ordinal);
        string name="PROXY";
        for(int depth=0;depth<16;depth++) {
            object entry,all,now;
            if(!seen.Add(name) || !proxies.TryGetValue(name,out entry)) return null;
            var node=(Dictionary<string,object>)entry;
            string type=(string)node["type"];
            if(String.IsNullOrWhiteSpace(type)) return null;
            if(type.Equals("Direct",StringComparison.OrdinalIgnoreCase)) return "DIRECT";
            if(type.StartsWith("Reject",StringComparison.OrdinalIgnoreCase)) return "REJECT";
            if(!node.TryGetValue("all",out all)) {
                if(depth==0 || node.ContainsKey("now")) return null;
                return name;
            }
            var choices=(object[])all;
            if(!node.TryGetValue("now",out now)||!(now is string)||!choices.Contains(now)) return null;
            foreach(string item in choices) {
                object candidate;
                if(item=="DIRECT" || (proxies.TryGetValue(item,out candidate) &&
                    String.Equals((string)((Dictionary<string,object>)candidate)["type"],"Direct",StringComparison.OrdinalIgnoreCase)))
                    option=true;
            }
            name=(string)now;
            if(name=="DIRECT" || name=="REJECT" || name=="REJECT-DROP") return name;
        }
        return null;
    }
    // Light check between full samples. Never clear a warning from a config alone.
    public static string Risk(Dictionary<string,object> core) {
        try {
            string mode=(string)core["mode"];
            if(mode=="direct") return "DIRECT_MODE";
            if(String.IsNullOrEmpty(mode)) return "UNKNOWN";
            if(mode!="rule") return "OTHER_MODE";
            var tun=(Dictionary<string,object>)core["tun"];
            if(!(bool)tun["enable"]) return "NO_TUN";
            if(!(bool)tun["strict-route"] || !(bool)tun["auto-route"]) return "ROUTING";
            return null;
        } catch(Exception) { return "UNKNOWN"; }
    }
    public static string QuickRisk() {
        try { return Risk(Query(FindPipe(),"configs")); }
        catch(Exception) { return "UNKNOWN"; }
    }
    public static RouteInfo Read(HashSet<string> paths,HashSet<string>[] groups) {
        try {
            string pipe=FindPipe();
            var core=Query(pipe,"configs");
            string mode=(string)core["mode"];
            if(mode=="direct") return new RouteInfo{State="DIRECT_MODE"};
            var tun=(Dictionary<string,object>)core["tun"];
            if(!(bool)tun["enable"]) return new RouteInfo{State="NO_TUN"};
            string selected=null;
            bool option=false;
            object[] connections=null;
            try {
                var proxies=(Dictionary<string,object>)Query(pipe,"proxies")["proxies"];
                selected=Resolve(proxies,out option);
            } catch(Exception) {}
            try {connections=(object[])Query(pipe,"connections")["connections"];} catch(Exception) {}
            var result=Evaluate(mode,true,(bool)tun["strict-route"]&&(bool)tun["auto-route"],selected,option,connections,paths,groups);
            result.Adapter=Interfaces.Read(tun);
            return result;
        } catch(Exception) {return new RouteInfo{State="UNKNOWN"};}
    }
}
