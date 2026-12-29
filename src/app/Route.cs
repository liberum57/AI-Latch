using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Pipes;
using System.Security.Principal;
using System.Text;
using System.Web.Script.Serialization;

// Does Clash itself send an AI application out directly? The rules of AI Latch end at the virtual
// adapter, so only Clash knows. Asked over the local pipe of its core, which needs no password
// and no network. Read only. The answer stays in memory and nothing of it is shown or kept
// beyond "direct or not". Null when there is no such pipe: unknown is not reported as fine or bad.
sealed class Route {
    public readonly bool All; // Clash is in Direct mode
    readonly bool[] apps;
    Route(bool all,bool[] direct) { All=all; apps=direct; }
    public bool CanCache { get { return !All && !Array.Exists(apps,x=>x); } }
    public bool Direct(int index) { return All || apps[index]; }
    public static bool Same(Route a,Route b) {
        if(a==null || b==null) return a==b;
        for(int i=0;i<Programs.Count;i++) if(a.apps[i]!=b.apps[i]) return false;
        return a.All==b.All;
    }

    // Only the services themselves. A rule that sends a local mirror out directly is normal.
    static readonly string[][] Services={
        new[] { "openai.com","chatgpt.com","oaistatic.com","oaiusercontent.com" },
        new[] { "anthropic.com","claude.ai","claude.com","claudeusercontent.com" },
        new[] { "gemini.google.com","accounts.google.com","generativelanguage.googleapis.com" },
        new[] { "antigravity.google","accounts.google.com","generativelanguage.googleapis.com","cloudcode-pa.googleapis.com" }
    };
    static bool Belongs(int index,string host) {
        host=host.TrimEnd('.');
        return Array.Exists(Services[index],x=>host.Equals(x,StringComparison.OrdinalIgnoreCase) ||
            host.EndsWith("."+x,StringComparison.OrdinalIgnoreCase));
    }
    static string Value(Dictionary<string,object> from,string name) {
        object value;
        return from.TryGetValue(name,out value)?value as string ?? "":"";
    }
    // Null when this core does not run the virtual adapter.
    public static Route Parse(string settings,string connections) {
        var reader=new JavaScriptSerializer { MaxJsonLength=Most };
        var all=(Dictionary<string,object>)reader.DeserializeObject(settings);
        object tun,on,list;
        var adapter=all.TryGetValue("tun",out tun)?tun as Dictionary<string,object>:null;
        if(adapter==null || !adapter.TryGetValue("enable",out on) || !Object.Equals(on,true)) return null;
        var mode=Value(all,"mode").ToLowerInvariant();
        if(mode!="rule" && mode!="global" && mode!="direct") return null;
        var direct=new bool[Programs.Count];
        if(connections!=null) {
            var rows=reader.DeserializeObject(connections) as Dictionary<string,object>;
            if(rows==null || !rows.TryGetValue("connections",out list)) return null;
            if(list!=null)
            foreach(Dictionary<string,object> one in (object[])list) {
                var data=(Dictionary<string,object>)one["metadata"];
                var chain=one["chains"] as object[]; // the way out comes first
                if(chain==null || chain.Length==0 || !Object.Equals(chain[0],"DIRECT") && !Object.Equals(chain[0],"COMPATIBLE")) continue;
                string program=Value(data,"process"),host=Value(data,"host");
                if(program.EndsWith(".exe",StringComparison.OrdinalIgnoreCase)) program=program.Substring(0,program.Length-4);
                int index=Programs.Which(program);
                if(index>=0 && Belongs(index,host!=""?host:Value(data,"sniffHost"))) direct[index]=true;
            }
        }
        return new Route(mode=="direct",direct);
    }

    const int Most=8<<20,Wait=1500;
    static readonly object gate=new object();
    static Route last;
    static string preferred;
    static readonly System.Diagnostics.Stopwatch clock=System.Diagnostics.Stopwatch.StartNew();
    static long until;
    static bool missed; // one silent moment, not reported yet
    // Both calls share a monotonic deadline. Every pipe has its own share of the time, so one
    // that hangs cannot hide the others.
    public static Route Probe(string name,int share) { return Probe(name,clock.ElapsedMilliseconds+share); }
    static Route Probe(string name,long end) {
        try {
            string settings=Get(name,"/configs",end);
            var mode=Parse(settings,null);
            if(mode==null || mode.All) return mode;
            return Parse(settings,Get(name,"/connections",end));
        } catch(Exception) { return null; }
    }
    public static Route Read() {
        lock(gate) {
            long now=clock.ElapsedMilliseconds;
            if(last!=null && now<until) return last;
            long end=now+Wait;
            Route found=preferred==null?null:Probe(preferred,now+900);
            if(found==null && clock.ElapsedMilliseconds<end) try {
                foreach(string path in Directory.EnumerateFiles(@"\\.\pipe\")) {
                    if(clock.ElapsedMilliseconds>=end) break;
                    string name=path.Substring(9);
                    if(name==preferred || name.IndexOf("mihomo",StringComparison.OrdinalIgnoreCase)<0) continue;
                    found=Probe(name,Math.Min(end,clock.ElapsedMilliseconds+500));
                    if(found!=null) { preferred=name; break; }
                }
            } catch(Exception) { } // pipe enumeration is optional
            if(found!=null) missed=false;
            else {
                preferred=null;
                until=0;
                // Asked again in a few seconds, before a busy core turns everything red.
                if(last!=null && last.CanCache && !missed) { missed=true; return last; }
            }
            last=found;
            until=found!=null && found.CanCache?now+4000:0;
            return found;
        }
    }
    static string Get(string name,string what,long end) {
        // Whoever made the pipe learns who asks, but cannot act on behalf of this user.
        using(var pipe=new NamedPipeClientStream(".",name,PipeDirection.InOut,PipeOptions.Asynchronous,TokenImpersonationLevel.Identification))
        using(var all=new MemoryStream()) {
            long left=end-clock.ElapsedMilliseconds;
            if(left<=0) throw new System.TimeoutException();
            pipe.Connect((int)Math.Min(300,left));
            var ask=Encoding.ASCII.GetBytes("GET "+what+" HTTP/1.0\r\nHost: localhost\r\n\r\n");
            pipe.EndWrite(InTime(pipe.BeginWrite(ask,0,ask.Length,null,null),end));
            var part=new byte[32768];
            for(;;) {
                int n=pipe.EndRead(InTime(pipe.BeginRead(part,0,part.Length,null,null),end));
                if(n==0) break;
                all.Write(part,0,n);
                if(all.Length>Most) throw new InvalidDataException();
            }
            string answer=Encoding.UTF8.GetString(all.GetBuffer(),0,(int)all.Length);
            int body=answer.IndexOf("\r\n\r\n",StringComparison.Ordinal);
            if(body<0 || !answer.StartsWith("HTTP/1.0 200",StringComparison.Ordinal) && !answer.StartsWith("HTTP/1.1 200",StringComparison.Ordinal))
                throw new InvalidDataException();
            return answer.Substring(body+4);
        }
    }
    static IAsyncResult InTime(IAsyncResult work,long end) {
        long left=end-clock.ElapsedMilliseconds;
        if(!work.IsCompleted && (left<=0 || !work.AsyncWaitHandle.WaitOne((int)Math.Min(left,Wait)))) throw new System.TimeoutException();
        return work;
    }
}
