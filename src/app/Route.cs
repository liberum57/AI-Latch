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
        var direct=new bool[Programs.Count];
        if(connections!=null && ((Dictionary<string,object>)reader.DeserializeObject(connections)).TryGetValue("connections",out list) && list!=null)
            foreach(Dictionary<string,object> one in (object[])list) {
                var data=(Dictionary<string,object>)one["metadata"];
                var chain=one["chains"] as object[]; // the way out comes first
                if(chain==null || chain.Length==0 || !Object.Equals(chain[0],"DIRECT")) continue;
                string program=Value(data,"process"),host=Value(data,"host");
                if(program.EndsWith(".exe",StringComparison.OrdinalIgnoreCase)) program=program.Substring(0,program.Length-4);
                int index=Programs.Which(program);
                if(index>=0 && Belongs(index,host!=""?host:Value(data,"sniffHost"))) direct[index]=true;
            }
        return new Route(Value(all,"mode").Equals("direct",StringComparison.OrdinalIgnoreCase),direct);
    }

    const int Most=8<<20,Wait=1500;
    static readonly object gate=new object();
    static Route last;
    static bool detailed;
    static DateTime until;
    // details: an AI application is running, so look at the connections too. Takes a moment, not for the window thread.
    public static Route Read(bool details) {
        lock(gate) {
            var now=DateTime.UtcNow;
            if(now<until && until-now<TimeSpan.FromSeconds(10) && (detailed || !details)) return last;
            Route found=null;
            try {
                foreach(string path in Directory.GetFiles(@"\\.\pipe\")) {
                    string name=path.Substring(9);
                    if(name.IndexOf("mihomo",StringComparison.OrdinalIgnoreCase)<0) continue;
                    try { found=Parse(Get(name,"/configs"),details?Get(name,"/connections"):null); } catch(Exception) { }
                    if(found!=null) break;
                }
            } catch(Exception) { } // the list of pipes could not be read
            last=found; detailed=details; until=DateTime.UtcNow.AddSeconds(9);
            return found;
        }
    }
    static string Get(string name,string what) {
        // Whoever made the pipe learns who asks, but cannot act on behalf of this user.
        using(var pipe=new NamedPipeClientStream(".",name,PipeDirection.InOut,PipeOptions.Asynchronous,TokenImpersonationLevel.Identification))
        using(var all=new MemoryStream()) {
            var end=DateTime.UtcNow.AddMilliseconds(Wait);
            pipe.Connect(300);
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
    static IAsyncResult InTime(IAsyncResult work,DateTime end) {
        double left=(end-DateTime.UtcNow).TotalMilliseconds;
        if(!work.IsCompleted && (left<=0 || !work.AsyncWaitHandle.WaitOne((int)Math.Min(left,Wait)))) throw new System.TimeoutException();
        return work;
    }
}
