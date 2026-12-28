using System;
using System.Net;
using System.Net.Sockets;

class Client {
    static bool Reachable(IPAddress address, bool udp) {
        var type = udp ? SocketType.Dgram : SocketType.Stream;
        var protocol = udp ? ProtocolType.Udp : ProtocolType.Tcp;
        using (var receiver = new Socket(address.AddressFamily, type, protocol))
        using (var sender = new Socket(address.AddressFamily, type, protocol)) {
            receiver.Bind(new IPEndPoint(address, 0));
            if (!udp) receiver.Listen(1);
            try {
                sender.Connect(receiver.LocalEndPoint);
                sender.Send(new byte[] { 42 });
                if (!receiver.Poll(600000, SelectMode.SelectRead)) {
                    if (udp) return false;
                    throw new Exception("Listener not ready");
                }
                var data = new byte[1];
                if (udp) return receiver.Receive(data) == 1 && data[0] == 42;
                using (var peer = receiver.Accept()) return peer.Receive(data) == 1 && data[0] == 42;
            } catch (SocketException e) {
                if (e.SocketErrorCode == SocketError.AccessDenied) return false;
                throw;
            }
        }
    }
    // One long-lived connection by name or address. Every input line is one echo round trip.
    static int Talk(string host,int port) {
        using(var c=new TcpClient(AddressFamily.InterNetwork)) {
            c.ReceiveTimeout=c.SendTimeout=3000;
            try {
                c.Connect(host,port);
                var b=new byte[]{69};
                do {
                    c.GetStream().Write(b,0,1);
                    if(c.GetStream().ReadByte()!=69) throw new System.IO.IOException();
                    Console.WriteLine("ok");
                } while(Console.ReadLine()!=null);
                return 0;
            } catch(SocketException e) { Console.WriteLine("closed "+e.SocketErrorCode); }
            catch(System.IO.IOException) { Console.WriteLine("closed"); }
            return 1;
        }
    }
    static IPAddress Physical() {
        foreach(var nic in System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces()) {
            var ip=nic.GetIPProperties();
            if(nic.OperationalStatus!=System.Net.NetworkInformation.OperationalStatus.Up ||
               nic.Description.StartsWith("Meta Tunnel") || ip.GatewayAddresses.Count==0) continue;
            foreach(var a in ip.UnicastAddresses)
                if(a.Address.AddressFamily==AddressFamily.InterNetwork) return a.Address;
        }
        throw new InvalidOperationException("No physical address");
    }
    static int Main(string[] args) {
        if(args.Length==0) { System.Threading.Thread.Sleep(60000); return 0; } // opened as from the Start menu
        if(args[0]=="hold") { Console.ReadLine(); return 0; }
        if(args[0]=="rule") {
            // The lab core maps this synthetic name to a loopback listener.
            using(var c=new TcpClient(AddressFamily.InterNetwork)) {
                c.Connect(IPAddress.Loopback,38650);
                const string host="latch-test.gemini.google.com:38664";
                var query=System.Text.Encoding.ASCII.GetBytes("CONNECT "+host+" HTTP/1.1\r\nHost: "+host+"\r\n\r\n");
                c.GetStream().Write(query,0,query.Length);
                Console.ReadLine();
            }
            return 0;
        }
        if(args[0]=="plain") {
            // udpto never calls connect. *-bound and *-tunnel pick the source address first.
            bool udp=args[1].StartsWith("udp"), to=args[1]=="udpto";
            var ip=IPAddress.Parse(args[2]=="6"?"2001:db8:42::42":"192.0.2.42");
            using(var s=new Socket(ip.AddressFamily,udp?SocketType.Dgram:SocketType.Stream,
                                   udp?ProtocolType.Udp:ProtocolType.Tcp)) {
                s.ReceiveTimeout=s.SendTimeout=5000;
                try {
                    if(args[1].EndsWith("-bound")) s.Bind(new IPEndPoint(Physical(),0));
                    if(args[1].EndsWith("-tunnel")) s.Bind(new IPEndPoint(IPAddress.Parse("198.18.0.1"),0));
                    if(to) s.SendTo(new byte[]{71},new IPEndPoint(ip,38659));
                    else {
                        s.Connect(ip,38659);
                        s.Send(new byte[]{71});
                    }
                    var b=new byte[1];
                    return s.Receive(b)==1 && b[0]==82 ? 0 : 1;
                } catch(SocketException e) {
                    Console.WriteLine("client error "+e.SocketErrorCode);
                    return 1;
                }
            }
        }
        if(args[0]=="reach") {
            using(var s=new TcpClient(AddressFamily.InterNetwork)) {
                try { s.Connect(IPAddress.Loopback,int.Parse(args[1])); return 0; }
                catch(SocketException e) { return e.SocketErrorCode==SocketError.AccessDenied ? 1 : 2; }
            }
        }
        if(args[0]=="storm") {
            // Many attempts from one process. Refusals must stay cheap.
            int ok=0,refused=0,other=0,count=int.Parse(args[3]);
            var samples=new long[count];
            var clock=System.Diagnostics.Stopwatch.StartNew();
            System.Threading.Tasks.Parallel.For(0,count,new System.Threading.Tasks.ParallelOptions{MaxDegreeOfParallelism=64},_=>{
                long started=clock.ElapsedTicks;
                using(var c=new TcpClient(AddressFamily.InterNetwork)) {
                    c.ReceiveTimeout=c.SendTimeout=8000;
                    try {
                        c.Connect(args[1],int.Parse(args[2]));
                        c.GetStream().WriteByte(69);
                        if(c.GetStream().ReadByte()==69) System.Threading.Interlocked.Increment(ref ok);
                        else System.Threading.Interlocked.Increment(ref other);
                    } catch(SocketException e) {
                        if(e.SocketErrorCode==SocketError.AccessDenied) System.Threading.Interlocked.Increment(ref refused);
                        else System.Threading.Interlocked.Increment(ref other);
                    } catch(System.IO.IOException) { System.Threading.Interlocked.Increment(ref other); }
                }
                samples[_]=(clock.ElapsedTicks-started)*1000000/System.Diagnostics.Stopwatch.Frequency;
            });
            clock.Stop();
            Array.Sort(samples);
            Console.WriteLine("ok {0} refused {1} other {2} ms {3} p95_us {4} p99_us {5}",ok,refused,other,clock.ElapsedMilliseconds,
                samples[(count*95-1)/100],samples[(count*99-1)/100]);
            return 0;
        }
        if(args[0]=="talk") return Talk(args[1],int.Parse(args[2]));
        bool expected = args[0] == "pass";
        int failures = 0;
        foreach (var ip in new [] {IPAddress.Loopback, IPAddress.IPv6Loopback})
            foreach (bool udp in new [] { false, true }) {
                bool ok = Reachable(ip, udp);
                Console.WriteLine("{0} {1} delivered={2}", ip.AddressFamily, udp ? "UDP":"TCP", ok);
                if (ok != expected) failures++;
            }
        return failures;
    }
}
