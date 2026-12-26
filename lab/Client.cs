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
    // Bind both source and interface. Only the isolated test prefixes are used.
    static int Probe(int index) {
        if(index<=0 || Environment.GetEnvironmentVariable("RUNNER_ENVIRONMENT")!="github-hosted") return 2;
        foreach(bool ipv6 in new[]{false,true})
        foreach(bool udp in new[]{false,true}) {
            var local=IPAddress.Parse(ipv6?"2001:db8:1::1":"192.0.2.1");
            var peer=IPAddress.Parse(ipv6?"2001:db8:1::2":"192.0.2.2");
            using(var s=new Socket(local.AddressFamily,udp?SocketType.Dgram:SocketType.Stream,
                                    udp?ProtocolType.Udp:ProtocolType.Tcp)) {
                s.SetSocketOption(ipv6?SocketOptionLevel.IPv6:SocketOptionLevel.IP,
                    (SocketOptionName)31,ipv6?index:IPAddress.HostToNetworkOrder(index));
                s.Bind(new IPEndPoint(local,0));
                s.Blocking=false;
                try {
                    s.Connect(new IPEndPoint(peer,38641));
                    if(udp) s.Send(new byte[]{42});
                } catch(SocketException e) {
                    if(e.SocketErrorCode!=SocketError.AccessDenied &&
                       (udp||e.SocketErrorCode!=SocketError.WouldBlock)) throw;
                }
                System.Threading.Thread.Sleep(100);
            }
        }
        return 0;
    }
    // Maintain one flow across policy changes. Only the receiver decides delivery.
    static int StreamProbe(string mode) {
        bool udp=mode=="udp";
        using(var s=new Socket(AddressFamily.InterNetwork,udp?SocketType.Dgram:SocketType.Stream,
                               udp?ProtocolType.Udp:ProtocolType.Tcp)) {
            s.ReceiveTimeout=s.SendTimeout=3000;
            s.Connect(IPAddress.Loopback,udp?38655:mode=="pin"?38654:38650);
            if(!udp) {
                s.Send(System.Text.Encoding.ASCII.GetBytes("CONNECT 127.0.0.1:38652 HTTP/1.1\r\nHost: 127.0.0.1:38652\r\n\r\n"));
                string line="";
                var b=new byte[1];
                while(!line.EndsWith("\r\n\r\n")) {
                    if(s.Receive(b)!=1 || line.Length>2048) return 2;
                    line+=(char)b[0];
                }
                if(!line.Contains(" 200 ")) return 3;
            }
            string cmd;
            while((cmd=Console.ReadLine())!=null) {
                if(cmd=="read") {
                    s.ReceiveTimeout=1200;
                    try {
                        var one=new byte[1];
                        Console.WriteLine(s.Receive(one)==1?"received "+(char)one[0]:"closed");
                    } catch(SocketException e) {
                        if(e.SocketErrorCode!=SocketError.TimedOut && e.SocketErrorCode!=SocketError.AccessDenied &&
                           e.SocketErrorCode!=SocketError.ConnectionReset && e.SocketErrorCode!=SocketError.ConnectionAborted &&
                           e.SocketErrorCode!=SocketError.Shutdown) throw;
                        Console.WriteLine("closed");
                    }
                    continue;
                }
                try {
                    if(s.Send(System.Text.Encoding.ASCII.GetBytes(cmd))!=cmd.Length) return 4;
                } catch(SocketException e) {
                    if(e.SocketErrorCode!=SocketError.AccessDenied && e.SocketErrorCode!=SocketError.ConnectionReset &&
                       e.SocketErrorCode!=SocketError.ConnectionAborted && e.SocketErrorCode!=SocketError.Shutdown)
                        throw;
                }
                Console.WriteLine("attempted "+cmd);
            }
            return 0;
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
    static int Pull(string host,int port,int mib) {
        using(var c=new TcpClient(AddressFamily.InterNetwork)) {
            c.ReceiveTimeout=10000;
            c.Connect(host,port);
            c.GetStream().Write(new byte[]{80,(byte)mib},0,2);
            var b=new byte[65536];
            long left=(long)mib<<20;
            var clock=System.Diagnostics.Stopwatch.StartNew();
            while(left>0) {
                int n=c.GetStream().Read(b,0,b.Length);
                if(n<=0) return 1;
                left-=n;
            }
            Console.WriteLine("{0:n0} MiB/s",mib/clock.Elapsed.TotalSeconds);
            return 0;
        }
    }
    static IPAddress Physical() {
        foreach(var nic in System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces()) {
            var ip=nic.GetIPProperties();
            if(nic.OperationalStatus!=System.Net.NetworkInformation.OperationalStatus.Up ||
               nic.Name.StartsWith("Lab") || nic.Name=="AI-Guard" || ip.GatewayAddresses.Count==0) continue;
            foreach(var a in ip.UnicastAddresses)
                if(a.Address.AddressFamily==AddressFamily.InterNetwork) return a.Address;
        }
        throw new InvalidOperationException("No physical address");
    }
    static int Main(string[] args) {
        if(args[0]=="listen-test") {
            var address=args[1]=="4"?IPAddress.Loopback:args[1]=="6"?IPAddress.IPv6Any:IPAddress.Any;
            var listener=new TcpListener(address,38654);
            listener.Server.ExclusiveAddressUse=true;
            try {
                listener.Start();
                listener.Stop();
                return 0;
            } catch(SocketException e) {return e.SocketErrorCode==SocketError.AccessDenied?1:2;}
        }
        if(args[0]=="server") {
            var listener=new TcpListener(IPAddress.Loopback,38654);
            listener.Server.ExclusiveAddressUse=true;
            listener.Start();
            for(;;) using(var peer=listener.AcceptTcpClient()) {
                try {peer.GetStream().WriteByte(71);} catch(System.IO.IOException) {}
            }
        }
        if(args[0]=="probe") {
            using(var s=new TcpClient(AddressFamily.InterNetwork)) {
                s.ReceiveTimeout=1500;
                try {
                    s.Connect(IPAddress.Loopback,int.Parse(args[1]));
                    return s.GetStream().ReadByte()==71 ? 0:3;
                } catch(SocketException e) {return e.SocketErrorCode==SocketError.AccessDenied ? 1:2;}
            }
        }
        if(args[0]=="plain") {
            // udpto never calls connect. *-bound picks the physical source address first.
            bool udp=args[1].StartsWith("udp"), to=args[1]=="udpto";
            var ip=IPAddress.Parse(args[2]=="6"?"2001:db8:42::42":"192.0.2.42");
            using(var s=new Socket(ip.AddressFamily,udp?SocketType.Dgram:SocketType.Stream,
                                   udp?ProtocolType.Udp:ProtocolType.Tcp)) {
                s.ReceiveTimeout=s.SendTimeout=5000;
                try {
                    if(args[1].EndsWith("-bound")) s.Bind(new IPEndPoint(Physical(),0));
                    if(args[1].EndsWith("-entry")) s.Bind(new IPEndPoint(IPAddress.Parse("198.19.255.1"),0));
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
        if(args[0]=="talk") return Talk(args[1],int.Parse(args[2]));
        if(args[0]=="pull") return Pull(args[1],int.Parse(args[2]),int.Parse(args[3]));
        if(args[0]=="stream") return StreamProbe(args[1]);
        if(args.Length==2 && args[0]=="tun") return Probe(int.Parse(args[1]));
        if(args[0]=="ingress") {
            bool blocked=args[1]=="block";
            using(var socket=new TcpClient(AddressFamily.InterNetwork)) {
                try {
                    socket.Connect(IPAddress.Loopback,args.Length==3?(args[2]=="dedicated"?38654:38652):38650);
                    return blocked?1:0;
                } catch(SocketException e) {
                    if(e.SocketErrorCode!=SocketError.AccessDenied) throw;
                    return blocked?0:1;
                }
            }
        }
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
