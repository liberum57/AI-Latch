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
    static int Main(string[] args) {
        if(args.Length==2 && args[0]=="tun") return Probe(int.Parse(args[1]));
        if(args[0]=="ingress") {
            bool blocked=args[1]=="block";
            using(var socket=new TcpClient(AddressFamily.InterNetwork)) {
                try {
                    socket.Connect(IPAddress.Loopback,38650);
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
