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
    static int Main(string[] args) {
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
