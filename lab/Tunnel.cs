using System;
using System.ComponentModel;
using System.Net;
using System.Runtime.InteropServices;

// Only loaded from a fresh hosted runner directory containing the pinned Wintun DLL.
class Tunnel {
    [DllImport("wintun.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)]
    static extern IntPtr WintunCreateAdapter(string name,string type,IntPtr id);
    [DllImport("wintun.dll")] static extern void WintunGetAdapterLUID(IntPtr adapter,out ulong luid);
    [DllImport("iphlpapi.dll")] static extern uint ConvertInterfaceLuidToIndex(ref ulong luid,out uint index);
    [DllImport("wintun.dll",SetLastError=true)] static extern IntPtr WintunStartSession(IntPtr adapter,uint capacity);
    [DllImport("wintun.dll",SetLastError=true)] static extern IntPtr WintunReceivePacket(IntPtr session,out uint size);
    [DllImport("wintun.dll")] static extern void WintunReleaseReceivePacket(IntPtr session,IntPtr packet);
    [DllImport("wintun.dll")] static extern void WintunEndSession(IntPtr session);
    [DllImport("wintun.dll")] static extern void WintunCloseAdapter(IntPtr adapter);
    static readonly byte[] peer4=IPAddress.Parse("192.0.2.2").GetAddressBytes();
    static readonly byte[] peer6=IPAddress.Parse("2001:db8:1::2").GetAddressBytes();
    static int Classify(IntPtr packet,uint size) {
        if(size<24) return 0;
        int version=Marshal.ReadByte(packet)>>4;
        if(version!=4 && version!=6) return 0;
        bool v6=version==6;
        int header=v6?40:(Marshal.ReadByte(packet)&15)*4;
        if(header<20 || size<header+4) return 0;
        var peer=v6?peer6:peer4;
        for(int i=0;i<peer.Length;i++)
            if(Marshal.ReadByte(packet,(v6?24:16)+i)!=peer[i]) return 0;
        int protocol=Marshal.ReadByte(packet,v6?6:9);
        int port=(Marshal.ReadByte(packet,header+2)<<8)+Marshal.ReadByte(packet,header+3);
        if(port!=38641) return 0;
        if(protocol==6 && size>=header+14 && (Marshal.ReadByte(packet,header+13)&2)!=0) return v6?4:1;
        if(protocol==17) return v6?8:2;
        return 0;
    }
    static int Main() {
        if(Environment.GetEnvironmentVariable("RUNNER_ENVIRONMENT")!="github-hosted" ||
            Environment.GetEnvironmentVariable("GITHUB_ACTIONS")!="true") return 2;
        var adapter=WintunCreateAdapter("GuardLab"+Guid.NewGuid().ToString("N").Substring(0,8),"GuardLab",IntPtr.Zero);
        if(adapter==IntPtr.Zero) throw new Win32Exception();
        IntPtr session=IntPtr.Zero;
        try {
            ulong luid; uint index;
            WintunGetAdapterLUID(adapter,out luid);
            if(ConvertInterfaceLuidToIndex(ref luid,out index)!=0) return 3;
            session=WintunStartSession(adapter,0x400000);
            if(session==IntPtr.Zero) throw new Win32Exception();
            Console.WriteLine(index);
            while(Console.ReadLine()=="read") {
                int mask=0;
                for(;;) {
                    uint size;
                    var packet=WintunReceivePacket(session,out size);
                    if(packet==IntPtr.Zero) {
                        int err=Marshal.GetLastWin32Error();
                        if(err!=259) throw new Win32Exception(err);
                        break;
                    }
                    try { mask|=Classify(packet,size); }
                    finally { WintunReleaseReceivePacket(session,packet); }
                }
                Console.WriteLine(mask);
            }
            return 0;
        } finally {
            if(session!=IntPtr.Zero) WintunEndSession(session);
            WintunCloseAdapter(adapter);
        }
    }
}
