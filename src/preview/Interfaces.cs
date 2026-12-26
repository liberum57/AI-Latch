using System;
using System.Collections.Generic;
using System.Net;
using System.Net.NetworkInformation;

// Observations only. Names and addresses are not sufficient to grant trust.
static class Interfaces {
    public static bool Candidate(IPAddress ip) {
        byte[] b=ip.GetAddressBytes();
        if(b.Length==4)
            return b[2]==0 && b[3]<4 && ((b[0]==198 && b[1]==18) ||
                (b[0]==172 && (b[1]==18 || b[1]==19)));
        byte[] prefix=IPAddress.Parse("fdfe:dcba:9876::").GetAddressBytes();
        for(int i=0;i<15;i++) if(b[i]!=prefix[i]) return false;
        return b[15]<4;
    }
    public static string Inspect(string expected,IPAddress ip,IEnumerable<KeyValuePair<string,IPAddress>> addresses) {
        if(String.IsNullOrWhiteSpace(expected) || ip==null) return "UNKNOWN";
        bool found=false;
        foreach(var entry in addresses) {
            if(!String.Equals(entry.Key,expected,StringComparison.OrdinalIgnoreCase)) {
                if(Candidate(entry.Value) || ip.Equals(entry.Value)) return "CONFLICT";
            } else if(ip.Equals(entry.Value)) found=true;
        }
        return found ? (Candidate(ip)?"CONSISTENT":"OUTSIDE") : "MISSING";
    }
    public static string Read(Dictionary<string,object> tun) {
        try {
            var expected=(string)tun["device"];
            var cidrs=(object[])tun["inet4-address"];
            if(cidrs.Length!=1) return "UNKNOWN";
            var ip=IPAddress.Parse(((string)cidrs[0]).Split('/')[0]);
            var active=new List<KeyValuePair<string,IPAddress>>();
            foreach(var nic in NetworkInterface.GetAllNetworkInterfaces()) {
                if(nic.OperationalStatus!=OperationalStatus.Up) continue;
                foreach(var addr in nic.GetIPProperties().UnicastAddresses)
                    active.Add(new KeyValuePair<string,IPAddress>(nic.Name,addr.Address));
            }
            return Inspect(expected,ip,active);
        } catch(Exception) { return "UNKNOWN"; }
    }
}
