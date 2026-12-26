using System;
using System.IO;
using System.Collections.Generic;

// Pure planning. Never reads user files, writes a profile or activates a rule.
// Call only with paths already collected from the selected application roots.
static class PathRules {
    public static string[] ForPrivate(IEnumerable<string> paths) {
        var rules=new List<string>();
        var seen=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach(string path in paths) {
            if(String.IsNullOrEmpty(path) || path.Length<7 || path[1]!=':' || path[2]!='\\' ||
               !((path[0]>='A' && path[0]<='Z') || (path[0]>='a' && path[0]<='z')) ||
               !path.EndsWith(".exe",StringComparison.OrdinalIgnoreCase) ||
               path.IndexOfAny(new[]{',','/','*','?','"','<','>','|','\u2028','\u2029'})>=0 ||
               path.IndexOf(':',2)>=0)
                throw new InvalidDataException("Unsupported executable path");
            foreach(char c in path)
                if(Char.IsControl(c)) throw new InvalidDataException("Invalid path character");
            foreach(string segment in path.Substring(3).Split('\\'))
                if(segment.Length==0 || segment.EndsWith(" ") || segment.EndsWith("."))
                    throw new InvalidDataException("Ambiguous path segment");
            if(seen.Add(path)) rules.Add("  - 'PROCESS-PATH,"+path.Replace("'","''")+",Private'");
        }
        if(rules.Count==0) throw new InvalidDataException("Empty application plan");
        return rules.ToArray();
    }
}
