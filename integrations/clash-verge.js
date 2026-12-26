// AI-TUN-Guard: dedicated entry for Clash Verge Rev and other Mihomo clients.
// Call addGuardEntry(config) at the end of main() in the Global Extend Script.
// It adds one more virtual adapter to the core that is already running. Only the
// protected applications are routed there, and the bound policy applies in Rule,
// Global and Direct mode alike. The address avoids 172.16.0.0/12, which Docker,
// WSL and Hyper-V pick from at random; a clash would keep the entry from starting.
function addGuardEntry(config, preferred, address) {
  const ENTRY = "AI-Guard";
  const groups = config["proxy-groups"] || (config["proxy-groups"] = []);
  const byName = Object.create(null);
  groups.forEach(function (g) { byName[g.name] = g; });
  const nodes = Object.create(null);
  (config.proxies || []).forEach(function (p) { nodes[p.name] = p; });

  // True only when no choice, now or after an empty subscription, can be direct.
  function sealed(name, seen) {
    if (name === "REJECT" || name === "REJECT-DROP") return true;
    if (nodes[name]) return !/^(direct|dns|rematch)$/i.test(nodes[name].type);
    const g = byName[name];
    if (!g || seen.indexOf(name) >= 0) return false;
    const dynamic = g.use || g["include-all"] || g["include-all-providers"] || g["include-all-proxies"];
    if (g["empty-fallback"] !== "REJECT" && (dynamic || !(g.proxies || []).length)) return false;
    if (dynamic && !/(^|\|)direct(\||$)/i.test(g["exclude-type"] || "")) return false;
    return (g.proxies || []).every(function (item) { return sealed(item, seen.concat(name)); });
  }

  let policy = preferred || "PROXY";
  if (!sealed(policy, [])) {
    policy = ENTRY;
    const usable = Object.keys(nodes).filter(function (name) { return sealed(name, []); });
    const own = {name: ENTRY, type: "select", "empty-fallback": "REJECT", proxies: usable.concat("REJECT")};
    const providers = Object.keys(config["proxy-providers"] || {});
    if (providers.length) {
      own.use = providers;
      own["exclude-type"] = "Direct|Dns";
      if (!usable.length) own.proxies = ["REJECT"];
    }
    config["proxy-groups"] = groups.filter(function (g) { return g.name !== ENTRY; }).concat(own);
  }
  config.listeners = (config.listeners || []).filter(function (l) { return l.name !== ENTRY; }).concat({
    name: ENTRY,
    type: "tun",
    device: ENTRY,
    proxy: policy,
    stack: "gvisor",
    mtu: 1500,
    "auto-route": false,
    "auto-detect-interface": false,
    "dns-hijack": ["any:53", "tcp://any:53"],
    "inet4-address": [address || "198.19.255.1/30"],
    "inet6-address": ["fdfe:dcba:9877::1/126"]
  });
  return config;
}
if (typeof module !== "undefined") module.exports = addGuardEntry;
