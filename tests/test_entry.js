// node tests/test_entry.js
const assert = require("node:assert");
const add = require("../integrations/clash-verge.js");
const node = {name: "N1", type: "vless"};
const entry = (c) => add(c).listeners.find((l) => l.name === "AI-Guard").proxy;
const group = (g) => ({proxies: [node, {name: "Plain", type: "direct"}], "proxy-groups": [g]});

assert.equal(entry(group({name: "PROXY", type: "select", proxies: ["N1"]})), "PROXY");
assert.equal(entry(group({name: "PROXY", type: "select", proxies: ["REJECT"], "empty-fallback": "REJECT"})), "PROXY");
for (const unsafe of [
  {name: "PROXY", type: "select", proxies: ["N1", "DIRECT"]},
  {name: "PROXY", type: "select", proxies: ["N1", "Plain"]},
  {name: "PROXY", type: "select", proxies: ["PROXY"]},
  {name: "PROXY", type: "select", proxies: []},
  {name: "PROXY", type: "select", use: ["sub"]},
  {name: "PROXY", type: "select", use: ["sub"], "empty-fallback": "REJECT"},
  {name: "Other", type: "select", proxies: ["N1"]},
]) assert.equal(entry(group(unsafe)), "AI-Guard", JSON.stringify(unsafe));

const nested = {proxies: [node], "proxy-groups": [
  {name: "PROXY", type: "select", proxies: ["Auto"]}, {name: "Auto", type: "url-test", proxies: ["N1", "DIRECT"]}]};
const built = add(nested);
const own = built["proxy-groups"].find((g) => g.name === "AI-Guard");
assert.deepEqual(own.proxies, ["N1", "REJECT"]);
assert.equal(own["empty-fallback"], "REJECT");
add(built);
assert.equal(built.listeners.length, 1, "repeated runs replace the entry");
assert.equal(built["proxy-groups"].filter((g) => g.name === "AI-Guard").length, 1);

const empty = add({"proxy-providers": {sub: {}}});
assert.deepEqual(empty["proxy-groups"][0].proxies, ["REJECT"]);
assert.deepEqual(empty["proxy-groups"][0].use, ["sub"]);
console.log("Dedicated entry checks passed");
