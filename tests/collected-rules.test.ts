import { expect, test } from "vite-plus/test";
import {
  compile,
  dns,
  dnsServer,
  endpoint,
  httpClient,
  inbound,
  match,
  networkNamespace,
  openvpn,
  outbound,
  route,
  ruleSet,
  service,
  user,
} from "../index";

const alice = user({ name: "alice", credentials: { mixed: { password: "pw" } } });
const proxy = inbound.mixed({ tag: "proxy", users: [alice] }).listen("127.0.0.1", { port: 1080 });
const direct = outbound.direct({ tag: "direct" });
const detour = direct.dial({ connect_timeout: "5s" });

test("top-level rules collect only referenced resources and reject unmatched traffic", () => {
  const rules = Object.freeze([proxy.authUser(alice).route(direct)]);
  const config = compile({ rules });
  expect(config).toEqual({
    inbounds: [
      {
        type: "mixed",
        tag: "proxy",
        users: [{ username: "alice", password: "pw" }],
        listen: "127.0.0.1",
        listen_port: 1080,
      },
    ],
    outbounds: [{ type: "direct", tag: "direct" }],
    route: {
      rules: [
        { inbound: "proxy", auth_user: "alice", action: "route", outbound: "direct" },
        { action: "reject" },
      ],
    },
  });
  expect(compile({ rules: [] })).toEqual({ route: { rules: [{ action: "reject" }] } });
  expect(compile({ rules })).toEqual(config);
  expect(compile({ rules: [proxy.reject()] }).outbounds).toBeUndefined();
});

test("endpoint rules collect the finished VPN client and server and bind client DNS", () => {
  const client = openvpn
    .connect({ tag: "office", server: "192.0.2.1" })
    .dial({ connect_timeout: "5s" });
  const server = openvpn.serve({ tag: "home" }).listen("127.0.0.1", { port: 1194 });
  const resolver = client.dns({ tag: "office-dns", accept_search_domain: false });
  const config = compile({
    rules: [server.match({ port: 443 }).route(client), server.route(direct)],
    dns: { rules: [dns.match({ domain_suffix: "corp.example" }).route(resolver)] },
  });
  expect(config.endpoints).toEqual([
    { type: "openvpn-server", tag: "home", listen: "127.0.0.1", listen_port: 1194 },
    { type: "openvpn-client", tag: "office", server: "192.0.2.1", connect_timeout: "5s" },
  ]);
  expect(config.route?.rules).toEqual([
    { inbound: "home", port: 443, action: "route", outbound: "office" },
    { inbound: "home", action: "route", outbound: "direct" },
    { action: "reject" },
  ]);
  expect(config.dns?.servers).toEqual([
    { type: "openvpn", tag: "office-dns", endpoint: "office", accept_search_domain: false },
  ]);
  expect(server).not.toHaveProperty("dns");
  expect(() => client.dns({ tag: "dns", endpoint: server } as never)).toThrow("dns.endpoint");
});

test("endpoint DNS shortcuts register the associated endpoint even without a traffic rule", () => {
  const tail = endpoint.tailscale({ tag: "tail" });
  const oc = endpoint.openconnect({ tag: "oc" });
  const config = compile({
    rules: [],
    dns: { servers: [tail.dns({ tag: "tail-dns" }), oc.dns({ tag: "oc-dns" })] },
  });
  expect(config.endpoints).toEqual([
    { type: "tailscale", tag: "tail" },
    { type: "openconnect", tag: "oc" },
  ]);
  expect(config.dns?.servers).toEqual([
    { type: "tailscale", tag: "tail-dns", endpoint: "tail" },
    { type: "openconnect", tag: "oc-dns", endpoint: "oc" },
  ]);
});

test("endpoint DNS servers require the matching endpoint and preserve its identity", () => {
  const client = openvpn.connect({ tag: "office" });
  const server = openvpn.serve({ tag: "server" });
  expect(() => dnsServer.openvpn({ tag: "dns" } as never)).toThrow("openvpn.endpoint");
  expect(() => client.dns({ tag: "dns", accept_search_domain: 1 } as never)).toThrow(
    "accept_search_domain",
  );
  expect(() =>
    compile({
      rules: [],
      dns: { final: dnsServer.openvpn({ tag: "dns", endpoint: server as never }) },
    }),
  ).toThrow(/dns\.servers\[0\]\.endpoint.*openvpn-client-endpoint/);
  const resolver = client.dns({ tag: "dns" });
  expect(() =>
    compile({ endpoints: [client.dial({ connect_timeout: "5s" })], dns: { servers: [resolver] } }),
  ).toThrow(/dns\.servers\[0\]\.endpoint.*unregistered/);
});

test("explicit fallbacks take precedence and non-terminal actions still need a fallback", () => {
  expect(
    compile({ rules: [proxy.sniff()], route: { final: direct, find_process: false } }),
  ).toMatchObject({
    outbounds: [{ tag: "direct" }],
    route: { rules: [{ inbound: "proxy", action: "sniff" }], final: "direct", find_process: false },
  });
  expect(compile({ rules: [route.rule({ action: "sniff" })] }).route?.rules).toEqual([
    { action: "sniff" },
    { action: "reject" },
  ]);
  expect(
    compile({ rules: [route.rule({ action: "reject", method: "drop" })] }).route?.rules,
  ).toEqual([{ action: "reject", method: "drop" }]);
  expect(
    compile({ rules: [route.rule({ action: "route", outbound: direct })] }).route?.rules,
  ).toEqual([{ action: "route", outbound: "direct" }]);
});

test("collection follows nested groups, dial settings and DNS dependencies once per identity", () => {
  const resolver = dnsServer.local({ tag: "local" });
  const ns = networkNamespace.unshare({ tag: "private" });
  const gateway = outbound
    .http({ tag: "gateway", server: "proxy.example", server_port: 8080 })
    .dial({ netns: ns, domain_resolver: { server: resolver, rewrite_ttl: 0 } });
  const auto = outbound.urltest({ tag: "auto", outbounds: [gateway, direct] });
  const select = outbound.selector({ tag: "select", outbounds: [auto, direct], default: auto });
  const config = compile({ rules: [proxy.match({ port: 80 }).route(select), proxy.route(select)] });
  expect(config.inbounds).toHaveLength(1);
  expect(config.outbounds).toMatchObject([
    { tag: "select", outbounds: ["auto", "direct"], default: "auto" },
    { tag: "auto", outbounds: ["gateway", "direct"] },
    { tag: "direct" },
    { tag: "gateway", netns: "private", domain_resolver: { server: "local", rewrite_ttl: 0 } },
  ]);
  expect(config.dns).toEqual({ servers: [{ type: "local", tag: "local" }] });
  expect(config.network_namespaces).toEqual([{ type: "unshare", tag: "private" }]);
});

test("logical conditions, DNS rules, rule sets and HTTP clients share one registry", () => {
  const client = httpClient({ tag: "fetch" }).dial({ detour });
  const set = ruleSet.remote({
    tag: "remote",
    url: "https://example.test/set.srs",
    http_client: client,
  });
  const local = dnsServer.local({ tag: "local" });
  const upstream = dnsServer.udp({ tag: "upstream", server: "192.0.2.53" });
  const config = compile({
    rules: [
      proxy
        .authUser(alice)
        .and(match({ rule_set: set }))
        .reject(),
      proxy.route(detour),
    ],
    dns: { rules: [dns.match({ rule_set: set }).route(local)], final: upstream },
  });
  expect(config.route?.rule_set).toMatchObject([{ tag: "remote", http_client: "fetch" }]);
  expect(config.http_clients).toEqual([{ tag: "fetch", detour: "direct" }]);
  expect(config.outbounds).toHaveLength(1);
  expect(config.dns).toMatchObject({
    final: "upstream",
    rules: [{ rule_set: "remote", action: "route", server: "local" }],
    servers: [{ tag: "upstream" }, { tag: "local" }],
  });
});

test("explicit lists keep their order and inline HTTP clients stay inline", () => {
  const other = outbound.direct({ tag: "other" });
  const admin = service.api({ dashboard: { http_client: httpClient().dial({ detour }) } });
  const config = compile({ rules: [proxy.sniff()], outbounds: [other], services: [admin] });
  expect(config.outbounds).toMatchObject([{ tag: "other" }, { tag: "direct" }]);
  expect(config.http_clients).toBeUndefined();
  expect(config.services).toMatchObject([{ dashboard: { http_client: { detour: "direct" } } }]);
  expect(compile({ rules: [proxy.route(direct)], outbounds: [direct] }).outbounds).toHaveLength(1);
});

test("late conflicts and invalid references fail even when registration is automatic", () => {
  const tail = endpoint.tailscale({ tag: "proxy" });
  const group = outbound.selector({ tag: "chosen", outbounds: [tail] });
  expect(() => compile({ rules: [proxy.route(group)] })).toThrow(/rules\[0\]\.inbound.*ambiguous/);
  expect(() =>
    compile({ rules: [proxy.route(direct), proxy.route(outbound.direct({ tag: "direct" }))] }),
  ).toThrow(/outbounds\[1\]\.tag.*duplicate/);
  expect(() =>
    compile({ rules: [proxy.route(dnsServer.local({ tag: "invalid" }) as never)] }),
  ).toThrow(/rules\[0\]\.outbound.*egress/);
  expect(() => compile({ rules: [dns.match({ query_type: "A" }).reject() as never] })).toThrow(
    "rules[0]",
  );
  expect(() => compile({ rules: [], route: { rules: [] } } as never)).toThrow("cannot combine");
});

test("nested rules retain strict registration and the original fallback behavior", () => {
  const rule = proxy.route(direct);
  expect(() => compile({ route: { rules: [rule] } })).toThrow(
    /route\.rules\[0\]\.inbound.*unregistered/,
  );
  expect(
    compile({ inbounds: [proxy], outbounds: [direct], route: { rules: [rule] } }).route?.rules,
  ).toEqual([{ inbound: "proxy", action: "route", outbound: "direct" }]);
});
