import { expect, test } from "vite-plus/test";
import { compile, dns, dnsServer, inbound, match, outbound, route, Rule, user } from "../index";

const alice = user({ name: "alice", credentials: { mixed: { password: "example" } } });
const proxy = inbound.mixed({ tag: "proxy", users: [alice] }).listen("127.0.0.1", { port: 1080 });
const direct = outbound.direct({ tag: "direct" });
const local = dnsServer.local({ tag: "local" });

test("inbound actions preserve order alongside explicit route rules", () => {
  const tun = inbound.tun({ tag: "tun" });
  const rules = [
    tun.sniff({ sniffer: ["http", "dns"] }),
    tun.match({ protocol: "dns" }).hijackDns(),
    proxy.resolve(local, { strategy: "prefer_ipv4" }),
    proxy.routeOptions({ override_port: 0 }),
    proxy.match({ port: 25 }).reject({ method: "drop" }),
    proxy.authUser(alice).route(direct, { override_port: 443 }),
    proxy.reject(),
    tun.bypass(),
    tun.bypass(direct),
    tun.route(direct),
    route.rule({ action: "reject" }),
  ];
  const config = compile({
    inbounds: [tun, proxy],
    outbounds: [direct],
    dns: { servers: [local] },
    route: { rules },
  });
  expect(config.route?.rules).toEqual([
    { inbound: "tun", action: "sniff", sniffer: ["http", "dns"] },
    { inbound: "tun", protocol: "dns", action: "hijack-dns" },
    { inbound: "proxy", action: "resolve", server: "local", strategy: "prefer_ipv4" },
    { inbound: "proxy", action: "route-options", override_port: 0 },
    { inbound: "proxy", port: 25, action: "reject", method: "drop" },
    {
      inbound: "proxy",
      auth_user: "alice",
      action: "route",
      outbound: "direct",
      override_port: 443,
    },
    { inbound: "proxy", action: "reject" },
    { inbound: "tun", action: "bypass" },
    { inbound: "tun", action: "bypass", outbound: "direct" },
    { inbound: "tun", action: "route", outbound: "direct" },
    { action: "reject" },
  ]);
});

test("logical conditions and options produce the same immutable rules as the explicit API", () => {
  const domain = match({ domain_suffix: "example.test" });
  const allowed = proxy.authUser(alice).and(domain.or(Rule.match({ ip_is_private: true })).not());
  const options = { override_port: 8080 };
  const rule = allowed.route(direct, options);
  options.override_port = 80;
  const resources = { inbounds: [proxy], outbounds: [direct] };
  expect(compile({ ...resources, route: { rules: [rule, domain.reject()] } })).toEqual(
    compile({
      ...resources,
      route: {
        rules: [
          route.rule(allowed, { action: "route", outbound: direct, override_port: 8080 }),
          route.rule(domain, { action: "reject" }),
        ],
      },
    }),
  );
  expect(compile(resources).route).toBeUndefined();
});

test("inverting inbound match fields keeps the rule restricted to that inbound", () => {
  const rule = proxy.match({ port: 443, invert: true }).reject();
  expect(compile({ inbounds: [proxy], route: { rules: [rule] } }).route?.rules).toEqual([
    {
      type: "logical",
      mode: "and",
      rules: [{ inbound: "proxy" }, { port: 443, invert: true }],
      action: "reject",
    },
  ]);
});

test("DNS actions keep their scope through composition and share response checks with dns.rule", () => {
  const query = dns.match({ domain_suffix: "example.test" });
  const ipv6 = dns.match({ query_type: "AAAA" });
  const response = dns.match({ match_response: "answer", response_rcode: "NOERROR" });
  const rules = [
    ipv6.reject(),
    query.routeOptions({ rewrite_ttl: 0 }),
    query.evaluate(local, { tag: "answer" }),
    response.respond({ race: true }),
    query
      .or(match({ domain: "other.test" }))
      .not()
      .route(local, { disable_cache: true }),
    query.predefined({ rcode: "NXDOMAIN" }),
    dns.rule({ action: "reject" }),
  ];
  expect(compile({ dns: { servers: [local], rules } }).dns?.rules).toEqual([
    { query_type: "AAAA", action: "reject" },
    { domain_suffix: "example.test", action: "route-options", rewrite_ttl: 0 },
    { domain_suffix: "example.test", action: "evaluate", server: "local", tag: "answer" },
    { match_response: "answer", response_rcode: "NOERROR", action: "respond", race: true },
    {
      type: "logical",
      mode: "or",
      invert: true,
      rules: [{ domain_suffix: "example.test" }, { domain: "other.test" }],
      action: "route",
      server: "local",
      disable_cache: true,
    },
    { domain_suffix: "example.test", action: "predefined", rcode: "NXDOMAIN" },
    { action: "reject" },
  ]);
  expect(() => compile({ dns: { rules: [response.respond()] } })).toThrow("earlier named evaluate");
  expect(() => query.route(local, { race: true })).toThrow("race requires");
});

test("shortcuts enforce scopes, fixed fields and exact resource registration in JavaScript", () => {
  expect(() => proxy.match({})).toThrow("no active fields");
  expect(() => proxy.match({ inbound: proxy, port: 80 } as never)).toThrow("match.inbound");
  expect(() => proxy.match({ query_type: "A" } as never)).toThrow("scope");
  expect(() => dns.match({ network: "icmp" } as never)).toThrow("scope");
  expect(() => proxy.reject({ action: "sniff" } as never)).toThrow("route.rule.action");
  expect(() => proxy.route(direct, { outbound: direct } as never)).toThrow("route.rule.outbound");
  expect(() => dns.match({ port: 53 }).route(local, { server: local } as never)).toThrow(
    "dns.rule.server",
  );
  expect(() => proxy.route("direct" as never)).toThrow("route.rule.outbound");
  const rule = proxy.route(direct);
  expect(() =>
    compile({ inbounds: [inbound.mixed({ tag: "proxy" })], route: { rules: [rule] } }),
  ).toThrow("route.rules[0].inbound");
  expect(() => compile({ inbounds: [proxy], route: { rules: [rule] } })).toThrow(
    "route.rules[0].outbound",
  );
});
