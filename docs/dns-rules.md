# DNS rules and response evaluation

Start with `dns.match(fields)`, choose an action, and put the returned rule in `dns.rules`. When you use [top-level traffic rules](configuration.md), SBKit collects the servers referenced by DNS rules and `dns.final`. Otherwise, register each server in `dns.servers`. See [Resource factories and registration](resources.md#dns-servers) for the available server types.

```ts
import { compile, dns, dnsServer, inbound, outbound } from "sing-box-kit";

const proxy = inbound.mixed({ tag: "proxy" }).listen("127.0.0.1", { port: 1080 });
const direct = outbound.direct({ tag: "direct" });
const local = dnsServer.local({ tag: "local" });
const upstream = dnsServer.udp({ tag: "upstream", server: "192.0.2.53" });
compile({
  rules: [proxy.sniff(), proxy.match({ protocol: "dns" }).hijackDns(), proxy.route(direct)],
  route: { default_domain_resolver: local },
  dns: {
    rules: [
      dns.match({ query_type: "AAAA" }).reject(),
      dns.match({ domain_suffix: "lan" }).route(local),
    ],
    final: upstream,
  },
});
```

You can mix these rules with `dns.rule(condition, action)`. Use `dns.rule(action)` for a rule that matches every query that reaches it.

## Match conditions

Start a chain with `dns.match()` to get DNS actions even for fields shared with [routing rules](rules.md#match-conditions). You can combine it with a shared condition using `.and()` or `.or()`, as in `dns.match({ query_type: "A" }).and(proxy.authUser(alice)).route(local)`.

DNS conditions include `query_type`, `query_client_subnet`, `query_dnssec`, and the response fields described below. DNS `preferred_by` accepts one or more Hosts, Local, mDNS, Tailscale, OpenConnect, OpenVPN, or Resolved DNS servers.

## DNS actions

| Method                        | Options                                                                 |
| ----------------------------- | ----------------------------------------------------------------------- |
| `.route(server, options?)`    | DNS server, shared DNS options, `race`, and `speculative`               |
| `.evaluate(server, options?)` | DNS server, result `tag`, shared DNS options, `race`, and `speculative` |
| `.respond(options?)`          | Optional `race`                                                         |
| `.routeOptions(options)`      | Requires at least one effective shared DNS option                       |
| `.predefined(options?)`       | Optional `rcode`, `answer`, `ns`, `extra`, and `race`                   |
| `.reject(options?)`           | Optional `method` of `default` or `drop`, plus `no_drop` and `race`     |

Shared DNS options include `timeout`, `disable_cache`, `disable_optimistic_cache`, `rewrite_ttl`, `client_subnet`, and `remove_client_subnet`. For `route-options`, a positive timeout, a true flag, a valid subnet, or an explicit TTL counts as effective. A TTL of zero counts.

## DNS response evaluation

Place an `evaluate` rule before rules that depend on its response. Match a named response with `match_response: "tag"`, or an untagged response with `match_response: true`. With response matching active, a leaf can also test `response_rcode`, `response_answer`, `response_ns`, `response_extra`, `ip_cidr`, `ip_is_private`, or `ip_accept_any`.

A `respond` rule can return a named response when its own default condition matches that tag. For a logical `respond` rule, use an untagged evaluation. Enable `race` only on a rule with active response matching and omit `speculative` on that rule.

```ts
import { compile, dns, dnsServer } from "sing-box-kit";

const resolver = dnsServer.udp({ tag: "resolver", server: "192.0.2.53" });
const evaluate = dns
  .match({ domain_suffix: "example.test" })
  .evaluate(resolver, { tag: "example-answer" });
const respond = dns
  .match({ match_response: "example-answer", response_rcode: "NOERROR" })
  .respond();

compile({ dns: { servers: [resolver], rules: [evaluate, respond] } });
```
