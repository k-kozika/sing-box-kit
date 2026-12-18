# Routing rules and shared conditions

Call `proxy.route(direct)` to build a rule for traffic from `proxy`. Use `proxy.match(fields)` to narrow the traffic, or start with `match(fields)` to match across inbounds. Put the rules in `rules` in the order sing-box should evaluate them.

```ts
import { compile, inbound, match, outbound } from "sing-box-kit";

const proxy = inbound.mixed({ tag: "proxy" }).listen("127.0.0.1", { port: 1080 });
const direct = outbound.direct({ tag: "direct" });
compile({
  rules: [
    match({ domain_suffix: "blocked.example" }).reject(),
    proxy.match({ port: 25 }).reject({ method: "drop" }),
    proxy.route(direct),
  ],
});
```

Each action returns a rule and leaves the inbound and condition unchanged. `proxy.route(direct)` applies only to that inbound. Top-level `rules` [register references and reject unmatched traffic](configuration.md) unless you specify a fallback with `route.final`. The explicit `route.rules` form still requires registered resources and leaves the fallback unchanged.

`match` is also available as `Rule.match`. You can mix these methods with `route.rule(condition, action)` in the same list. For example, `proxy.route(direct)` is equivalent to `route.rule(match({ inbound: proxy }), { action: "route", outbound: direct })`. Use `route.rule({ action: "reject" })` to reject all traffic that reaches that rule.

## Match conditions

Use the condition fields from the pinned schema. Route and DNS rules share fields such as `domain`, `domain_suffix`, `network`, `port`, `inbound`, `rule_set`, and `auth_user`. Routing rules also support `client`, `network: "icmp"`, and `ip_cidr` for the destination address.

The `inbound`, `rule_set`, and `preferred_by` fields accept one typed resource or an array of typed resources. Route `preferred_by` accepts Tailscale, WireGuard, OpenConnect, and OpenVPN client endpoints and Bridge outbounds. See [DNS match conditions](dns-rules.md#match-conditions) for DNS-specific fields and server types.

Use `.and()`, `.or()`, and `.not()` to build a condition tree. Each group retains its operand order, so `a.or(b).and(c)` means `(a OR b) AND c`. The action appears at the top level. Combining conditions requires at least one rule scope common to both operands.

`proxy.match()` takes route fields and supplies `inbound` for you. In `proxy.match({ port: 25, invert: true })`, only the port test is inverted. Calling `proxy.match({ port: 25 }).not()` negates the entire condition, including the inbound.

## Route actions

Use these methods on any inbound, [endpoint](resources.md#vpn-endpoints), or routing condition. Pass the destination first and any additional settings second, as in `proxy.route(direct, { override_port: 443 })`. For actions without a destination, pass settings directly, as in `proxy.sniff({ sniffer: "http" })`.

| Method                         | Options                                                                          |
| ------------------------------ | -------------------------------------------------------------------------------- |
| `.route(outbound, options?)`   | Egress outbound or endpoint, plus route options                                  |
| `.bypass(outbound?, options?)` | Optional egress and route options                                                |
| `.hijackDns()`                 | None                                                                             |
| `.routeOptions(options)`       | Route options such as `override_address` and `override_port`                     |
| `.sniff(options?)`             | Optional `sniffer` and `timeout`                                                 |
| `.resolve(server?, options?)`  | Optional DNS server, strategy, timeout, cache settings, TTL, and client subnet   |
| `.reject(options?)`            | Optional `method` of `default`, `drop`, or `reply` for ICMP echo, plus `no_drop` |

Route options include `override_address`, `override_port`, and the other fields defined by the pinned schema. Use these options with `route`, `bypass`, or `route-options`.

## Match authenticated users

A `User` represents a name shared across inbounds. Set protocol credentials in `user({ name, credentials })` and pass that object in `users` to an inbound factory or [proxy profile](proxy-profiles.md). For example, use `credentials.socks.password` for SOCKS and `credentials.vless.uuid` with optional `flow` for VLESS.

The inbound factories for SOCKS, Mixed, Shadowsocks, VLESS, HTTP, VMess, Trojan, Hysteria, Hysteria2, TUIC, ShadowTLS v3, Naive, AnyTLS, and Snell support `.authUser()` for configured users.

Call `inboundValue.authUser(user)` on the final inbound to match that inbound and authenticated name together. The exact `User` object must appear once, and its name must be non-empty and unique on that inbound. To match a name added through the SSM API, use `Rule.match({ inbound: managedInbound, auth_user: "alice" })`. A plain `auth_user` condition can also match a name across inbounds. An empty string can match traffic with no authenticated name.

```ts
import { compile, inbound, match, outbound, user } from "sing-box-kit";

const alice = user({ name: "alice", credentials: { socks: { password: "example-password" } } });
const proxy = inbound
  .socks({
    tag: "proxy",
    users: [alice],
  })
  .listen("127.0.0.1", { port: 1080 });
const egress = outbound.direct({ tag: "egress" });
const allowed = proxy.authUser(alice).and(match({ domain_suffix: "example.test" }));

compile({
  rules: [allowed.route(egress)],
});
```
