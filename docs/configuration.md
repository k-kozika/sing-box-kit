# Build and validate a configuration

Pass an ordered list of traffic rules to `compile({ rules })`. SBKit builds the sing-box resource lists from the references in your rules and settings. In this example the compiler finds the inbound, the URL test, its two candidates, and the DNS server used by the HTTP proxy.

```ts
import { compile, dnsServer, inbound, outbound } from "sing-box-kit";

const proxy = inbound.mixed({ tag: "proxy" }).listen("127.0.0.1", { port: 1080 });
const resolver = dnsServer.local({ tag: "local" });
const gateway = outbound
  .http({ tag: "gateway", server: "gateway.example", server_port: 8080 })
  .dial({ domain_resolver: resolver });
const direct = outbound.direct({ tag: "direct" });
const auto = outbound.urltest({ tag: "auto", outbounds: [gateway, direct] });

const config = compile({
  rules: [proxy.match({ port: 25 }).reject(), proxy.route(auto)],
});
```

## Choose a fallback

With top-level `rules`, SBKit appends an unconditional `reject` to the emitted `route.rules` unless you set `route.final` or end with an unconditional `route`, `reject`, or `hijack-dns`. For example, `rules: [proxy.authUser(alice).route(gateway)]` permits Alice and rejects other users. An empty `rules: []` rejects all traffic by default.

Add `proxy.route(direct)` after Alice's rule to send the remaining traffic from that inbound through `direct`. Set `route: { final: direct }` for a fallback across all inbounds. The automatic reject applies only to traffic rules. Set `dns.final` to choose a fallback DNS server.

## Register and reference resources

Top-level `rules` enable automatic registration throughout the config, including `dns.rules`, settings, and dependencies of other resources. SBKit includes each referenced object once per compilation. Creating a resource alone has no effect. For a resource with no incoming references, such as an API service, supply its explicit list. Explicit entries come first in the order supplied, followed by discovered resources in first-reference order.

Each settings method returns a new resource. Use the finished value in every reference. Two different objects with the same tag in one tag scope cause a compile error. Apply each settings method at most once per chain.

If you omit top-level `rules`, register every resource explicitly and use `route.rules` for [routing rules](rules.md). This form preserves sing-box's default fallback behavior. Supplying both rule lists is an error.

`compile()` checks that each reference points to a registered resource that supports the requested role. It resolves references to tags even inside objects, maps, and arrays. Outbounds and endpoints share a tag scope. Services without explicit tags use their zero-based list position for collision checks.

See [Resource factories and registration](resources.md) for the lists where each resource belongs and [Shared settings](settings.md) for available builder methods.

## Set top-level, route, and DNS options

Pass `$schema`, `log`, `ntp`, `certificate`, and `experimental` at the root of the input to `compile()`. Set route and DNS options directly under `route` and `dns`. See [Routing rules](rules.md) and [DNS rules](dns-rules.md) for their respective rule lists.

The returned `SingBoxConfig` is ready for `JSON.stringify()`. The compiler preserves list order, sing-box field names, and explicit values such as `false`, `0`, and empty arrays.

## Validate existing JSON

Pass a parsed JSON configuration to `validateConfig(value)` to check it against the pinned sing-box schema. The function accepts raw tag strings and returns the validated `SingBoxConfig`. Use `compile()` when building a config with SBKit resources to also check registration, reference capabilities, and dependencies.
