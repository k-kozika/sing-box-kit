# sing-box-kit

Build and validate sing-box configurations in TypeScript.

## Quick start

Install the package with `bun add sing-box-kit`, then save this local proxy configuration as `config.ts`.

```ts
import { compile, inbound, outbound } from "sing-box-kit";

const proxy = inbound.mixed({ tag: "proxy" }).listen("127.0.0.1", { port: 1080 });
const direct = outbound.direct({ tag: "direct" });
const config = compile({ rules: [proxy.route(direct)] });
console.log(JSON.stringify(config, null, 2));
```

`proxy.route(direct)` sends traffic from `proxy` through `direct`. Top-level `rules` register the resources they reference and [reject unmatched traffic by default](docs/configuration.md). Add more specific [routing rules](docs/rules.md) first, such as `proxy.match({ port: 25 }).reject()`.

Generate and check the config with sing-box.

```sh
bun config.ts > config.json
sing-box check -c config.json
```

On Node.js 22.13 or later, install with `npm install sing-box-kit`, save the same example as `config.mjs`, and generate JSON with `node config.mjs > config.json`.

To run the example from a source checkout, run `vp install --frozen-lockfile` and use `./index` as the import path.

## Documentation

- [Build and validate a configuration](docs/configuration.md)
- [Resource factories and registration](docs/resources.md)
- [Connect and serve VPN endpoints](docs/resources.md#vpn-endpoints)
- [Generate server and client proxy configurations](docs/proxy-profiles.md)
- [Listen, dial, resolver, and TLS settings](docs/settings.md)
- [Generate credentials and key pairs](docs/generators.md)
- [Routing rules and shared conditions](docs/rules.md)
- [DNS rules and response evaluation](docs/dns-rules.md)

## Contributing

- [SBKit internals](docs/internal/README.md)
- [Schema and type generation](schema/README.md)
