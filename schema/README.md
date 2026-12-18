# Schema and type generation

The [pinned schema](sing-box.json) is the verbatim output of `sing-box schema`. SBKit uses it for both Ajv validation and TypeScript generation.

[`version.json`](version.json) records the output of `sing-box version --name` and the `Revision` reported by `sing-box version` for the same binary.

The upstream sing-box project is Copyright (C) 2022 by nekohasekai and publishes under GPL-3.0-or-later with additional naming terms. See the [sing-box license notice](https://github.com/SagerNet/sing-box/blob/v1.14.6/README.md#license) and [release](https://github.com/SagerNet/sing-box/releases/tag/v1.14.6).

## Regenerate the types

```sh
vp install --frozen-lockfile
bun run schema:generate
git diff --exit-code -- src/generated
vp check
vp test
```

Generation reads the local snapshot and works offline after dependency installation. CI checks the generated files and independently compares the public factory names and branches to the pinned schema. SBKit's input types use the same schema projections as the runtime builders.

The generator also writes [endpoint-pairs.ts](../src/generated/endpoint-pairs.ts). Each pair of `<protocol>-client` and `<protocol>-server` endpoint kinds produces a named export with `connect` and `serve` aliases. The package entry point re-exports these automatically. A protocol with only one side keeps its existing `endpoint` factory.

For each DNS server with an `endpoint` field, [input-schema.ts](../src/input-schema.ts) looks for an endpoint with the same kind or a `-client` suffix. For example, the `openvpn` DNS server requires an `EndpointRef<"openvpn-client">`. The same lookup determines which endpoints have a `.dns()` method. Generation fails if a reference has no unique match or multiple DNS kinds claim one endpoint. Check the upstream definitions before changing the matching rule.

Run `bun tests/sing-box-check.ts` with the pinned binary on `PATH`, or set `SING_BOX` to its path, to check the representative configurations. When updating the supported sing-box version, update the schema snapshot, `version.json`, generated files, and affected test expectations together.
