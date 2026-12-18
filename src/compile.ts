import type { SBKitInputs } from "./generated/sbkit-inputs";
import type { SingBoxConfig } from "./generated/sing-box";
import { rootSettings, sectionSettings } from "./input-schema";
import { isIP } from "./ip";
import { copyJson, fieldsFrom, resourceData } from "./resource";
import type {
  DnsServer,
  Resolve,
  Resource,
  ResourceData,
  TaggedHttpClient,
  Target,
} from "./resource";
import { checkDnsRules, expandRule, isTerminalRoute } from "./rules";
import type { RuleValue } from "./rules";
import { fail, validateConfig } from "./schema";
import { expandInput, isEmptyDirect } from "./settings";
import type { Fields, ReadonlyJson } from "./type-utils";

interface ConfigSettings extends Partial<ReadonlyJson<SBKitInputs["root"]>> {
  readonly inbounds?: readonly Resource<"inbounds">[];
  readonly outbounds?: readonly Resource<"outbounds">[];
  readonly endpoints?: readonly Resource<"endpoints">[];
  readonly services?: readonly Resource<"services">[];
  readonly http_clients?: readonly TaggedHttpClient[];
  readonly certificate_providers?: readonly Resource<"certificate_providers">[];
  readonly network_namespaces?: readonly Resource<"network_namespaces">[];
  readonly dns?: {
    readonly rules?: readonly RuleValue<"dns">[];
    readonly servers?: readonly DnsServer[];
  } & ReadonlyJson<SBKitInputs["sections"]["dns"]>;
}

type RouteSettings = ReadonlyJson<SBKitInputs["sections"]["route"]> & {
  readonly rule_set?: readonly Resource<"route.rule_set">[];
};

type RouteRules = readonly RuleValue<"route">[];

export type CompileInput = ConfigSettings &
  (
    | { readonly rules: RouteRules; readonly route?: RouteSettings & { readonly rules?: never } }
    | { readonly rules?: never; readonly route?: RouteSettings & { readonly rules?: RouteRules } }
  );

type TopLevelTarget = Exclude<Target, "dns.servers" | "route.rule_set">;
const topLevelLists = [
  "inbounds",
  "outbounds",
  "endpoints",
  "services",
  "http_clients",
  "certificate_providers",
  "network_namespaces",
] as const satisfies readonly TopLevelTarget[];
const routeKeys = ["rules", "rule_set", ...Object.keys(sectionSettings.route.properties!)];
const dnsKeys = ["rules", "servers", ...Object.keys(sectionSettings.dns.properties!)];

interface Registered {
  readonly data: ResourceData;
  readonly path: string;
  output?: Fields;
  readonly dependencies: Dependency[];
}

interface Dependency {
  readonly target: Registered;
  readonly path: string;
  readonly tag: string;
}

function array(value: unknown, path: string): unknown[] {
  if (!Array.isArray(value)) fail(path, "expected an array");
  return Array.from(value);
}

function fieldTags(data: ResourceData): readonly unknown[] {
  const tag = data.fields.tag;
  return Array.isArray(tag) ? tag : tag === undefined ? [] : [tag];
}

function checkCycles(resources: Iterable<Registered>): void {
  const active = new Set<Registered>();
  const visited = new Set<Registered>();
  for (const root of resources) visit(root);

  function visit(node: Registered): void {
    if (visited.has(node)) return;
    active.add(node);
    for (const edge of node.dependencies) {
      if (active.has(edge.target)) fail(edge.path, "cyclic dependency", edge.tag);
      visit(edge.target);
    }
    active.delete(node);
    visited.add(node);
  }
}

/**
 * Top-level rules collect referenced resources and reject unmatched traffic
 * unless route.final is set. Nested route.rules require explicit registration.
 */
export function compile(input: CompileInput): SingBoxConfig {
  const fields = fieldsFrom(input, "config", [
    ...Object.keys(rootSettings),
    ...topLevelLists,
    "rules",
    "route",
    "dns",
  ]);
  const route =
    fields.route === undefined ? undefined : fieldsFrom(fields.route, "route", routeKeys);
  const dns = fields.dns === undefined ? undefined : fieldsFrom(fields.dns, "dns", dnsKeys);
  const collect = fields.rules !== undefined;
  const { rules: nestedRules, rule_set, ...routeSettings } = route ?? {};
  const { rules: dnsRules, servers, ...dnsSettings } = dns ?? {};
  if (collect && nestedRules !== undefined)
    fail("route.rules", "cannot combine rules and route.rules");
  const lists = new Map<Target, Registered[]>();
  const pending: Registered[] = [];
  const inboundMatches = new Map<string, string>();
  const scopes = new Map<Target, Map<string, Registered>>();
  const registrations = new Map<Resource, Registered>();

  function tagScope(target: Target): Map<string, Registered> {
    const scope = target === "endpoints" ? "outbounds" : target;
    let tags = scopes.get(scope);
    if (!tags) {
      tags = new Map();
      scopes.set(scope, tags);
    }
    return tags;
  }

  function register(item: unknown, target: Target): Registered {
    const list = lists.get(target) ?? [];
    const index = list.length;
    const path = `${target}[${index}]`;
    const data = resourceData(item);
    if (!data || data.target !== target) fail(path, `expected a ${target} resource`);
    const resource = item as Resource;
    const existing = registrations.get(resource);
    if (collect && existing) return existing;

    const explicit = fieldTags(data);
    if (!explicit.length && target !== "services") fail(`${path}.tag`, "tagged resource required");
    const entry: Registered = { data, path, dependencies: [] };
    const tags = tagScope(target);
    const names = explicit.length ? explicit : [String(index)];
    names.forEach((tag, i) => {
      const tagPath = Array.isArray(data.fields.tag) ? `${path}.tag[${i}]` : `${path}.tag`;
      if (typeof tag !== "string" || !tag) fail(tagPath, "expected a non-empty tag");
      if (tags.has(tag)) fail(tagPath, "duplicate tag", tag);
      tags.set(tag, entry);
    });
    registrations.set(resource, entry);
    list.push(entry);
    lists.set(target, list);
    pending.push(entry);
    return entry;
  }

  function registerList(input: unknown, target: Target): void {
    if (input === undefined) return;
    lists.set(target, []);
    for (const item of array(input, target)) register(item, target);
  }

  for (const target of topLevelLists) registerList(fields[target], target);
  registerList(rule_set, "route.rule_set");
  registerList(servers, "dns.servers");

  function resolveFrom(origin?: Registered): Resolve {
    return (value, role, path) => {
      const data = resourceData(value);
      if (!data) fail(path, `expected a typed ${role} reference`);
      const tags = fieldTags(data);
      const tag = tags.length === 1 && typeof tags[0] === "string" && tags[0] ? tags[0] : undefined;
      const capability = role === "dial-detour" ? "egress" : role;
      if (!data.roles.includes(capability))
        fail(path, `target lacks ${capability} capability`, tag);
      if (!tag) fail(path, "reference requires a single explicit tag");
      const target =
        registrations.get(value as Resource) ??
        (collect ? register(value, data.target) : undefined);
      if (!target) fail(path, "referenced final value is unregistered", tag);
      if (role === "inbound" && !inboundMatches.has(tag)) inboundMatches.set(tag, path);
      if (role === "dial-detour" && data.kind === "direct" && isEmptyDirect(data.fields)) {
        fail(path, "empty direct outbound cannot be an explicit detour", tag);
      }
      if (origin) {
        const edge = path.slice(origin.path.length);
        const group = role === "egress" && edge.startsWith(".outbounds[");
        const detour = role === "dial-detour" && edge === ".detour" && origin.data.startupDetour;
        const resolver =
          role === "dns-server" &&
          origin.data.target === "dns.servers" &&
          (edge === ".domain_resolver" || edge === ".domain_resolver.server");
        if (group || detour || resolver) origin.dependencies.push({ target, path, tag });
      }
      return tag;
    };
  }

  const resolve = resolveFrom();
  const output: Fields = {};
  for (const [key, schema] of Object.entries(rootSettings)) {
    if (fields[key] !== undefined) output[key] = expandInput(schema, fields[key], key, resolve);
  }

  const routeOutput = expandInput(sectionSettings.route, routeSettings, "route", resolve) as Fields;
  if (collect || nestedRules !== undefined) {
    const path = collect ? "rules" : "route.rules";
    const rules = array(collect ? fields.rules : nestedRules, path);
    const compiled = rules.map((value, index) =>
      expandRule(value, "route", `${path}[${index}]`, resolve),
    );
    if (collect && routeOutput.final === undefined && !isTerminalRoute(rules.at(-1))) {
      compiled.push({ action: "reject" });
    }
    routeOutput.rules = compiled;
  }

  const dnsOutput = expandInput(sectionSettings.dns, dnsSettings, "dns", resolve) as Fields;
  if (dnsRules !== undefined) {
    const compiled = array(dnsRules, "dns.rules").map((value, index) =>
      expandRule(value, "dns", `dns.rules[${index}]`, resolve),
    );
    checkDnsRules(compiled, "dns.rules");
    dnsOutput.rules = compiled;
  }

  // Expanding one resource can append references to any list, including an earlier one.
  for (const entry of pending) {
    const { data, path } = entry;
    const { server, detour, domain_resolver } = data.fields;
    if (
      data.remoteDns &&
      typeof server === "string" &&
      !isIP(server) &&
      detour === undefined &&
      domain_resolver === undefined
    ) {
      fail(`${path}.domain_resolver`, "hostname requires a per-server resolver or detour");
    }
    const expand = data.expand ?? copyJson;
    entry.output = expand(data.fields, path, resolveFrom(entry)) as Fields;
  }

  // An endpoint with the same tag may have been discovered after the inbound match.
  for (const [tag, path] of inboundMatches) {
    if (
      tagScope("inbounds").has(tag) &&
      tagScope("outbounds").get(tag)?.data.target === "endpoints"
    )
      fail(path, "ambiguous inbound tag", tag);
  }
  checkCycles(pending);

  for (const [target, entries] of lists) {
    const values = entries.map((entry) => entry.output!);
    if (target === "route.rule_set") routeOutput.rule_set = values;
    else if (target === "dns.servers") dnsOutput.servers = values;
    else output[target] = values;
  }
  if (route || collect) output.route = routeOutput;
  if (dns || dnsOutput.servers) output.dns = dnsOutput;
  return validateConfig(output);
}
