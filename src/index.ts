import { definePlugin, PluginKind, type Subject, type SubjectBackend, type SubjectListParams, type SubjectStatus } from "@launchapp-dev/animus-plugin-sdk";

const NAME = "animus-subject-snyk-issues";
const VERSION = "0.1.0";
const SUBJECT_KIND = "snyk.issue";

interface Config {
  apiBaseUrl: string;
  token: string;
  orgId: string;
  apiVersion: string;
  scanItemId?: string;
  scanItemType?: string;
  issueType?: string;
  severity?: string;
  issueStatus?: string;
  ignored?: string;
  query?: string;
}

interface JsonApiLinkMap {
  first?: string;
  last?: string;
  next?: string;
  prev?: string;
  [key: string]: unknown;
}

interface JsonApiResourceIdentifier {
  id?: string;
  type?: string;
}

interface SnykIssueAttributes {
  title?: string;
  description?: string;
  effective_severity_level?: string;
  status?: string;
  ignored?: boolean;
  type?: string;
  tool?: string;
  key?: string;
  key_asset?: string;
  classes?: Array<{ id?: string; source?: string; type?: string }>;
  coordinates?: unknown[];
  problems?: Array<{ id?: string; source?: string; type?: string; url?: string; disclosed_at?: string; discovered_at?: string; updated_at?: string }>;
  severities?: Array<{ level?: string; score?: number; source?: string; type?: string; vector?: string; version?: string }>;
  slots?: Record<string, unknown>;
  exploit_details?: Record<string, unknown>;
  risk?: Record<string, unknown>;
  resolution?: { details?: string; resolved_at?: string; type?: string };
  created_at?: string;
  updated_at?: string;
}

interface SnykIssue {
  id: string;
  type?: string;
  attributes?: SnykIssueAttributes;
  relationships?: {
    ignore?: { data?: JsonApiResourceIdentifier | null };
    organization?: { data?: JsonApiResourceIdentifier | null };
    scan_item?: { data?: JsonApiResourceIdentifier | null };
    test_executions?: { data?: JsonApiResourceIdentifier[] | null };
    [key: string]: unknown;
  };
}

interface JsonApiListResponse {
  data: SnykIssue[];
  links?: JsonApiLinkMap;
  meta?: Record<string, unknown>;
}

interface JsonApiGetResponse {
  data: SnykIssue;
  links?: JsonApiLinkMap;
  meta?: Record<string, unknown>;
}

interface ListResult {
  issues: SnykIssue[];
  next_cursor: string | null;
}

function optionalEnv(name: string): string | undefined {
  const raw = process.env[name]?.trim();
  return raw === "" ? undefined : raw;
}

function normalizeBaseUrl(raw: string | undefined, fallback: string): string {
  return (raw ?? fallback).replace(/\/+$/, "");
}

function readConfig(): Config {
  const token = optionalEnv("SNYK_TOKEN");
  const orgId = optionalEnv("SNYK_ORG_ID");
  if (!token) throw new Error("SNYK_TOKEN is required");
  if (!orgId) throw new Error("SNYK_ORG_ID is required");
  return {
    apiBaseUrl: normalizeBaseUrl(optionalEnv("SNYK_API_URL"), "https://api.snyk.io"),
    token,
    orgId,
    apiVersion: optionalEnv("SNYK_API_VERSION") ?? "2025-11-05",
    scanItemId: optionalEnv("SNYK_SCAN_ITEM_ID"),
    scanItemType: optionalEnv("SNYK_SCAN_ITEM_TYPE"),
    issueType: optionalEnv("SNYK_ISSUE_TYPE"),
    severity: optionalEnv("SNYK_SEVERITY"),
    issueStatus: optionalEnv("SNYK_STATUS"),
    ignored: optionalEnv("SNYK_IGNORED"),
    query: optionalEnv("SNYK_QUERY"),
  };
}

function encodeSegment(value: string | number): string {
  return encodeURIComponent(String(value));
}

function issueId(id: string): string {
  return `${SUBJECT_KIND}:${id}`;
}

function parseIssueId(id: string): string {
  const raw = id.startsWith(`${SUBJECT_KIND}:`) ? id.slice(`${SUBJECT_KIND}:`.length) : id;
  if (raw.trim()) return raw.trim();
  throw new Error(`expected id '${SUBJECT_KIND}:<issue-id>', got '${id}'`);
}

function toIso(value: string | null | undefined): string | undefined {
  if (!value) return undefined;
  const millis = Date.parse(value);
  return Number.isFinite(millis) ? new Date(millis).toISOString() : undefined;
}

function booleanParam(value: string | undefined): string | undefined {
  if (value === undefined) return undefined;
  const normalized = value.toLowerCase();
  if (normalized === "true" || normalized === "1" || normalized === "yes") return "true";
  if (normalized === "false" || normalized === "0" || normalized === "no") return "false";
  return value;
}

function listParams(config: Config, params: SubjectListParams): Record<string, string | undefined> {
  return {
    version: config.apiVersion,
    starting_after: params.cursor,
    limit: String(Math.max(10, Math.min(params.limit ?? 100, 100))),
    "scan_item.id": config.scanItemId,
    "scan_item.type": config.scanItemType,
    type: config.issueType,
    effective_severity_level: config.severity,
    status: config.issueStatus,
    ignored: booleanParam(config.ignored),
  };
}

function cursorFromLinks(links: JsonApiLinkMap | undefined): string | null {
  const next = links?.next;
  if (typeof next !== "string" || !next) return null;
  try {
    return new URL(next).searchParams.get("starting_after");
  } catch {
    const match = /[?&]starting_after=([^&]+)/.exec(next);
    return match?.[1] ? decodeURIComponent(match[1]) : null;
  }
}

function attributes(issue: SnykIssue): SnykIssueAttributes {
  return issue.attributes ?? {};
}

function statusFromIssue(issue: SnykIssue): SubjectStatus {
  const attrs = attributes(issue);
  const status = (attrs.status ?? "").toLowerCase();
  if (status === "resolved" || status === "closed" || attrs.resolution?.resolved_at) return "done";
  if (attrs.ignored || issue.relationships?.ignore?.data) return "cancelled";
  if (status === "pending" || status === "in_progress") return "in-progress";
  if (status === "open" || !status) return "ready";
  return "blocked";
}

function priorityFromIssue(issue: SnykIssue): number | undefined {
  const severity = (attributes(issue).effective_severity_level ?? attributes(issue).severities?.[0]?.level ?? "").toLowerCase();
  if (severity === "critical") return 1;
  if (severity === "high") return 2;
  if (severity === "medium" || severity === "moderate") return 3;
  if (severity === "low" || severity === "info") return 5;
  return undefined;
}

function labelsFromIssue(config: Config, issue: SnykIssue): string[] {
  const attrs = attributes(issue);
  const labels = new Set<string>([config.orgId]);
  for (const value of [
    attrs.status,
    attrs.effective_severity_level,
    attrs.type,
    attrs.tool,
    attrs.key,
    attrs.key_asset,
    issue.relationships?.scan_item?.data?.id,
    issue.relationships?.scan_item?.data?.type,
    issue.relationships?.organization?.data?.id,
  ]) {
    if (value) labels.add(String(value));
  }
  if (attrs.ignored) labels.add("ignored");
  for (const problem of attrs.problems ?? []) if (problem.id) labels.add(problem.id);
  for (const classItem of attrs.classes ?? []) if (classItem.id) labels.add(classItem.id);
  return [...labels];
}

function subjectFromIssue(config: Config, issue: SnykIssue): Subject {
  const attrs = attributes(issue);
  const created = toIso(attrs.created_at) ?? new Date().toISOString();
  const updated = toIso(attrs.updated_at) ?? toIso(attrs.resolution?.resolved_at) ?? created;
  return {
    id: issueId(issue.id),
    kind: SUBJECT_KIND,
    title: attrs.title ?? `Snyk issue ${issue.id}`,
    description: attrs.description,
    status: statusFromIssue(issue),
    created_at: created,
    updated_at: updated,
    labels: labelsFromIssue(config, issue),
    native_status: attrs.status,
    priority: priorityFromIssue(issue),
    custom: {
      id: issue.id,
      org_id: config.orgId,
      jsonapi_type: issue.type,
      key: attrs.key,
      key_asset: attrs.key_asset,
      type: attrs.type,
      status: attrs.status,
      ignored: attrs.ignored,
      effective_severity_level: attrs.effective_severity_level,
      tool: attrs.tool,
      classes: attrs.classes,
      coordinates: attrs.coordinates,
      problems: attrs.problems,
      severities: attrs.severities,
      slots: attrs.slots,
      exploit_details: attrs.exploit_details,
      risk: attrs.risk,
      resolution: attrs.resolution,
      relationships: issue.relationships,
    },
  };
}

function matchesFilters(config: Config, issue: SnykIssue, params: SubjectListParams): boolean {
  const subject = subjectFromIssue(config, issue);
  if (config.query) {
    const needle = config.query.toLowerCase();
    const haystack = `${subject.title} ${subject.description ?? ""} ${(subject.labels ?? []).join(" ")}`.toLowerCase();
    if (!haystack.includes(needle)) return false;
  }
  if (params.status && params.status.length > 0 && !params.status.includes(subject.status)) return false;
  const labels = new Set(subject.labels ?? []);
  if (params.labels_all && !params.labels_all.every((label) => labels.has(label))) return false;
  if (params.labels_any && params.labels_any.length > 0 && !params.labels_any.some((label) => labels.has(label))) return false;
  if (params.updated_since && new Date(subject.updated_at) < new Date(params.updated_since)) return false;
  return true;
}

class SnykIssuesClient {
  constructor(private readonly config: Config) {}

  async request<T>(path: string, params: Record<string, string | undefined> = {}): Promise<T> {
    const url = new URL(`${this.config.apiBaseUrl}${path}`);
    for (const [key, value] of Object.entries(params)) if (value !== undefined) url.searchParams.set(key, value);
    const response = await fetch(url, {
      headers: {
        Authorization: `Token ${this.config.token}`,
        Accept: "application/vnd.api+json",
      },
    });
    const text = await response.text();
    if (!response.ok) throw new Error(`Snyk API ${response.status} ${response.statusText}: ${text.slice(0, 500)}`);
    return text ? JSON.parse(text) as T : undefined as T;
  }

  async list(params: SubjectListParams): Promise<ListResult> {
    const body = await this.request<JsonApiListResponse>(`/rest/orgs/${encodeSegment(this.config.orgId)}/issues`, listParams(this.config, params));
    return { issues: body.data, next_cursor: cursorFromLinks(body.links) };
  }

  async get(id: string): Promise<SnykIssue> {
    const body = await this.request<JsonApiGetResponse>(`/rest/orgs/${encodeSegment(this.config.orgId)}/issues/${encodeSegment(id)}`, {
      version: this.config.apiVersion,
    });
    return body.data;
  }
}

function buildBackend(): SubjectBackend {
  let cached: { client: SnykIssuesClient; config: Config } | null = null;
  const runtime = (): { client: SnykIssuesClient; config: Config } => {
    if (!cached) {
      const config = readConfig();
      cached = { client: new SnykIssuesClient(config), config };
    }
    return cached;
  };
  return {
    async list(params) {
      const { client, config } = runtime();
      const result = await client.list(params);
      return {
        subjects: result.issues.filter((issue) => matchesFilters(config, issue, params)).map((issue) => subjectFromIssue(config, issue)),
        next_cursor: result.next_cursor,
        fetched_at: new Date().toISOString(),
      };
    },
    async get(params) {
      const { client, config } = runtime();
      return subjectFromIssue(config, await client.get(parseIssueId(params.id)));
    },
    schema() {
      return {
        kinds: [SUBJECT_KIND],
        status_values: ["ready", "in-progress", "blocked", "done", "cancelled"],
        supports_watch: false,
        supports_create: false,
        supports_pagination: true,
        native_status_values: ["open", "pending", "in_progress", "resolved", "closed"],
        status_dispatch_hints: [
          { native_status: "open", status: "ready" },
          { native_status: "pending", status: "in-progress" },
          { native_status: "resolved", status: "done" },
        ],
        custom_fields: ["id", "org_id", "jsonapi_type", "key", "key_asset", "type", "status", "ignored", "effective_severity_level", "tool", "classes", "coordinates", "problems", "severities", "slots", "exploit_details", "risk", "resolution", "relationships"],
      };
    },
    async health() {
      try {
        const { client } = runtime();
        await client.list({ limit: 10 });
        return { status: "healthy", uptime_ms: null, memory_usage_bytes: null, last_error: null };
      } catch (err) {
        return { status: "unhealthy", uptime_ms: null, memory_usage_bytes: null, last_error: String(err) };
      }
    },
  };
}

export { SnykIssuesClient, booleanParam, cursorFromLinks, issueId, labelsFromIssue, listParams, matchesFilters, normalizeBaseUrl, parseIssueId, priorityFromIssue, statusFromIssue, subjectFromIssue, toIso };

const plugin = definePlugin({
  kind: PluginKind.SubjectBackend,
  name: NAME,
  version: VERSION,
  description: "Snyk issues subject backend plugin for Animus",
  subject_kinds: [SUBJECT_KIND],
  env_required: [
    { name: "SNYK_TOKEN", description: "Snyk API token.", required: true, sensitive: true },
    { name: "SNYK_ORG_ID", description: "Snyk organization ID.", required: true },
    { name: "SNYK_API_URL", description: "Optional Snyk API base URL. Defaults to https://api.snyk.io.", required: false },
    { name: "SNYK_API_VERSION", description: "Optional Snyk REST API version. Defaults to 2025-11-05.", required: false },
    { name: "SNYK_SCAN_ITEM_ID", description: "Optional scan item ID filter.", required: false },
    { name: "SNYK_SCAN_ITEM_TYPE", description: "Optional scan item type filter, for example project or environment.", required: false },
    { name: "SNYK_ISSUE_TYPE", description: "Optional Snyk issue type filter.", required: false },
    { name: "SNYK_SEVERITY", description: "Optional effective severity filter.", required: false },
    { name: "SNYK_STATUS", description: "Optional Snyk issue status filter.", required: false },
    { name: "SNYK_IGNORED", description: "Optional ignored filter, true or false.", required: false },
    { name: "SNYK_QUERY", description: "Optional local text query applied to list calls.", required: false },
  ],
  impl: buildBackend(),
});

function isDirectRun(): boolean {
  const entry = process.argv[1] ?? "";
  return entry.endsWith("index.cjs") || entry.endsWith("index.js") || entry.endsWith(NAME);
}

if (isDirectRun()) {
  plugin.run().catch((err) => {
    process.stderr.write(`[${NAME}] fatal: ${String(err)}\n`);
    process.exit(1);
  });
}
