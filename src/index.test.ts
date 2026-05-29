import { describe, expect, it } from "vitest";
import { booleanParam, cursorFromLinks, issueId, labelsFromIssue, listParams, matchesFilters, normalizeBaseUrl, parseIssueId, priorityFromIssue, statusFromIssue, subjectFromIssue, toIso } from "./index.js";

const config = {
  apiBaseUrl: "https://api.snyk.io",
  token: "token",
  orgId: "81e93f62-135f-48bc-84d0-47f16822313f",
  apiVersion: "2025-11-05",
  scanItemId: "24c8e771-ab3b-4e85-ac4f-f73950ba4acf",
  scanItemType: "environment",
  issueType: "cloud",
  severity: "medium",
  issueStatus: "open",
  ignored: "false",
  query: "s3 bucket",
};

const issue = {
  id: "d8db944b-d25a-477d-9c26-a63befad8ada",
  type: "issue",
  attributes: {
    classes: [
      { id: "data", source: "snyk-cloud", type: "rule-category" },
      { id: "CIS-AWS_v1.4.0_2.1.2", source: "CIS-AWS_v1.4.0", type: "compliance" },
    ],
    coordinates: [{ representations: [{ resource_path: "aws_s3_bucket.bucket" }] }],
    created_at: "2026-01-01T00:00:00Z",
    description: "S3 bucket policy should deny HTTP requests.",
    effective_severity_level: "medium",
    ignored: false,
    key: "bucket-policy-https",
    key_asset: "bucket-asset",
    problems: [{ id: "SNYK-CC-00181", source: "snyk-cloud", type: "rule" }],
    resolution: undefined,
    severities: [{ level: "medium", score: 5.3, source: "Snyk", version: "4.0" }],
    status: "open",
    title: "S3 bucket policies should only allow requests that use HTTPS",
    tool: "snyk://cloud",
    type: "cloud",
    updated_at: "2026-01-02T00:00:00Z",
  },
  relationships: {
    organization: {
      data: { id: "81e93f62-135f-48bc-84d0-47f16822313f", type: "organization" },
    },
    scan_item: {
      data: { id: "24c8e771-ab3b-4e85-ac4f-f73950ba4acf", type: "environment" },
    },
  },
};

describe("Snyk issue subject mapping", () => {
  it("normalizes URLs and parses ids", () => {
    expect(normalizeBaseUrl(undefined, "https://api.snyk.io")).toBe("https://api.snyk.io");
    expect(normalizeBaseUrl("https://api.eu.snyk.io/", "x")).toBe("https://api.eu.snyk.io");
    expect(issueId("abc")).toBe("snyk.issue:abc");
    expect(parseIssueId("snyk.issue:abc")).toBe("abc");
    expect(parseIssueId("abc")).toBe("abc");
    expect(() => parseIssueId("")).toThrow(/expected id/);
  });

  it("maps statuses, labels, and priority", () => {
    expect(statusFromIssue(issue)).toBe("ready");
    expect(statusFromIssue({ ...issue, attributes: { ...issue.attributes, status: "resolved" } })).toBe("done");
    expect(statusFromIssue({ ...issue, attributes: { ...issue.attributes, ignored: true } })).toBe("cancelled");
    expect(statusFromIssue({ ...issue, attributes: { ...issue.attributes, status: "pending" } })).toBe("in-progress");
    expect(priorityFromIssue(issue)).toBe(3);
    expect(labelsFromIssue(config, issue)).toEqual(["81e93f62-135f-48bc-84d0-47f16822313f", "open", "medium", "cloud", "snyk://cloud", "bucket-policy-https", "bucket-asset", "24c8e771-ab3b-4e85-ac4f-f73950ba4acf", "environment", "SNYK-CC-00181", "data", "CIS-AWS_v1.4.0_2.1.2"]);
  });

  it("builds list params and parses cursors", () => {
    expect(booleanParam("yes")).toBe("true");
    expect(booleanParam("0")).toBe("false");
    expect(listParams(config, { limit: 2, cursor: "cursor-1" })).toEqual({
      version: "2025-11-05",
      starting_after: "cursor-1",
      limit: "10",
      "scan_item.id": "24c8e771-ab3b-4e85-ac4f-f73950ba4acf",
      "scan_item.type": "environment",
      type: "cloud",
      effective_severity_level: "medium",
      status: "open",
      ignored: "false",
    });
    expect(cursorFromLinks({ next: "https://api.snyk.io/rest/orgs/o/issues?starting_after=v1.cursor" })).toBe("v1.cursor");
    expect(cursorFromLinks({})).toBeNull();
  });

  it("applies filters and dates", () => {
    expect(toIso("2026-01-01T00:00:00Z")).toBe("2026-01-01T00:00:00.000Z");
    expect(matchesFilters(config, issue, { labels_all: ["medium"], status: ["ready"] })).toBe(true);
    expect(matchesFilters(config, issue, { labels_all: ["critical"] })).toBe(false);
    expect(matchesFilters(config, issue, { status: ["done"] })).toBe(false);
    expect(matchesFilters(config, issue, { updated_since: "2026-02-01T00:00:00.000Z" })).toBe(false);
  });

  it("emits required Animus subject fields", () => {
    expect(subjectFromIssue(config, issue)).toMatchObject({
      id: "snyk.issue:d8db944b-d25a-477d-9c26-a63befad8ada",
      kind: "snyk.issue",
      title: "S3 bucket policies should only allow requests that use HTTPS",
      description: "S3 bucket policy should deny HTTP requests.",
      native_status: "open",
      status: "ready",
      priority: 3,
      labels: ["81e93f62-135f-48bc-84d0-47f16822313f", "open", "medium", "cloud", "snyk://cloud", "bucket-policy-https", "bucket-asset", "24c8e771-ab3b-4e85-ac4f-f73950ba4acf", "environment", "SNYK-CC-00181", "data", "CIS-AWS_v1.4.0_2.1.2"],
    });
  });
});
