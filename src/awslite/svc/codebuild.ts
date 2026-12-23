import { jsonClient } from "../json.js";
import { type Page, ProtocolInputError } from "../protocol.js";
import { bool, list, opt, str, struct } from "../shape.js";
import { ARN, checkPattern, checkToken, clientOptions, type ServiceOptions } from "./service.js";

// AWS CodeBuild (JSON 1.1, target CodeBuild_20161006, host codebuild.<region>, signed as `codebuild`): the three reads
// of the cicd-identity collector (collectors/aws/cicd-identity.ts).

const TARGET = "CodeBuild_20161006";

const PROJECT_NAME = /^[A-Za-z0-9][A-Za-z0-9\-_]{1,254}$/;
const WORD = /^[A-Za-z0-9_.:-]{1,128}$/;
const BATCH_MAX = 100;
const TOKEN = 4096;
// A buildspec is up to 1 MiB; it is read only to learn whether it spans lines.
const BUILDSPEC_MAX = 1_048_576;
const LIST = { maxResponseBytes: 4 * 1024 * 1024 } as const;
const BATCH = { maxResponseBytes: 32 * 1024 * 1024 } as const;

export interface CodeBuildFilter {
  readonly type: string | null;
  readonly pattern: string | null;
  readonly excludeMatchedPattern: boolean | null;
}

export interface CodeBuildProject {
  readonly name: string | null;
  readonly arn: string | null;
  readonly serviceRole: string | null;
  readonly sourceType: string | null;
  readonly sourceAuthType: string | null;
  // The buildspec spans lines (an inline spec, not the file in the repository); null when the project has no source.
  readonly buildspecInline: boolean | null;
  readonly environmentType: string | null;
  readonly image: string | null;
  readonly privilegedMode: boolean | null;
  // Each variable's name and type; the value is never read.
  readonly environmentVariables: readonly { readonly name: string | null; readonly type: string | null }[];
  readonly projectVisibility: string | null;
  readonly badgeEnabled: boolean | null;
  // null: the project has no webhook; otherwise its filter groups.
  readonly webhookFilterGroups: readonly (readonly CodeBuildFilter[])[] | null;
}

export interface CodeBuildSourceCredential {
  readonly arn: string | null;
  readonly serverType: string | null;
  readonly authType: string | null;
}

export interface CodeBuildClient {
  listProjects(token: string | null): Promise<Page<string>>;
  batchGetProjects(
    names: readonly string[],
  ): Promise<{ projects: readonly CodeBuildProject[]; projectsNotFound: readonly string[] }>;
  listSourceCredentials(): Promise<readonly CodeBuildSourceCredential[]>;
}

const Filter = struct({
  type: opt(str({ pattern: WORD })),
  pattern: opt(str({ maxLength: 2048 })),
  excludeMatchedPattern: opt(bool()),
});

const Project = struct({
  name: opt(str({ maxLength: 255 })),
  arn: opt(str({ pattern: ARN })),
  serviceRole: opt(str({ maxLength: 2048 })),
  source: opt(
    struct({
      type: opt(str({ pattern: WORD })),
      buildspec: opt(str({ maxLength: BUILDSPEC_MAX })),
      auth: opt(struct({ type: opt(str({ pattern: WORD })) })),
    }),
  ),
  environment: opt(
    struct({
      type: opt(str({ pattern: WORD })),
      image: opt(str({ maxLength: 512 })),
      privilegedMode: opt(bool()),
      environmentVariables: opt(
        list(struct({ name: opt(str({ maxLength: 255 })), type: opt(str({ pattern: WORD })) }), { maxItems: 1000 }),
      ),
    }),
  ),
  projectVisibility: opt(str({ pattern: WORD })),
  badge: opt(struct({ badgeEnabled: opt(bool()) })),
  webhook: opt(struct({ filterGroups: opt(list(list(Filter, { maxItems: 100 }), { maxItems: 100 })) })),
});

export function codeBuildClient(opts: ServiceOptions): CodeBuildClient {
  const client = jsonClient({ ...clientOptions("codebuild", opts), version: "1.1", targetPrefix: TARGET });
  return {
    async listProjects(token) {
      const r = await client.call(
        "ListProjects",
        { nextToken: checkToken(token, TOKEN) },
        struct({
          projects: opt(list(str({ maxLength: 255 }), { maxItems: 100 })),
          nextToken: opt(str({ maxLength: TOKEN })),
        }),
        LIST,
      );
      return { items: r.value.projects ?? [], next: r.value.nextToken };
    },

    async batchGetProjects(names) {
      if (!Array.isArray(names) || names.length < 1 || names.length > BATCH_MAX) {
        throw new ProtocolInputError(`project names are 1 to ${BATCH_MAX}`);
      }
      const sent = names.map((n) => checkPattern(n, PROJECT_NAME, "project name"));
      const r = await client.call(
        "BatchGetProjects",
        { names: sent },
        struct({
          projects: opt(list(Project, { maxItems: BATCH_MAX })),
          projectsNotFound: opt(list(str({ maxLength: 255 }), { maxItems: BATCH_MAX })),
        }),
        BATCH,
      );
      const projects = (r.value.projects ?? []).map((p) => ({
        name: p.name,
        arn: p.arn,
        serviceRole: p.serviceRole,
        sourceType: p.source?.type ?? null,
        sourceAuthType: p.source?.auth?.type ?? null,
        buildspecInline: p.source === null ? null : (p.source.buildspec ?? "").includes("\n"),
        environmentType: p.environment?.type ?? null,
        image: p.environment?.image ?? null,
        privilegedMode: p.environment?.privilegedMode ?? null,
        environmentVariables: (p.environment?.environmentVariables ?? []).map((v) => ({ name: v.name, type: v.type })),
        projectVisibility: p.projectVisibility,
        badgeEnabled: p.badge?.badgeEnabled ?? null,
        webhookFilterGroups: p.webhook === null ? null : (p.webhook.filterGroups ?? []),
      }));
      return { projects, projectsNotFound: r.value.projectsNotFound ?? [] };
    },

    async listSourceCredentials() {
      const r = await client.call(
        "ListSourceCredentials",
        {},
        struct({
          sourceCredentialsInfos: opt(
            list(
              struct({
                arn: opt(str({ pattern: ARN })),
                serverType: opt(str({ pattern: WORD })),
                authType: opt(str({ pattern: WORD })),
              }),
              { maxItems: 100 },
            ),
          ),
        }),
        LIST,
      );
      return r.value.sourceCredentialsInfos ?? [];
    },
  };
}
