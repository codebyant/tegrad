// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Antônio Miranda <oi@antmiranda.dev>

import { z } from "zod";
import { type CommandRegistry, defineCommand } from "../registry";
import { roleGrantSchema } from "../roles";
import { keyIdSchema, onBehalfOfSchema } from "../schemas";
import { serverIdSchema, sleepErrorCodeSchema } from "./server";

export const SUBSCRIPTION_TOPICS = ["server.status", "server.backup", "server.modpack"] as const;
export const subscriptionTopicSchema = z.enum(SUBSCRIPTION_TOPICS);
export type SubscriptionTopic = z.infer<typeof subscriptionTopicSchema>;

export const SERVER_STATES = ["stopped", "starting", "running", "stopping", "crashed"] as const;
export const serverStateSchema = z.enum(SERVER_STATES);
export type ServerState = z.infer<typeof serverStateSchema>;

export const serverStatusChangedSchema = z.object({
  server_id: serverIdSchema,
  state: serverStateSchema,
  at: z.number().int().nonnegative(),
  players: z
    .object({
      online: z.number().int().nonnegative(),
      max: z.number().int().nonnegative(),
    })
    .nullable()
    .optional(),
  motd: z.string().max(256).nullable().optional(),
  sleeping: z.boolean().optional(),
  sleep_error: sleepErrorCodeSchema.nullable().optional(),
});
export type ServerStatusChanged = z.infer<typeof serverStatusChangedSchema>;

export const agentSubscribeBodySchema = z
  .object({
    topics: z.array(subscriptionTopicSchema).min(1).max(SUBSCRIPTION_TOPICS.length),
  })
  .strict();
export type AgentSubscribeBody = z.infer<typeof agentSubscribeBodySchema>;

export const agentMembersSetBodySchema = z
  .object({
    grant: roleGrantSchema,
  })
  .strict();
export type AgentMembersSetBody = z.infer<typeof agentMembersSetBodySchema>;

export const agentMembersRevokeBodySchema = z
  .object({
    account: keyIdSchema,
    servers: z.array(serverIdSchema).min(1).max(256).optional(),
  })
  .strict();
export type AgentMembersRevokeBody = z.infer<typeof agentMembersRevokeBodySchema>;

export const AUDIT_TRIGGERS = ["idle_stop", "wake_on_join", "wake_limited"] as const;
export const auditTriggerSchema = z.enum(AUDIT_TRIGGERS);
export type AuditTrigger = z.infer<typeof auditTriggerSchema>;

export const auditPlayerSchema = z.string().regex(/^[A-Za-z0-9_]{1,16}$/);

export const auditEntrySchema = z
  .object({
    at: z.number().int().nonnegative(),
    type: z.string().min(1),
    server_id: serverIdSchema,
    account: keyIdSchema,
    ok: z.boolean(),
    error_code: z.string().min(1).optional(),
    on_behalf_of: onBehalfOfSchema.optional(),
    trigger: auditTriggerSchema.optional(),
    player: auditPlayerSchema.optional(),
  })
  .strict();
export type AuditEntry = z.infer<typeof auditEntrySchema>;

export const agentAuditListBodySchema = z
  .object({
    server_id: serverIdSchema.optional(),
    before: z.number().int().nonnegative().optional(),
    limit: z.number().int().min(1).max(200).default(50),
  })
  .strict();
export type AgentAuditListBody = z.infer<typeof agentAuditListBodySchema>;

export const agentAuditListResultSchema = z
  .object({
    entries: z.array(auditEntrySchema),
  })
  .strict();
export type AgentAuditListResult = z.infer<typeof agentAuditListResultSchema>;

/** `refresh` asks the release channel; without it the agent answers with what it knows. */
export const agentUpdateCheckBodySchema = z.object({ refresh: z.boolean().optional() }).strict();
export type AgentUpdateCheckBody = z.infer<typeof agentUpdateCheckBodySchema>;

/** Empty on purpose: the caller never picks the version, the URL or the file. */
export const agentUpdateApplyBodySchema = z.object({}).strict();
export type AgentUpdateApplyBody = z.infer<typeof agentUpdateApplyBodySchema>;

export const AGENT_UPDATE_STATES = ["idle", "downloading", "applying", "failed"] as const;
export const agentUpdateStateSchema = z.enum(AGENT_UPDATE_STATES);
export type AgentUpdateState = z.infer<typeof agentUpdateStateSchema>;

/** Result of both update commands. After `applying` the agent restarts, so ask again. */
export const agentUpdateStatusSchema = z.object({
  current_version: z.string().min(1).max(128),
  latest_version: z.string().min(1).max(128).nullable(),
  update_available: z.boolean(),
  channel: z.enum(["stable", "beta", "nightly"]),
  /** Whether the agent also updates by itself. */
  auto: z.boolean(),
  state: agentUpdateStateSchema,
  target_version: z.string().min(1).max(128).nullable(),
  last_check_at: z.number().int().nonnegative().nullable(),
  last_error: z
    .object({ code: z.string().min(1).max(64), at: z.number().int().nonnegative() })
    .nullable(),
});
export type AgentUpdateStatus = z.infer<typeof agentUpdateStatusSchema>;

export const agentSubscribeCommand = defineCommand({
  type: "agent.subscribe",
  level: "session",
  minRole: "viewer",
  body: agentSubscribeBodySchema,
});

export const agentUnsubscribeCommand = defineCommand({
  type: "agent.unsubscribe",
  level: "session",
  minRole: "viewer",
  body: agentSubscribeBodySchema,
});

export const agentMembersSetCommand = defineCommand({
  type: "agent.members.set",
  level: "account",
  minRole: "admin",
  body: agentMembersSetBodySchema,
});

export const agentMembersRevokeCommand = defineCommand({
  type: "agent.members.revoke",
  level: "account",
  minRole: "admin",
  body: agentMembersRevokeBodySchema,
});

export const agentAuditListCommand = defineCommand({
  type: "agent.audit.list",
  level: "session",
  minRole: "admin",
  body: agentAuditListBodySchema,
});

export const agentUpdateCheckCommand = defineCommand({
  type: "agent.update.check",
  level: "session",
  minRole: "viewer",
  body: agentUpdateCheckBodySchema,
});

export const agentUpdateApplyCommand = defineCommand({
  type: "agent.update.apply",
  level: "sudo",
  minRole: "admin",
  body: agentUpdateApplyBodySchema,
});

export const AGENT_COMMANDS = [
  agentSubscribeCommand,
  agentUnsubscribeCommand,
  agentMembersSetCommand,
  agentMembersRevokeCommand,
  agentAuditListCommand,
  agentUpdateCheckCommand,
  agentUpdateApplyCommand,
] as const;

export function registerAgentCommands(registry: CommandRegistry): CommandRegistry {
  return registry.registerAll(AGENT_COMMANDS);
}
