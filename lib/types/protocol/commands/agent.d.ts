import { z } from "zod";
import { type CommandRegistry } from "../registry";
export declare const SUBSCRIPTION_TOPICS: readonly ["server.status", "server.backup", "server.modpack"];
export declare const subscriptionTopicSchema: z.ZodEnum<{
    "server.backup": "server.backup";
    "server.modpack": "server.modpack";
    "server.status": "server.status";
}>;
export type SubscriptionTopic = z.infer<typeof subscriptionTopicSchema>;
export declare const SERVER_STATES: readonly ["stopped", "starting", "running", "stopping", "crashed"];
export declare const serverStateSchema: z.ZodEnum<{
    crashed: "crashed";
    running: "running";
    starting: "starting";
    stopped: "stopped";
    stopping: "stopping";
}>;
export type ServerState = z.infer<typeof serverStateSchema>;
export declare const serverStatusChangedSchema: z.ZodObject<{
    server_id: z.ZodString;
    state: z.ZodEnum<{
        crashed: "crashed";
        running: "running";
        starting: "starting";
        stopped: "stopped";
        stopping: "stopping";
    }>;
    at: z.ZodNumber;
    players: z.ZodOptional<z.ZodNullable<z.ZodObject<{
        online: z.ZodNumber;
        max: z.ZodNumber;
    }, z.core.$strip>>>;
    motd: z.ZodOptional<z.ZodNullable<z.ZodString>>;
    sleeping: z.ZodOptional<z.ZodBoolean>;
    sleep_error: z.ZodOptional<z.ZodNullable<z.ZodEnum<{
        port_in_use: "port_in_use";
        port_shared: "port_shared";
        start_failed: "start_failed";
        wake_limited: "wake_limited";
    }>>>;
}, z.core.$strip>;
export type ServerStatusChanged = z.infer<typeof serverStatusChangedSchema>;
export declare const agentSubscribeBodySchema: z.ZodObject<{
    topics: z.ZodArray<z.ZodEnum<{
        "server.backup": "server.backup";
        "server.modpack": "server.modpack";
        "server.status": "server.status";
    }>>;
}, z.core.$strict>;
export type AgentSubscribeBody = z.infer<typeof agentSubscribeBodySchema>;
export declare const agentMembersSetBodySchema: z.ZodObject<{
    grant: z.ZodObject<{
        v: z.ZodLiteral<1>;
        kind: z.ZodLiteral<"server-role">;
        account_key: z.ZodString;
        agent: z.ZodString;
        servers: z.ZodUnion<readonly [z.ZodLiteral<"*">, z.ZodArray<z.ZodString>]>;
        role: z.ZodEnum<{
            admin: "admin";
            editor: "editor";
            operator: "operator";
            viewer: "viewer";
        }>;
        commands: z.ZodOptional<z.ZodArray<z.ZodString>>;
        issued_at: z.ZodNumber;
        expires_at: z.ZodOptional<z.ZodNumber>;
        sig: z.ZodString;
    }, z.core.$strict>;
}, z.core.$strict>;
export type AgentMembersSetBody = z.infer<typeof agentMembersSetBodySchema>;
export declare const agentMembersRevokeBodySchema: z.ZodObject<{
    account: z.ZodString;
    servers: z.ZodOptional<z.ZodArray<z.ZodString>>;
}, z.core.$strict>;
export type AgentMembersRevokeBody = z.infer<typeof agentMembersRevokeBodySchema>;
export declare const AUDIT_TRIGGERS: readonly ["idle_stop", "wake_on_join", "wake_limited"];
export declare const auditTriggerSchema: z.ZodEnum<{
    idle_stop: "idle_stop";
    wake_limited: "wake_limited";
    wake_on_join: "wake_on_join";
}>;
export type AuditTrigger = z.infer<typeof auditTriggerSchema>;
export declare const auditPlayerSchema: z.ZodString;
export declare const auditEntrySchema: z.ZodObject<{
    at: z.ZodNumber;
    type: z.ZodString;
    server_id: z.ZodString;
    account: z.ZodString;
    ok: z.ZodBoolean;
    error_code: z.ZodOptional<z.ZodString>;
    on_behalf_of: z.ZodOptional<z.ZodObject<{
        via: z.ZodLiteral<"discord">;
        user_id: z.ZodString;
        display_name: z.ZodString;
        guild_id: z.ZodString;
    }, z.core.$strict>>;
    trigger: z.ZodOptional<z.ZodEnum<{
        idle_stop: "idle_stop";
        wake_limited: "wake_limited";
        wake_on_join: "wake_on_join";
    }>>;
    player: z.ZodOptional<z.ZodString>;
}, z.core.$strict>;
export type AuditEntry = z.infer<typeof auditEntrySchema>;
export declare const agentAuditListBodySchema: z.ZodObject<{
    server_id: z.ZodOptional<z.ZodString>;
    before: z.ZodOptional<z.ZodNumber>;
    limit: z.ZodDefault<z.ZodNumber>;
}, z.core.$strict>;
export type AgentAuditListBody = z.infer<typeof agentAuditListBodySchema>;
export declare const agentAuditListResultSchema: z.ZodObject<{
    entries: z.ZodArray<z.ZodObject<{
        at: z.ZodNumber;
        type: z.ZodString;
        server_id: z.ZodString;
        account: z.ZodString;
        ok: z.ZodBoolean;
        error_code: z.ZodOptional<z.ZodString>;
        on_behalf_of: z.ZodOptional<z.ZodObject<{
            via: z.ZodLiteral<"discord">;
            user_id: z.ZodString;
            display_name: z.ZodString;
            guild_id: z.ZodString;
        }, z.core.$strict>>;
        trigger: z.ZodOptional<z.ZodEnum<{
            idle_stop: "idle_stop";
            wake_limited: "wake_limited";
            wake_on_join: "wake_on_join";
        }>>;
        player: z.ZodOptional<z.ZodString>;
    }, z.core.$strict>>;
}, z.core.$strict>;
export type AgentAuditListResult = z.infer<typeof agentAuditListResultSchema>;
/** `refresh` asks the release channel; without it the agent answers with what it knows. */
export declare const agentUpdateCheckBodySchema: z.ZodObject<{
    refresh: z.ZodOptional<z.ZodBoolean>;
}, z.core.$strict>;
export type AgentUpdateCheckBody = z.infer<typeof agentUpdateCheckBodySchema>;
/** Empty on purpose: the caller never picks the version, the URL or the file. */
export declare const agentUpdateApplyBodySchema: z.ZodObject<{}, z.core.$strict>;
export type AgentUpdateApplyBody = z.infer<typeof agentUpdateApplyBodySchema>;
export declare const AGENT_UPDATE_STATES: readonly ["idle", "downloading", "applying", "failed"];
export declare const agentUpdateStateSchema: z.ZodEnum<{
    applying: "applying";
    downloading: "downloading";
    failed: "failed";
    idle: "idle";
}>;
export type AgentUpdateState = z.infer<typeof agentUpdateStateSchema>;
/** Result of both update commands. After `applying` the agent restarts, so ask again. */
export declare const agentUpdateStatusSchema: z.ZodObject<{
    current_version: z.ZodString;
    latest_version: z.ZodNullable<z.ZodString>;
    update_available: z.ZodBoolean;
    channel: z.ZodEnum<{
        beta: "beta";
        nightly: "nightly";
        stable: "stable";
    }>;
    auto: z.ZodBoolean;
    state: z.ZodEnum<{
        applying: "applying";
        downloading: "downloading";
        failed: "failed";
        idle: "idle";
    }>;
    target_version: z.ZodNullable<z.ZodString>;
    last_check_at: z.ZodNullable<z.ZodNumber>;
    last_error: z.ZodNullable<z.ZodObject<{
        code: z.ZodString;
        at: z.ZodNumber;
    }, z.core.$strip>>;
}, z.core.$strip>;
export type AgentUpdateStatus = z.infer<typeof agentUpdateStatusSchema>;
export declare const agentSubscribeCommand: import("..").CommandDefinition<"agent.subscribe", {
    topics: ("server.backup" | "server.modpack" | "server.status")[];
}>;
export declare const agentUnsubscribeCommand: import("..").CommandDefinition<"agent.unsubscribe", {
    topics: ("server.backup" | "server.modpack" | "server.status")[];
}>;
export declare const agentMembersSetCommand: import("..").CommandDefinition<"agent.members.set", {
    grant: {
        v: 1;
        kind: "server-role";
        account_key: string;
        agent: string;
        servers: "*" | string[];
        role: "admin" | "editor" | "operator" | "viewer";
        commands?: string[] | undefined;
        issued_at: number;
        expires_at?: number | undefined;
        sig: string;
    };
}>;
export declare const agentMembersRevokeCommand: import("..").CommandDefinition<"agent.members.revoke", {
    account: string;
    servers?: string[] | undefined;
}>;
export declare const agentAuditListCommand: import("..").CommandDefinition<"agent.audit.list", {
    server_id?: string | undefined;
    before?: number | undefined;
    limit: number;
}>;
export declare const agentUpdateCheckCommand: import("..").CommandDefinition<"agent.update.check", {
    refresh?: boolean | undefined;
}>;
export declare const agentUpdateApplyCommand: import("..").CommandDefinition<"agent.update.apply", Record<string, never>>;
export declare const AGENT_COMMANDS: readonly [import("..").CommandDefinition<"agent.subscribe", {
    topics: ("server.backup" | "server.modpack" | "server.status")[];
}>, import("..").CommandDefinition<"agent.unsubscribe", {
    topics: ("server.backup" | "server.modpack" | "server.status")[];
}>, import("..").CommandDefinition<"agent.members.set", {
    grant: {
        v: 1;
        kind: "server-role";
        account_key: string;
        agent: string;
        servers: "*" | string[];
        role: "admin" | "editor" | "operator" | "viewer";
        commands?: string[] | undefined;
        issued_at: number;
        expires_at?: number | undefined;
        sig: string;
    };
}>, import("..").CommandDefinition<"agent.members.revoke", {
    account: string;
    servers?: string[] | undefined;
}>, import("..").CommandDefinition<"agent.audit.list", {
    server_id?: string | undefined;
    before?: number | undefined;
    limit: number;
}>, import("..").CommandDefinition<"agent.update.check", {
    refresh?: boolean | undefined;
}>, import("..").CommandDefinition<"agent.update.apply", Record<string, never>>];
export declare function registerAgentCommands(registry: CommandRegistry): CommandRegistry;
