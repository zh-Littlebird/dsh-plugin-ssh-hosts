/**
 * The model-facing view of the host inventory.
 *
 * A host the user marked `hiddenFromModel` must be indistinguishable from a host
 * that was never configured: it is absent from every listing, and each call that
 * names it fails with exactly the error a typo produces — same code, same
 * message, and a hint that only lists the visible aliases. Keeping the filter in
 * one facade (instead of in eleven tool bodies) means a future `ssh_*` tool
 * cannot silently opt out, the same way the session-consent gate works.
 *
 * The local Web management page and the command-history drawer keep using the
 * real {@link HostStore}: a human must still see, edit, test, and delete a hidden
 * host, and only that page may change its visibility.
 *
 * This is a tool-surface control, not a secrecy boundary: `hosts.json` still
 * holds the alias and address on disk.
 */
import type { AuditLog } from './audit.js';
import type { AddHostInput, HostStore, UpdateHostInput } from './hosts.js';
import type { DebugLogger } from './redact.js';
import type { HostRecord } from './types.js';
/** The subset of {@link HostStore} that model tools are allowed to call. */
export interface ModelHostStore {
    list(): Promise<HostRecord[]>;
    find(ref: string): Promise<HostRecord>;
    add(input: AddHostInput): Promise<HostRecord>;
    update(ref: string, patch: UpdateHostInput): Promise<HostRecord>;
    remove(ref: string): Promise<HostRecord>;
}
export interface ModelHostStoreOptions {
    /** Record a blocked attempt so the history drawer can explain a “not found”. */
    audit?: AuditLog;
    debug?: DebugLogger;
}
/**
 * Wrap a store so the model can only reach visible hosts.
 *
 * Every method is defensive: `add` strips the visibility flag outright, and
 * `update`/`remove` resolve the target through the filtered view before touching
 * the real store, so neither can be aimed at a hidden host by id or alias.
 */
export declare function createModelHostStore(store: HostStore, options?: ModelHostStoreOptions): ModelHostStore;
