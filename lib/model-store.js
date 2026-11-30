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
import { SshHostsError } from './types.js';
function isHidden(host) {
    return host.hiddenFromModel === true;
}
function matches(host, ref) {
    return host.id === ref || host.alias === ref;
}
function visibleOf(hosts) {
    return hosts.filter((host) => !isHidden(host));
}
/** Byte-for-byte the error {@link HostStore.find} raises, built from visible hosts. */
function notFound(ref, visible) {
    const available = visible.map((host) => host.alias).join('、') || '无';
    return new SshHostsError('HOST_NOT_FOUND', `未找到主机：${ref}`, `现有主机：${available}`);
}
/**
 * Wrap a store so the model can only reach visible hosts.
 *
 * Every method is defensive: `add` strips the visibility flag outright, and
 * `update`/`remove` resolve the target through the filtered view before touching
 * the real store, so neither can be aimed at a hidden host by id or alias.
 */
export function createModelHostStore(store, options = {}) {
    const reportBlocked = async (host, operation) => {
        options.debug?.(`model store blocked a hidden host: ${operation} ${host.alias} (${host.id})`);
        await options.audit?.append({
            action: 'blocked',
            server: host.alias,
            hostId: host.id,
            user: host.username,
            ok: false,
            code: 'HIDDEN_FROM_MODEL',
        });
    };
    /**
     * A hidden host still owns its alias, but saying “alias exists” would betray
     * that it exists. Report a plain “alias unavailable” instead; a conflict with a
     * visible host keeps the store's own explanatory error.
     */
    const assertAliasUnknown = async (alias, ownId) => {
        if (alias === undefined)
            return;
        const owner = (await store.list()).find((host) => host.alias === alias && host.id !== ownId);
        if (owner === undefined || !isHidden(owner))
            return;
        throw new SshHostsError('INVALID_ALIAS', `别名不可用：${alias}`, '请换一个别名');
    };
    const findVisible = async (ref) => {
        const hosts = await store.list();
        const hit = hosts.find((host) => matches(host, ref) && !isHidden(host));
        if (hit !== undefined)
            return hit;
        const hidden = hosts.find((host) => matches(host, ref));
        if (hidden !== undefined)
            await reportBlocked(hidden, 'find');
        throw notFound(ref, visibleOf(hosts));
    };
    // Standalone closures rather than `this.find`: a caller that destructures the
    // facade (or passes a method reference around) must not break the filter.
    const updateVisible = async (ref, patch) => {
        const current = await findVisible(ref);
        await assertAliasUnknown(patch.alias, current.id);
        return store.update(current.id, patch);
    };
    const removeVisible = async (ref) => {
        const current = await findVisible(ref);
        return store.remove(current.id);
    };
    const addVisible = async (input) => {
        await assertAliasUnknown(input.alias.trim(), null);
        const { hiddenFromModel: _ignored, ...rest } = input;
        // A host the model creates is always visible: only the Web page may hide.
        return store.add({ ...rest, hiddenFromModel: false });
    };
    return {
        async list() {
            return visibleOf(await store.list());
        },
        find: findVisible,
        add: addVisible,
        update: updateVisible,
        remove: removeVisible,
    };
}
