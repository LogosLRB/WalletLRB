import { sha256 } from "@noble/hashes/sha2";
import { bytesToHex } from "@noble/hashes/utils";
import { STAKE_COOLDOWN_BLOCKS, STAKE_SIG_VERSION, StakeError, sessionRid,
    requireFullPosition, signStakeAction, validateValidatorRid } from "./staking.js";
import { changeStakeRecovery, getState } from "./wallet_store.js";

const kinds = Object.freeze({ undelegate: "StakeUndelegate", claim: "StakeClaim" });
const isHeight = value => Number.isSafeInteger(value) && value > 0;
const isHash = value => typeof value === "string" && /^[0-9a-f]{64}$/.test(value);
const digest = fields => bytesToHex(sha256(new TextEncoder().encode(JSON.stringify(fields))));

function stakeScope(chain, rid) {
    return digest(["LOGOS:STAKE:RECOVERY:SCOPE:v2", chain.baseUrl, chain.paymentNetworkDomain ?? null, rid]);
}

export async function pendingStakeRecovery(chain, rid) {
    const scope = stakeScope(chain, rid);
    return (await getState()).stakeRecovery?.[scope];
}

function orderDigest(scope, kind, rid, validator, nonce, signature) {
    // Both service payloads authorize amount zero. Keep the signature hash only.
    return digest(["LOGOS:STAKE:RECOVERY:ORDER:v2", scope, kind, rid, validator, nonce, signature]);
}

export function stakeUnlockHeight(position) {
    const exit = position?.undelegate_height;
    if (position?.undelegating !== true || !isHeight(position.height) || !isHeight(exit) || exit < position.height) return null;
    const unlock = exit + STAKE_COOLDOWN_BLOCKS;
    return isHeight(unlock) && (position.unlock_at_height == null || position.unlock_at_height === unlock)
        ? unlock : null;
}

export function stakeClaimable(position, finalized) {
    const unlock = stakeUnlockHeight(position);
    return unlock !== null && isHeight(finalized) && finalized >= unlock;
}

function reviewedPosition(mine, rid, validator, action, head) {
    if (!Array.isArray(mine?.delegations)) {
        throw new StakeError("Не удалось прочитать позиции стейкинга.", "position_unavailable");
    }
    const matches = mine.delegations.filter(row => row?.validator === validator);
    const [position] = matches;
    if (matches.length !== 1 || position.rid !== rid || !isHeight(position.height) ||
        !Number.isSafeInteger(position.amount) || position.amount <= 0) {
        throw new StakeError("Не удалось сверить позицию у выбранного валидатора.", "position_unavailable");
    }
    if (action === "undelegate" && (position.undelegating !== false ||
        position.undelegate_height != null || position.unlock_at_height != null)) {
        throw new StakeError("Выход из этой позиции уже начат.", "exit_started");
    }
    if (action === "claim" && !stakeClaimable(position, head.finalized)) {
        throw new StakeError("Срок ожидания ещё не завершён в финализированных блоках.", "cooldown_active");
    }
    return { amount: position.amount, createdAt: position.height, unlockAt: stakeUnlockHeight(position) };
}

function nextNonce(response, rid) {
    const { next, current, rid: owner } = response ?? {};
    if (!isHeight(next) || (current !== undefined && current !== next - 1) ||
        (owner !== undefined && owner !== rid)) {
        throw new StakeError("Не удалось сверить номер поручения.", "bad_nonce_response");
    }
    return next;
}

function checkFinalizedHead(head) {
    if (!Number.isSafeInteger(head?.finalized) || head.finalized < 0 ||
        !Number.isSafeInteger(head.height) || head.height < head.finalized) {
        throw new StakeError("Не удалось прочитать финализированную высоту.", "finality_unavailable");
    }
}

export async function confirmStakeOperation(chain, session, options, confirm, current = () => true) {
    const { action, validator } = options;
    requireFullPosition(options);
    if (action !== "undelegate" && action !== "claim") throw new TypeError("Invalid stake recovery action");
    validateValidatorRid(validator);
    const rid = sessionRid(session);
    const scope = stakeScope(chain, rid);
    const isCurrent = () => current() && stakeScope(chain, rid) === scope;
    const check = () => {
        if (!isCurrent()) throw new StakeError("Сеанс стейкинга изменился.", "session_changed");
    };
    if ((await getState()).stakeRecovery?.[scope]) {
        throw new StakeError("Сначала проверьте ожидающее поручение стейкинга.", "stake_pending");
    }
    check();
    const head = await chain.head();
    checkFinalizedHead(head);
    const nonce = nextNonce(await chain.stakeNonce(rid), rid);
    const position = reviewedPosition(await chain.stakeMy(rid), rid, validator, action, head);
    check();
    if (!(await confirm({ rid, validator, nonce, ...position }))) return null;
    check();

    // A changed position or authorization nonce requires a new confirmation.
    const fresh = reviewedPosition(await chain.stakeMy(rid), rid, validator, action, head);
    check();
    const latestNonce = nextNonce(await chain.stakeNonce(rid), rid);
    check();
    if (latestNonce !== nonce || fresh.amount !== position.amount ||
        fresh.createdAt !== position.createdAt || fresh.unlockAt !== position.unlockAt) {
        throw new StakeError("Позиция или номер поручения изменились. Подтвердите операцию заново.", "position_changed");
    }

    const order = { rid, validator, amount: 0, stake_nonce: nonce };
    const signature = signStakeAction({ action, ...order }, session.secrets.ed25519Seed);
    const pending = { action, validator, nonce, amount: position.amount, createdAt: position.createdAt,
        nextHeight: head.finalized + 1, id: orderDigest(scope, kinds[action], rid, validator, nonce, signature) };
    const reserved = await changeStakeRecovery(scope, existing => {
        check();
        return existing ? null : { pending };
    });
    if (!reserved) throw new StakeError("Сначала проверьте ожидающее поручение стейкинга.", "stake_pending");
    // Check once more after the durable write and before dispatch.
    if (!isCurrent()) {
        await changeStakeRecovery(scope, existing => existing?.id === pending.id ? {} : null);
        throw new StakeError("Сеанс стейкинга изменился.", "session_changed");
    }

    const body = { ...order, version: STAKE_SIG_VERSION, sig_hex: signature };
    try {
        if (action === "undelegate") await chain.stakeUndelegate(body);
        else await chain.stakeClaim(body);
    } catch (error) {
        // These service route responses occur before submission. Other outcomes
        // may have reached the node, including a 503 with no transaction ID.
        if (error?.kind === "http" && [400, 401, 403, 405, 422].includes(error.status)) {
            await changeStakeRecovery(scope, existing => existing?.id === pending.id ? {} : null);
            throw error;
        }
    }
    return pending;
}

async function finalizedBlocks(chain, first, count) {
    const { blocks } = await chain.publicBlocks(first, count) ?? {};
    if (!Array.isArray(blocks) || blocks.length !== count || blocks.some((block, i) =>
        block?.height !== first + i || !isHash(block.block_hash) || !Array.isArray(block.txs) ||
        (i > 0 && block.prev_hash !== blocks[i - 1].block_hash))) {
        throw new StakeError("Не удалось сверить диапазон финализированных блоков.", "receipt_unavailable");
    }
    return blocks;
}

// Match the exact signed order, not a balance change or a cooldown height.
function findOrder(blocks, scope, rid, pending) {
    let found;
    for (const block of blocks) {
        for (const tx of block.txs) {
            const payload = tx?.payload;
            if (payload?.kind !== kinds[pending.action] || payload.user_rid !== rid ||
                payload.validator !== pending.validator || payload.stake_nonce !== pending.nonce ||
                orderDigest(scope, payload.kind, rid, pending.validator, pending.nonce, payload.user_sig_hex) !== pending.id) continue;
            if (found || !isHash(tx.id) || !tx.from || tx.from !== tx.to || tx.amount !== 0 ||
                tx.fee !== 0 || tx.bundle_verified || Object.keys(payload).length !== 5) {
                throw new StakeError("Не удалось сверить служебную транзакцию.", "receipt_mismatch");
            }
            found = { txid: tx.id, height: block.height, hash: block.block_hash };
        }
    }
    return found;
}

// The service path exposes the node's durable finality through head and txStatus.
// The position read is only a search hint, including when it comes from legacy nodes.
export async function reconcileStakeRecovery(chain, rid, { mine, head, current = () => true } = {}) {
    const scope = stakeScope(chain, rid);
    const isCurrent = () => current() && stakeScope(chain, rid) === scope;
    const pending = (await getState()).stakeRecovery?.[scope];
    if (!pending || !isCurrent()) return {};
    head ??= await chain.head();
    checkFinalizedHead(head);
    const first = pending.nextHeight;
    if (head.finalized < first) return { pending };

    const position = pending.action === "undelegate" && Array.isArray(mine?.delegations)
        ? mine.delegations.find(row => row?.rid === rid && row.validator === pending.validator &&
            row.height === pending.createdAt && row.amount === pending.amount && stakeUnlockHeight(row) !== null)
        : null;
    const hint = position?.undelegate_height;
    let found;
    let nextHeight = first;
    if (hint > first && hint <= head.finalized) {
        found = findOrder(await finalizedBlocks(chain, hint, 1), scope, rid, pending);
    }
    if (!found && isCurrent()) {
        const count = Math.min(50, head.finalized - first + 1);
        found = findOrder(await finalizedBlocks(chain, first, count), scope, rid, pending);
        nextHeight += count;
    }
    if (!isCurrent()) return {};
    if (!found) {
        await changeStakeRecovery(scope, existing => isCurrent() && existing?.id === pending.id &&
            existing.nextHeight < nextHeight ? { pending: { ...existing, nextHeight } } : null);
        return { pending };
    }

    const status = await chain.txStatus(found.txid);
    if (!isCurrent()) return {};
    if (status?.txid !== found.txid || status.height !== found.height || status.status !== "finalized") return { pending };
    const [block] = await finalizedBlocks(chain, found.height, 1);
    const match = findOrder([block], scope, rid, pending);
    if (!isCurrent()) return {};
    if (match?.txid !== found.txid || match.hash !== found.hash) return { pending };

    const receipt = { kind: "stake_" + pending.action, validator: pending.validator, amount: pending.amount,
        txid: found.txid, block_height: found.height, status: "finalized", ts: Math.floor(Date.now() / 1000) };
    const recorded = await changeStakeRecovery(scope, existing => isCurrent() && existing?.id === pending.id
        ? { receipt } : null);
    return recorded ? { receipt } : {};
}
