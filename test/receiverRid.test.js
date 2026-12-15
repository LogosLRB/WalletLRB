import { it, expect, vi, afterEach } from "vitest";
import { generateMnemonic, secretsFromMnemonic } from "../src/derive.js";
import { address27, lastIssued27, reserve27 } from "../src/stealth27.js";
import { readStealthRid } from "../src/once44.js";
import { receiverRid } from "../src/ui/receiverRid.js";

const root = secretsFromMnemonic(generateMnemonic());
const domain = "de".repeat(32);
afterEach(() => vi.unstubAllGlobals());

it("copies once, protects a pending copy and keeps previously issued RIDs valid", async () => {
    const first = await reserve27(root, domain, 42);
    const a = receiverRid(address27(root, domain, first), domain);
    let done;
    const write = vi.fn(() => new Promise(resolve => { done = resolve; }));
    const pending = a.copy(write);
    await expect(a.copy(write)).rejects.toThrow("новый стелс-RID");
    done();
    await pending;
    await expect(a.copy(write)).rejects.toThrow("новый стелс-RID");
    expect(write).toHaveBeenCalledTimes(1);
    expect(write).toHaveBeenCalledWith(a.rid);
    expect(await lastIssued27(root, domain)).toBe(first);
    // A second tab with a stale cursor must still receive a new index.
    const second = await reserve27(root, domain, 42);
    const b = receiverRid(address27(root, domain, second), domain);
    const next = vi.fn();
    await b.copy(next);
    expect(second).toBe(first + 1);
    expect(next).toHaveBeenCalledWith(b.rid);
    expect(b.rid).not.toBe(a.rid);
    for (const [index, ticket] of [[first, a], [second, b]]) {
        expect(readStealthRid(ticket.rid, domain).address).toBe(address27(root, domain, index));
    }
});

it("retains the same ticket after a denied clipboard write or failed browser fallback", async () => {
    const index = await reserve27(root, domain);
    const ticket = receiverRid(address27(root, domain, index), domain);
    const writeText = vi.fn().mockRejectedValueOnce(Error("denied")).mockResolvedValueOnce(undefined);
    vi.stubGlobal("navigator", { clipboard:{ writeText } });
    await expect(ticket.copy()).rejects.toThrow("Не удалось скопировать");
    const field = { style:{}, select:vi.fn(), remove:vi.fn() };
    vi.stubGlobal("navigator", {});
    vi.stubGlobal("document", {
        createElement:() => field, body:{ appendChild:vi.fn() }, execCommand:() => false
    });
    await expect(ticket.copy()).rejects.toThrow("Не удалось скопировать");
    expect(field.remove).toHaveBeenCalledTimes(1);
    vi.stubGlobal("navigator", { clipboard:{ writeText } });
    await ticket.copy();
    expect(writeText.mock.calls).toEqual([[ticket.rid], [ticket.rid]]);
    expect(await lastIssued27(root, domain)).toBe(index);
});
