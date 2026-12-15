import { it, expect, vi } from "vitest";
import { plan504,confirmedFunding504 } from "../src/send504.js";
const quote = (final,notes=[]) => plan504({final,amount:100000,notes,openBalance:1000000,ordinaryFee:783,shieldedFee:783});
for(const final of ["transfer","unshield"]){
    it(final+" cannot add an unapproved public debit or silently change its total",()=>{
        const pay=vi.fn(), plan=quote(final);
        expect(plan.topUp).toBeGreaterThan(0);
        for(const approvedPublicDebit of [undefined,0,plan.topUp,plan.fromOpen+1,true,"100000"]){
            expect(()=>confirmedFunding504({plan,pay,approvedPublicDebit})).toThrow("Публичное пополнение");
        }
        const approvedPublicDebit=plan.fromOpen;
        const changed={...plan,fee:{...plan.fee,ordinary:plan.fee.ordinary+1}};
        expect(()=>confirmedFunding504({plan:changed,approvedPublicDebit,pay})).toThrow();
        expect(()=>confirmedFunding504({plan,approvedPublicDebit})).toThrow();
        expect(pay).not.toHaveBeenCalled();
    });
    it(final+" gets no public payment capability if funded by the pool",()=>{
        const plan=quote(final,[{value:200000,nf:"t",height:1}]);
        expect(plan.topUp).toBe(0);
        expect(confirmedFunding504({plan})).toBeNull();
        expect(()=>confirmedFunding504({plan,pay:vi.fn()})).toThrow();
    });
    it(final+" permits one public debit up to the confirmed amount even after an uncertain response",async()=>{
        const plan=quote(final),pay=vi.fn().mockRejectedValueOnce(Error("unknown"));
        const spend=confirmedFunding504({plan,approvedPublicDebit:plan.fromOpen,pay});
        const limit=BigInt(plan.topUp);
        expect(()=>spend("d",limit+1n,{})).toThrow();
        await expect(spend("d",limit,{})).rejects.toThrow("unknown");
        expect(()=>spend("d",limit,{})).toThrow();
        expect(pay).toHaveBeenCalledTimes(1);
    });
}
