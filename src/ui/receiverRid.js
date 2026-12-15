import { stealthRid } from "../once44.js";

async function writeClipboard(text) {
    if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(text);
        return;
    }
    const field = document.createElement("textarea");
    field.value = text;
    field.readOnly = true;
    field.style.position = "fixed";
    field.style.left = "-9999px";
    document.body.appendChild(field);
    try {
        field.select();
        if (!document.execCommand("copy")) throw Error();
    } finally {
        field.remove();
    }
}

// Only for a newly reserved ticket. The persisted high-water mark remains in
// reserve27. Neither this guard nor the clipboard controls on-chain reuse.
export function receiverRid(address, domain) {
    const rid = stealthRid(address, domain);
    let claimed = false;
    return {
        rid,
        async copy(write = writeClipboard) {
            if (claimed) throw Error("Для следующего перевода создайте новый стелс-RID.");
            claimed = true;
            try {
                await write(rid);
            } catch {
                claimed = false;
                throw Error("Не удалось скопировать стелс-RID. Разрешите копирование и повторите попытку. Адрес сохранён на экране.");
            }
        }
    };
}
