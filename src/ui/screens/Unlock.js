// Unlock — password prompt with cooldown after consecutive wrong tries.
//
// Cooldown rationale: a brute-force attacker with offline access to the
// IndexedDB record can run Argon2 in batches without hitting our UI
// limit. The cooldown is therefore for the *online* path — a kid trying
// passwords on an unlocked device. Argon2 v3 (m=16180 KB, t=8) gives
// each guess ~150 ms on commodity hardware; 5 wrong attempts → 30 s
// cooldown caps the local guess rate at well under 1 / sec averaged.

import { useEffect, useState } from "preact/hooks";

import * as keystore from "../../keystore/index.js";
import { KeystoreWrongPasswordError } from "../../keystore/errors.js";
import { html } from "../htm.js";
import { setRoute } from "../router.js";
import { getAppState, setAppState, useAppState } from "../state.js";
import {
    Button,
    Card,
    Notice,
    PasswordField,
} from "../components.js";

const MAX_WRONG_BEFORE_COOLDOWN = 5;
const COOLDOWN_SECONDS = 30;

const canOpenStealthOnly = import.meta.env?.VITE_LOGOS_TESTNET21 === "1" &&
    import.meta.env?.VITE_LOGOS_STEALTH27 === "1";

// Bind the gate to this unlocked session, never to editable URL state. The
// grant marker belongs to the normal entry and stays intact for a later visit.
export function sessionRoute(session, route) {
    return session?.stealthOnly35 === true ? "/stealth" : route;
}

export function openPrimaryAccount(session) {
    if (!session?.stealthOnly35 || session.locked || getAppState().session !== session) return;
    session.stealthOnly35 = false;
    setRoute("/dashboard");
    setAppState({ session });
}

export function Unlock() {
    const { newTestnetWallet } = useAppState();
    const [pw, setPw] = useState("");
    const [busy, setBusy] = useState(false);
    const [err, setErr] = useState(null);
    const [wrongCount, setWrongCount] = useState(0);
    const [cooldownUntil, setCooldownUntil] = useState(0);
    const [tick, setTick] = useState(0);

    useEffect(() => {
        if (cooldownUntil <= Date.now()) return;
        const id = setInterval(() => setTick((x) => x + 1), 250);
        return () => clearInterval(id);
    }, [cooldownUntil]);

    const remaining = Math.max(0, Math.ceil((cooldownUntil - Date.now()) / 1000));
    const onCooldown = remaining > 0;
    void tick; // keep tick in deps so useEffect cleanup fires correctly

    async function submit(onlyOnce = false) {
        if (busy || onCooldown || (onlyOnce && !canOpenStealthOnly)) return;
        if (pw.length === 0) {
            setErr("Введите пароль.");
            return;
        }
        setErr(null);
        setBusy(true);
        try {
            const session = await keystore.unlock(pw);
            setPw("");
            if (onlyOnce) session.stealthOnly35 = true;
            setAppState({ session, newTestnetWallet: false, balance: null, head: null });
            setRoute(sessionRoute(session, "/dashboard"));
        } catch (e) {
            if (e instanceof KeystoreWrongPasswordError) {
                const next = wrongCount + 1;
                setWrongCount(next);
                if (next >= MAX_WRONG_BEFORE_COOLDOWN) {
                    setCooldownUntil(Date.now() + COOLDOWN_SECONDS * 1000);
                    setWrongCount(0);
                    setErr(`Слишком много попыток. Подожди ${COOLDOWN_SECONDS} с.`);
                } else {
                    const left = MAX_WRONG_BEFORE_COOLDOWN - next;
                    setErr(`Неверный пароль. Осталось попыток: ${left}.`);
                }
            } else {
                setErr(e?.message ?? String(e));
            }
        } finally {
            setBusy(false);
        }
    }

    return html`<div class="auth-shell">
        <div class="screen-narrow">
            <header class="onboarding-hero">
                <div class="hero-mark">Λ</div>
                <h1>LOGOS Wallet</h1>
                <p class="hero-tagline">Resonance Blockchain · Разблокировка</p>
            </header>
            <${Card}>
                ${newTestnetWallet && html`<p role="status">Кошелёк создан. Введите пароль ещё раз и нажмите
                    «Разблокировать». При первом обычном входе кошелёк отправит публичную заявку на 100 тестовых LGN.
                    Дождитесь подтверждения на главном экране.</p>`}
                <${PasswordField}
                    label="Пароль"
                    value=${pw}
                    onInput=${setPw}
                    autocomplete="current-password"
                    onKeyDown=${(e) => {
                        if (e.key === "Enter" && !busy && !onCooldown) submit();
                    }}
                />
                ${onCooldown
                    ? html`<${Notice} kind="warn">Заблокировано на ${remaining}с.<//>`
                    : null}
                ${err && !onCooldown ? html`<${Notice} kind="error">${err}<//>` : null}
                <div class="btn-stack">
                    <${Button}
                        busy=${busy}
                        disabled=${onCooldown}
                        onClick=${() => submit()}
                    >Разблокировать<//>
                    ${canOpenStealthOnly && html`<div>
                        <${Button} kind="secondary" disabled=${busy || onCooldown}
                            onClick=${() => submit(true)}>Отдельные адреса и KHE<//>
                        <p>После загрузки страницы отдельные адреса и квитанции доступны без обращения к сети.
                            Для отправки и проверки входящих по блокам потребуется подключение.
                            Публичная заявка на LGN откладывается до обычного входа.</p>
                    </div>`}
                    <${Button}
                        kind="ghost"
                        onClick=${() => setRoute("/onboarding")}
                    >Как открыть другой кошелёк?<//>
                </div>
            <//>
        </div>
    </div>`;
}
