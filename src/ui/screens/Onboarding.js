// Onboarding flow.
//
// Steps:
//   welcome    — choose Create or Restore
//   create-1   — show 24-word mnemonic + safety guidance
//   create-2   — confirm by re-typing 3 random words
//   create-3   — set password (confirm)
//   restore-1  — paste mnemonic
//   restore-2  — set password
//
// Both paths converge on `keystore.create({ password, mnemonic })`
// then redirect to /unlock so the user enters the password at least
// once before reaching the dashboard. (This is deliberate — using
// the same password to unlock immediately would skip the muscle
// memory step for a brand-new wallet.)

import { useEffect, useMemo, useState } from "preact/hooks";

import * as keystore from "../../keystore/index.js";
import {
    generateMnemonic,
    normalizeMnemonic,
    validateMnemonic,
} from "../../derive.js";
import { html } from "../htm.js";
import { setRoute } from "../router.js";
import { setAppState } from "../state.js";
import {
    Button,
    Card,
    Field,
    MnemonicGrid,
    Notice,
    PasswordField,
} from "../components.js";

import { passwordError } from "../../keystore/password.js";

export function Onboarding() {
    const [step, setStep] = useState("checking");
    const [mnemonic, setMnemonic] = useState(null);
    const [error, setError] = useState(null);

    useEffect(() => {
        let active = true;
        keystore.exists().then(
            (exists) => { if (active) setStep(exists ? "existing" : "welcome"); },
            () => { if (active) setStep("unavailable"); },
        );
        return () => { active = false; };
    }, []);

    async function saveWallet(password) {
        setError(null);
        try {
            await keystore.create({ password, mnemonic, register33: step === "create-3" });
            setMnemonic(null);
            if (import.meta.env?.VITE_LOGOS_TESTNET21 === "1")
                setAppState({ newTestnetWallet: step === "create-3" });
            setRoute("/unlock");
        } catch (e) {
            if (e instanceof keystore.KeystoreAlreadyExistsError) {
                setMnemonic(null);
                setStep("conflict");
                return;
            }
            setError("Не удалось сохранить кошелёк. Проверьте доступ к хранилищу браузера и повторите попытку.");
        }
    }

    if (step === "checking" || step === "unavailable") {
        return html`<div class="auth-shell"><div class="screen-narrow">
            <${Card} title="Хранилище браузера">
                ${step === "checking" ? "Проверяем наличие кошелька…" : html`
                    <p>Не удалось открыть хранилище. Проверьте, разрешено ли этому сайту сохранять данные в браузере.</p>
                    <${Button} onClick=${() => location.reload()}>Повторить проверку<//>
                `}
            <//>
        </div></div>`;
    }

    if (step === "existing" || step === "conflict") {
        return html`<div class="auth-shell"><div class="screen-narrow">
            <${Card} title="В этом браузере уже есть кошелёк">
                ${step === "conflict" ? html`<${Notice} kind="warn">Эта попытка не сохранила новый кошелёк. Прежняя запись осталась без изменений.<//>` : null}
                <p>Откройте сохранённый кошелёк с его прежним паролем.</p>
                <p>Чтобы создать или восстановить другой кошелёк, откройте этот сайт в отдельном постоянном профиле браузера.</p>
                <p class="muted">Сохраните доступ к первому профилю. Очистка данных сайта удалит локальный кошелёк.</p>
                <${Button} onClick=${() => setRoute("/unlock")}>Открыть сохранённый кошелёк<//>
            <//>
        </div></div>`;
    }

    // Welcome ──────────────────────────────────────────────────
    if (step === "welcome") {
        return html`<div class="auth-shell"><div class="screen-narrow">
            <header class="onboarding-hero">
                <div class="hero-mark">Λ</div>
                <h1>LOGOS Wallet</h1>
                <p class="hero-tagline">post-quantum • stealth-by-default • permissionless</p>
            </header>
            <${Card} title="Начало работы">
                <p>Этот кошелёк хранит ключи в твоём браузере, зашифрованные паролем,
                который знаешь только ты. Твоя <em>seed-фраза</em> — главная резервная копия;
                кошелёк показывает её один раз, ты записываешь её, и восстановить её
                с этого устройства больше нельзя.</p>
                <div class="btn-stack">
                    <${Button} onClick=${() => {
                        setError(null);
                        const m = generateMnemonic();
                        setMnemonic(m);
                        setStep("create-1");
                    }}>Создать новый кошелёк<//>
                    <${Button} kind="secondary" onClick=${() => {
                        setError(null);
                        setMnemonic("");
                        setStep("restore-1");
                    }}>Восстановить по seed-фразе<//>
                </div>
            <//>
        </div></div>`;
    }

    // Create — show mnemonic ──────────────────────────────────
    if (step === "create-1") {
        const words = mnemonic ? mnemonic.split(" ") : [];
        return html`<div class="auth-shell"><div class="screen-narrow">
            <${Card} title="Ваша seed-фраза" kind="grave">
                <${Notice} kind="warn">Запиши эти 24 слова на бумагу, по порядку.
                Любой, у кого есть эта фраза, контролирует кошелёк. Без неё восстановить
                доступ нельзя — даже нам.<//>
                <${MnemonicGrid} words=${words} />
                <div class="btn-stack">
                    <${Button} onClick=${() => setStep("create-2")}>Я записал<//>
                    <${Button} kind="ghost" onClick=${() => setStep("welcome")}>Назад<//>
                </div>
            <//>
        </div></div>`;
    }

    // Create — confirm 3 words ────────────────────────────────
    if (step === "create-2") {
        return html`<${ConfirmMnemonic}
            mnemonic=${mnemonic}
            onConfirmed=${() => setStep("create-3")}
            onBack=${() => setStep("create-1")}
        />`;
    }

    // Create — set password ───────────────────────────────────
    if (step === "create-3") {
        return html`<${SetPassword}
            registration=${import.meta.env?.VITE_LOGOS_TESTNET21 === "1"}
            buttonLabel="Создать кошелёк"
            error=${error}
            onSubmit=${saveWallet}
            onBack=${() => setStep("create-2")}
        />`;
    }

    // Restore — paste mnemonic ────────────────────────────────
    if (step === "restore-1") {
        return html`<${RestoreMnemonic}
            initial=${mnemonic ?? ""}
            onValid=${(m) => {
                setMnemonic(m);
                setStep("restore-2");
            }}
            onBack=${() => setStep("welcome")}
        />`;
    }

    // Restore — set password ──────────────────────────────────
    if (step === "restore-2") {
        return html`<${SetPassword}
            buttonLabel="Восстановить кошелёк"
            error=${error}
            onSubmit=${saveWallet}
            onBack=${() => setStep("restore-1")}
        />`;
    }

    return null; // unreachable
}

// ─── sub-components ─────────────────────────────────────────────

function ConfirmMnemonic(props) {
    const { mnemonic, onConfirmed, onBack } = props;
    const words = useMemo(() => mnemonic.split(" "), [mnemonic]);
    // Pick 3 distinct indexes deterministically per-mount via
    // crypto.getRandomValues so the user can't shortcut by re-mounting.
    const challenge = useMemo(() => pickN(words.length, 3), [words.length]);
    const [inputs, setInputs] = useState(["", "", ""]);
    const [err, setErr] = useState(null);

    function check() {
        for (let i = 0; i < challenge.length; i++) {
            const idx = challenge[i];
            const got = inputs[i].trim().toLowerCase();
            if (got !== words[idx]) {
                setErr(`Слово №${idx + 1} не совпадает.`);
                return;
            }
        }
        setErr(null);
        onConfirmed();
    }

    return html`<div class="auth-shell"><div class="screen-narrow">
        <${Card} title="Подтверждение seed-фразы">
            <p class="muted">Введи указанные слова, чтобы убедиться, что ты их записал.</p>
            ${challenge.map(
                (idx, i) => html`<${Field}
                    label=${`Слово №${idx + 1}`}
                    value=${inputs[i]}
                    onInput=${(v) => setInputs(inputs.map((x, j) => (j === i ? v : x)))}
                    autocomplete="off"
                    spellcheck=${false}
                />`,
            )}
            ${err ? html`<${Notice} kind="error">${err}<//>` : null}
            <div class="btn-stack">
                <${Button} onClick=${check}>Проверить<//>
                <${Button} kind="ghost" onClick=${onBack}>Показать фразу снова<//>
            </div>
        <//>
    </div></div>`;
}

function RestoreMnemonic(props) {
    const { initial, onValid, onBack } = props;
    const [text, setText] = useState(initial);
    const [err, setErr] = useState(null);

    function submit() {
        const normalized = normalizeMnemonic(text);
        if (!validateMnemonic(normalized)) {
            setErr("Эта seed-фраза неверна (неверное слово или контрольная сумма). Проверь написание и порядок слов.");
            return;
        }
        setErr(null);
        onValid(normalized);
    }

    return html`<div class="auth-shell"><div class="screen-narrow">
        <${Card} title="Восстановление по seed-фразе">
            <p class="muted">
                Вставь свою фразу из 12 / 15 / 18 / 21 / 24 слов, разделённых пробелами.
                Мы проверяем контрольную сумму BIP-39 локально, прежде чем продолжить.
            </p>
            <label class="field">
                <span class="field-label">Seed-фраза</span>
                <textarea
                    class="field-input mnemonic-textarea"
                    rows="4"
                    autocomplete="off"
                    spellcheck=${false}
                    value=${text}
                    onInput=${(e) => setText(e.target.value)}
                ></textarea>
            </label>
            ${err ? html`<${Notice} kind="error">${err}<//>` : null}
            <div class="btn-stack">
                <${Button} onClick=${submit}>Продолжить<//>
                <${Button} kind="ghost" onClick=${onBack}>Назад<//>
            </div>
        <//>
    </div></div>`;
}

function SetPassword(props) {
    const { buttonLabel, error, onSubmit, onBack } = props;
    const [pw, setPw] = useState("");
    const [pw2, setPw2] = useState("");
    const [busy, setBusy] = useState(false);
    const [localErr, setLocalErr] = useState(null);

    useEffect(() => {
        if (error) setBusy(false);
    }, [error]);

    async function submit() {
        if (busy) return;
        const issue = passwordError(pw);
        if (issue) {
            setLocalErr(issue);
            return;
        }
        if (pw !== pw2) {
            setLocalErr("Пароли не совпадают.");
            return;
        }
        setLocalErr(null);
        setBusy(true);
        try {
            await onSubmit(pw);
        } finally {
            setBusy(false);
        }
    }

    return html`<div class="auth-shell"><div class="screen-narrow">
        <${Card} title="Установите пароль">
            ${props.registration && html`<p>После входа кошелёк автоматически подпишет заявку на 100 тестовых LGN.
            Первые 500 новых адресов получают по одной выдаче. Адрес и открытые ключи регистрации будут публичными.
            Тестовые LGN не имеют денежной стоимости.</p>`}
            <p class="muted">Пароль защищает кошелёк в этом профиле браузера. Выберите уникальный пароль длиной от 12 до 256 символов. Подойдёт фраза из нескольких слов с пробелами.
            Если вы его забудете, для восстановления понадобится seed-фраза.</p>
            <${PasswordField}
                label="Пароль"
                value=${pw}
                onInput=${setPw}
                autocomplete="new-password"
            />
            <${PasswordField}
                label="Подтвердите пароль"
                value=${pw2}
                onInput=${setPw2}
                autocomplete="new-password"
            />
            ${localErr ? html`<${Notice} kind="error">${localErr}<//>` : null}
            ${error ? html`<${Notice} kind="error">${error}<//>` : null}
            <div class="btn-stack">
                <${Button} busy=${busy} onClick=${submit}>${buttonLabel}<//>
                <${Button} kind="ghost" disabled=${busy} onClick=${onBack}>Назад<//>
            </div>
        <//>
    </div></div>`;
}

/**
 * Pick `count` distinct integers in [0, n). Cryptographic RNG —
 * users testing the wallet on the same device can't game the
 * challenge by remounting.
 */
function pickN(n, count) {
    const out = new Set();
    const buf = new Uint32Array(count * 8);
    crypto.getRandomValues(buf);
    let i = 0;
    while (out.size < count && i < buf.length) {
        out.add(buf[i] % n);
        i++;
    }
    return [...out].sort((a, b) => a - b);
}
