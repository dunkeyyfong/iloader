import { useEffect, useRef, useState } from "react";
import "./AppleID.css";
import { invoke } from "@tauri-apps/api/core";
import { emit, listen } from "@tauri-apps/api/event";
import { load } from "@tauri-apps/plugin-store";
import { Modal } from "./components/Modal";
import { toast } from "sonner";
import { useStore } from "./StoreContext";
import { useError } from "./ErrorContext";
import { Certificate } from "./pages/Certificates";
import { useTranslation } from "react-i18next";

const storePromise = load("data.json");

type DeveloperTeam = {
  teamId: string;
  name: string | null;
  teamType: string | null;
  status: string | null;
};

type AccountInfo = {
  email: string;
  team: DeveloperTeam;
};

type Prompt<T> = {
  requestId: string;
  data: T;
};

export const AppleID = ({
  loggedInAs,
  setLoggedInAs,
  noKeyringAvailable,
}: {
  loggedInAs: string | null;
  setLoggedInAs: (id: string | null) => void;
  noKeyringAvailable: boolean;
}) => {
  const { t } = useTranslation();
  const [storedIds, setStoredIds] = useState<string[]>([]);
  const [forceUpdateIds, setForceUpdateIds] = useState<number>(0);
  const [emailInput, setEmailInput] = useState<string>("");
  const [passwordInput, setPasswordInput] = useState<string>("");
  const [saveCredentials, setSaveCredentials] = useState<boolean>(false);
  const [tfaRequestId, setTfaRequestId] = useState<string | null>(null);
  const [teamPrompt, setTeamPrompt] = useState<Prompt<DeveloperTeam[]> | null>(null);
  const [selectedTeamId, setSelectedTeamId] = useState("");
  const [selectedTeam, setSelectedTeam] = useState<DeveloperTeam | null>(null);
  const [listenersReady, setListenersReady] = useState(false);
  const [signingIn, setSigningIn] = useState(false);
  const signInPending = useRef(false);
  const [tfaFailed, setTfaFailed] = useState(false);
  const [tfaCode, setTfaCode] = useState<string>("");
  const [addAccountOpen, setAddAccountOpen] = useState<boolean>(false);
  const [anisetteServer] = useStore<string>(
    "anisetteServer3-1",
    "mac-ani.jkcoxson.com",
  );
  const [certPrompt, setCertPrompt] = useState<Prompt<Certificate[]> | null>(null);
  const [selectedSerials, setSelectedSerials] = useState<string[]>([]);
  const { err } = useError();

  useEffect(() => {
    let getLoggedInAs = async () => {
      const account = await invoke<AccountInfo | null>("get_account_info");
      setSelectedTeam(account?.team ?? null);
      setLoggedInAs(account?.email ?? null);
    };
    let getStoredIds = async () => {
      const store = await storePromise;
      let ids = (await store.get<string[]>("ids")) ?? [];
      setStoredIds(ids);
    };

    void getLoggedInAs().catch((e) => err(t("apple_id.login_failed"), e));
    void getStoredIds().catch((e) => err(t("apple_id.login_failed"), e));
  }, [forceUpdateIds]);

  useEffect(() => {
    let disposed = false;
    const cleanup: (() => void)[] = [];

    const register = (registration: Promise<() => void>) =>
      registration.then((unlisten) => {
        if (disposed) unlisten();
        else cleanup.push(unlisten);
      });

    void Promise.all([
      register(listen<Prompt<{ lastError: string | null }>>("2fa-required", ({ payload }) => {
        if (disposed) return;
        setTfaCode("");
        setTfaFailed(Boolean(payload.data.lastError));
        setTfaRequestId(payload.requestId);
      })),
      register(listen<Prompt<DeveloperTeam[]>>("team-selection-required", ({ payload }) => {
        if (disposed) return;
        setSelectedTeamId("");
        setTeamPrompt(payload);
      })),
      register(listen<Prompt<Certificate[]>>("max-certs-reached", ({ payload }) => {
        if (disposed) return;
        setSelectedSerials([]);
        setCertPrompt(payload);
      })),
      register(listen<string>("apple-id-prompt-closed", ({ payload }) => {
        if (disposed) return;
        setTfaRequestId((id) => id === payload ? null : id);
        setTeamPrompt((request) => request?.requestId === payload ? null : request);
        setCertPrompt((request) => request?.requestId === payload ? null : request);
      })),
    ]).then(() => {
      if (!disposed) setListenersReady(true);
    }).catch(() => {
      if (!disposed) toast.error(t("apple_id.prompt_failed"));
    });

    return () => {
      disposed = true;
      cleanup.forEach((unlisten) => unlisten());
    };
  }, []);

  const signIn = (command: "login_new" | "login_stored", args: Record<string, unknown>) => {
    if (!listenersReady || signInPending.current) return;
    signInPending.current = true;
    setSigningIn(true);

    const promise = async () => {
      try {
        await invoke(command, { ...args, anisetteServer });
        const account = await invoke<AccountInfo | null>("get_account_info");
        setSelectedTeam(account?.team ?? null);
        setLoggedInAs(account?.email ?? null);
        setAddAccountOpen(false);
        setForceUpdateIds((v) => v + 1);
      } finally {
        signInPending.current = false;
        setSigningIn(false);
        setTfaRequestId(null);
        setTfaCode("");
        setTeamPrompt(null);
        setPasswordInput("");
      }
    };
    toast.promise(promise, {
      loading: t("apple_id.logging_in"),
      success: t("apple_id.logged_in_success"),
      error: (e) =>
        e?.type === "canceled" ? t("apple_id.selection_canceled") : err(t("apple_id.login_failed"), e),
    });
  };

  const signOut = (changeTeam: boolean) => {
    const promise = async () => {
      await invoke("invalidate_account");
      if (changeTeam && loggedInAs) {
        const savedEmail = storedIds.find((email) => email.toLowerCase() === loggedInAs);
        setEmailInput(savedEmail ?? loggedInAs);
        setAddAccountOpen(!savedEmail);
        setPasswordInput("");
        setSaveCredentials(false);
        setLoggedInAs(null);
        setSelectedTeam(null);
        if (savedEmail) signIn("login_stored", { email: savedEmail });
      } else {
        setLoggedInAs(null);
        setSelectedTeam(null);
      }
    };
    toast.promise(promise, {
      loading: t("apple_id.signing_out"),
      error: (e) => err(t("apple_id.sign_out_failed"), e),
      success: t("apple_id.signed_out_success"),
    });
  };

  const respond = async (event: string, requestId: string, data: string | string[] | null) => {
    try {
      await emit(event, { requestId, data });
    } catch {
      toast.error(t("apple_id.prompt_failed"));
    }
  };

  return (
    <>
      <h2 style={{ marginTop: 0 }}>{t("apple_id.title")}</h2>
      <div className="credentials-container">
        {loggedInAs && (
          <div className="logged-in-as card green">
            <div className="logged-info">
              <span className="logged-label">{t("apple_id.logged_in_as")}</span>
              <span className="logged-value">{loggedInAs}</span>
              {selectedTeam && (
                <>
                  <span className="logged-label">{t("apple_id.developer_team")}</span>
                  <span className="logged-value">{selectedTeam.name ?? t("apple_id.unknown")}</span>
                  <span className="logged-label">{t("apple_id.team_id")}</span>
                  <span className="logged-value">{selectedTeam.teamId}</span>
                </>
              )}
            </div>
            <div className="action-row">
              <button type="button" className="action-button" onClick={() => signOut(true)}>
                {t("apple_id.change_team")}
              </button>
              <button
                type="button"
                className="action-button danger"
                onClick={() => signOut(false)}
              >
                {t("apple_id.sign_out")}
              </button>
            </div>
          </div>
        )}
        {storedIds.length > 0 && (
          <div className="stored-ids">
            <h3 style={{ margin: 0 }}>{t("apple_id.saved_logins")}</h3>
            <div className="stored-container card">
              {storedIds.map((id) => (
                <div key={id} className="stored">
                  <div className="stored-email">{id}</div>
                  <div className="action-row">
                    {!loggedInAs && (
                      <button
                        type="button"
                        className="action-button primary"
                        disabled={signingIn || !listenersReady}
                        onClick={() => signIn("login_stored", { email: id })}
                      >
                        {t("apple_id.sign_in")}
                      </button>
                    )}
                    <button
                      type="button"
                      className="action-button danger"
                      disabled={signingIn}
                      onClick={async () => {
                        let promise = async () => {
                          await invoke("delete_account", { email: id });
                          setForceUpdateIds((v) => v + 1);
                        };
                        toast.promise(promise, {
                          loading: t("apple_id.deleting"),
                          error: (e) => err(t("apple_id.deletion_failed"), e),
                          success: t("apple_id.deleted_success"),
                        });
                      }}
                    >
                      {t("common.delete")}
                    </button>
                  </div>
                </div>
              ))}
              {!addAccountOpen && (
                <div
                  className="stored add-account"
                  onClick={() => {
                    setAddAccountOpen(true);
                  }}
                >
                  {t("apple_id.add_account")}
                </div>
              )}
            </div>
          </div>
        )}
        {!loggedInAs && (storedIds.length === 0 || addAccountOpen) && (
          <div className="new-login">
            {storedIds.length > 0 && <h3>{t("apple_id.new_login")}</h3>}
            <form
              className="credentials"
              onSubmit={async (e) => {
                e.preventDefault();
                if (!emailInput || !passwordInput) {
                  toast.warning(t("apple_id.enter_email_password"));
                  return;
                }
                signIn("login_new", {
                  email: emailInput,
                  password: passwordInput,
                  saveCredentials: saveCredentials && !noKeyringAvailable,
                });
              }}
            >
              <input
                type="text"
                placeholder={t("apple_id.email_placeholder")}
                value={emailInput}
                onChange={(e) => setEmailInput(e.target.value)}
              />
              <input
                type="password"
                placeholder={t("apple_id.password_placeholder")}
                value={passwordInput}
                onChange={(e) => setPasswordInput(e.target.value)}
              />
              {noKeyringAvailable ? (
                <p className="settings-hint credentials-warning">
                  {t("apple_id.no_keyring_available")}
                </p>
              ) : (
                <div className="save-credentials">
                  <input
                    type="checkbox"
                    id="save-credentials"
                    checked={saveCredentials}
                    onChange={(e) => setSaveCredentials(e.target.checked)}
                  />
                  <label htmlFor="save-credentials">
                    {t("apple_id.save_credentials")}
                  </label>
                </div>
              )}
              <button type="submit" disabled={signingIn || !listenersReady}>
                {t("apple_id.login")}
              </button>
              {addAccountOpen && storedIds.length > 0 && (
                <button
                  type="button"
                  onClick={() => {
                    setAddAccountOpen(false);
                  }}
                >
                  {t("common.cancel")}
                </button>
              )}
            </form>
          </div>
        )}
      </div>
      <Modal sizeFit isOpen={tfaRequestId !== null} zIndex={2000}>
        <h2>{t("apple_id.two_factor_title")}</h2>
        <p>{t("apple_id.two_factor_prompt")}</p>
        {tfaFailed && <p role="alert">{t("apple_id.verification_failed")}</p>}
        <form
          onSubmit={async (e) => {
            e.preventDefault();
            if (!/^\d{6}$/.test(tfaCode)) {
              toast.warning(t("apple_id.valid_6digit"));
              return;
            }
            if (tfaRequestId) await respond("2fa-response", tfaRequestId, tfaCode);
          }}
        >
          <input
            type="text"
            inputMode="numeric"
            autoComplete="one-time-code"
            placeholder={t("apple_id.verification_placeholder")}
            value={tfaCode}
            onChange={(e) => setTfaCode(e.target.value)}
            style={{ marginRight: "0.5em" }}
          />
          <button type="submit">{t("apple_id.submit")}</button>
        </form>
      </Modal>
      <Modal sizeFit isOpen={teamPrompt !== null} zIndex={2000}>
        <section className="developer-team-picker" aria-labelledby="developer-team-title">
          <header className="developer-team-header">
            <h2 id="developer-team-title">{t("apple_id.select_team_title")}</h2>
            <p>{t("apple_id.select_team_description")}</p>
          </header>
          <fieldset className="developer-team-list" aria-labelledby="developer-team-title">
            {teamPrompt?.data.map((team) => (
              <label className="developer-team-option" key={team.teamId}>
                <input
                  type="radio"
                  name="developer-team"
                  value={team.teamId}
                  checked={selectedTeamId === team.teamId}
                  onChange={() => setSelectedTeamId(team.teamId)}
                />
                <span className="developer-team-details">
                  <strong>{team.name ?? t("apple_id.unknown")}</strong>
                  <span className="developer-team-metadata">
                    {team.teamType ?? t("apple_id.unknown")}
                  </span>
                  <span className="developer-team-metadata">
                    {t("apple_id.team_id")} <code>{team.teamId}</code>
                  </span>
                </span>
                {team.status && (
                  <span className="developer-team-status">
                    <span className="developer-team-status-label">{t("apple_id.team_status")}</span>
                    {team.status}
                  </span>
                )}
              </label>
            ))}
          </fieldset>
          <p className="developer-team-hint">{t("apple_id.personal_team_availability")}</p>
          <footer className="developer-team-actions">
            <button
              type="button"
              className="developer-team-cancel"
              onClick={() => {
                if (teamPrompt) void respond("team-selection-response", teamPrompt.requestId, null);
              }}
            >
              {t("common.cancel")}
            </button>
            <button
              type="button"
              className="developer-team-continue"
              disabled={!teamPrompt?.data.some((team) => team.teamId === selectedTeamId)}
              onClick={() => {
                if (teamPrompt) void respond("team-selection-response", teamPrompt.requestId, selectedTeamId);
              }}
            >
              {t("apple_id.continue")}
            </button>
          </footer>
        </section>
      </Modal>
      <Modal sizeFit isOpen={certPrompt !== null} zIndex={2000}>
        <h2 className="cert-header">{t("apple_id.max_certs_title")}</h2>
        <p className="certs-desc">{t("apple_id.choose_certificates_to_revoke")}</p>
        <div className="team-list">
          {certPrompt?.data.map((cert) => (
            <label className="team-option" key={cert.serialNumber}>
              <input
                type="checkbox"
                checked={selectedSerials.includes(cert.serialNumber)}
                onChange={(event) => {
                  const checked = event.target.checked;
                  setSelectedSerials((prev) => checked
                    ? [...prev, cert.serialNumber]
                    : prev.filter((serial) => serial !== cert.serialNumber));
                }}
              />
              <span>{cert.name} · {cert.machineName} · {cert.serialNumber}</span>
            </label>
          ))}
        </div>
        <div className="certs-buttons">
          <button
            className="action-button"
            onClick={() => certPrompt && respond("max-certs-response", certPrompt.requestId, null)}
          >
            {t("common.cancel")}
          </button>
          <button
            className="action-button danger"
            disabled={selectedSerials.length === 0}
            onClick={() => certPrompt && respond("max-certs-response", certPrompt.requestId, selectedSerials)}
          >
            {t("certificates.revoke")}
          </button>
        </div>
      </Modal>
    </>
  );
};
