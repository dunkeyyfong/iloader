use futures::FutureExt;
use isideload::{
    anisette::{AnisetteClientInfo, remote_v3::RemoteV3AnisetteProvider},
    auth::apple_account::{AppleAccount, TwoFactorCallbackParams, TwoFactorCallbackResponse},
    dev::{
        app_ids::{AppIdsApi, ListAppIdsResponse},
        certificates::{CertificatesApi, DevelopmentCertificate},
        developer_session::DeveloperSession,
        teams::{DeveloperTeam, TeamsApi},
    },
    sideload::{
        SideloaderBuilder, TeamSelection,
        builder::{ExtensionsBehavior, ExtensionsBehaviorSelection, MaxCertsBehavior},
    },
    util::callbacks::MaxCertsCallbackBox,
};
use keyring::Entry;
use rootcause::prelude::*;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::time::Duration;
use tauri::{AppHandle, Emitter, EventId, Listener, State, Window};
use tauri_plugin_store::StoreExt;
use tokio::{sync::mpsc, time::timeout};
use tracing::debug;

use crate::{
    error::AppError,
    secure_storage::create_sideloading_storage,
    sideload::{SideloaderMutex, SignedInSideloader, lock_account},
};

#[tauri::command]
pub async fn login_new(
    handle: AppHandle,
    window: Window,
    sideloader_state: State<'_, SideloaderMutex>,
    email: String,
    password: String,
    anisette_server: String,
    save_credentials: bool,
) -> Result<(), AppError> {
    let mut session = lock_account(&sideloader_state)?;
    if session.is_some() {
        return Err(AppError::Misc(
            "Sign out before starting a new Apple ID session.".into(),
        ));
    }
    let account = login(&handle, window, &email, &password, anisette_server).await?;

    if save_credentials {
        let pass_entry = Entry::new("iloader", &email).map_err(|e| {
            AppError::KeyringWithMessage(
                "Failed to create entry for credentials".into(),
                e.to_string(),
            )
        })?;
        if pass_entry.get_password().ok().as_deref() != Some(password.as_str()) {
            pass_entry.set_password(&password).map_err(|e| {
                AppError::KeyringWithMessage("Failed to save credentials".into(), e.to_string())
            })?;
        }
        let store = handle
            .store("data.json")
            .map_err(|e| AppError::Misc(format!("Failed to get store: {:?}", e)))?;
        let mut existing_ids = store
            .get("ids")
            .unwrap_or_else(|| Value::Array(vec![]))
            .as_array()
            .cloned()
            .unwrap_or_else(std::vec::Vec::new);
        let value = Value::String(email.clone());
        if !existing_ids.contains(&value) {
            existing_ids.push(value);
        }
        store.set("ids", Value::Array(existing_ids));
    }
    *session = Some(account);
    Ok(())
}

#[tauri::command]
pub async fn login_stored(
    handle: AppHandle,
    window: Window,
    email: String,
    anisette_server: String,
    sideloader_state: State<'_, SideloaderMutex>,
) -> Result<(), AppError> {
    let mut session = lock_account(&sideloader_state)?;
    if session.is_some() {
        return Err(AppError::Misc(
            "Sign out before starting a new Apple ID session.".into(),
        ));
    }
    let pass_entry = Entry::new("iloader", &email).map_err(|e| {
        AppError::KeyringWithMessage(
            "Failed to create keyring entry for credentials".to_string(),
            e.to_string(),
        )
    })?;
    let password = pass_entry.get_password().map_err(|e| {
        AppError::KeyringWithMessage("Failed to get credentials".to_string(), e.to_string())
    })?;
    *session = Some(login(&handle, window, &email, &password, anisette_server).await?);

    Ok(())
}

#[tauri::command]
pub fn delete_account(handle: AppHandle, email: String) -> Result<(), AppError> {
    let store = handle
        .store("data.json")
        .map_err(|e| AppError::Misc(format!("Failed to get store: {:?}", e)))?;
    let mut existing_ids = store
        .get("ids")
        .unwrap_or_else(|| Value::Array(vec![]))
        .as_array()
        .cloned()
        .unwrap_or_else(std::vec::Vec::new);
    existing_ids.retain(|v| v.as_str().is_none_or(|s| s != email));
    store.set("ids", Value::Array(existing_ids));
    let pass_entry = Entry::new("iloader", &email).map_err(|e| {
        AppError::KeyringWithMessage(
            "Failed to create keyring entry for credentials".into(),
            e.to_string(),
        )
    })?;
    pass_entry.delete_credential().map_err(|e| {
        AppError::KeyringWithMessage("Failed to delete credentials".into(), e.to_string())
    })?;
    Ok(())
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountInfo {
    email: String,
    team: TeamInfo,
}

#[tauri::command]
pub async fn get_account_info(
    sideloader_state: State<'_, SideloaderMutex>,
) -> Result<Option<AccountInfo>, AppError> {
    let mut session = sideloader_state.lock().await;
    let Some(account) = session.as_mut() else {
        return Ok(None);
    };
    Ok(Some(AccountInfo {
        email: account.get_email().to_string(),
        team: account.get_team().await?.into(),
    }))
}

#[tauri::command]
pub fn invalidate_account(sideloader_state: State<'_, SideloaderMutex>) -> Result<(), AppError> {
    *lock_account(&sideloader_state)? = None;
    Ok(())
}

#[tauri::command]
pub fn reset_anisette_state() -> Result<bool, AppError> {
    let state_entry = Entry::new("iloader", "anisette_state").map_err(|e| {
        AppError::KeyringWithMessage(
            "Failed to create keyring entry for anisette".into(),
            e.to_string(),
        )
    })?;

    match state_entry.delete_credential() {
        Ok(_) => {
            debug!("Anisette state deleted from keyring.");
            Ok(true)
        }
        Err(keyring::Error::NoEntry) => {
            debug!("No existing anisette state found in keyring, nothing to delete.");
            Ok(false)
        }
        Err(e) => Err(AppError::KeyringWithMessage(
            "Failed to delete anisette state".into(),
            e.to_string(),
        )),
    }
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TeamInfo {
    team_id: String,
    name: Option<String>,
    team_type: Option<String>,
    status: Option<String>,
}

impl From<DeveloperTeam> for TeamInfo {
    fn from(team: DeveloperTeam) -> Self {
        Self {
            team_id: team.team_id,
            name: team.name,
            team_type: team.r#type,
            status: team.status,
        }
    }
}

#[derive(Serialize, Clone)]
#[serde(rename_all = "camelCase")]
struct PromptRequest<'a, T> {
    request_id: &'a str,
    data: T,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PromptResponse<T> {
    request_id: String,
    data: T,
}

struct PromptListener<'a>(&'a Window, EventId);

impl Drop for PromptListener<'_> {
    fn drop(&mut self) {
        self.0.unlisten(self.1);
    }
}

async fn prompt<T, R>(
    window: &Window,
    request_event: &str,
    response_event: &str,
    data: T,
    duration: Duration,
) -> Result<R, Report>
where
    T: Serialize + Clone,
    R: serde::de::DeserializeOwned + Send + 'static,
{
    let request_id = uuid::Uuid::new_v4().to_string();
    let expected_id = request_id.clone();
    let (sender, mut receiver) = mpsc::channel::<R>(1);
    let handler = window.listen(response_event, move |event| {
        if let Some(response) = parse_prompt_response(event.payload(), &expected_id) {
            let _ = sender.try_send(response);
        }
    });
    let _listener = PromptListener(window, handler);

    window.emit_to(
        window.label(),
        request_event,
        PromptRequest {
            request_id: &request_id,
            data,
        },
    )?;
    let result = timeout(duration, receiver.recv()).await;
    let _ = window.emit_to(window.label(), "apple-id-prompt-closed", request_id);
    result
        .context(format!("Timed out waiting for {request_event}"))?
        .ok_or_else(|| report!("No response received for {request_event}"))
}

fn parse_prompt_response<R: serde::de::DeserializeOwned>(
    payload: &str,
    expected_id: &str,
) -> Option<R> {
    let response = serde_json::from_str::<PromptResponse<R>>(payload).ok()?;
    (response.request_id == expected_id).then_some(response.data)
}

fn team_choices(teams: Vec<DeveloperTeam>) -> Result<Vec<TeamInfo>, AppError> {
    if teams.is_empty() {
        return Err(AppError::Misc(
            "Apple returned no developer teams for this Apple ID.".into(),
        ));
    }
    Ok(teams.into_iter().map(TeamInfo::from).collect())
}

fn validate_team_choice(teams: &[TeamInfo], team_id: Option<String>) -> Result<String, AppError> {
    let team_id = team_id.ok_or_else(|| AppError::Canceled("Developer team selection".into()))?;
    if teams.iter().any(|team| team.team_id == team_id) {
        Ok(team_id)
    } else {
        Err(AppError::Misc(
            "The selected Team ID was not offered for this login.".into(),
        ))
    }
}

async fn login(
    app: &AppHandle,
    window: Window,
    email: &str,
    password: &str,
    anisette_server: String,
) -> Result<SignedInSideloader, AppError> {
    let tfa_closure = {
        let window_clone = window.clone();
        move |params: TwoFactorCallbackParams| {
            let window_clone = window_clone.clone();

            async move {
                let code = prompt(
                    &window_clone,
                    "2fa-required",
                    "2fa-response",
                    params,
                    Duration::from_secs(120),
                )
                .await?;
                Ok(TwoFactorCallbackResponse::SubmitCode(code))
            }
            .boxed()
        }
    };

    let anisette_url = if !anisette_server.starts_with("http") {
        format!("https://{}", anisette_server)
    } else {
        anisette_server
    };

    let mut account = AppleAccount::builder(&email.to_lowercase())
        .anisette_provider(
            RemoteV3AnisetteProvider::default_provider()?
                .set_serial_number("0".to_string())
                .set_storage(create_sideloading_storage(app)?)
                // just temporary while waiting for the anisette servers to start reporting this
                .set_client_info_override(Some(AnisetteClientInfo {
                    client_info:
                        "<MacBookPro17,1> <Mac OS X;27.2.1;26B131> <com.apple.AuthKit/1 (com.apple.akd/1.0)>"
                            .to_string(),
                    user_agent: "akd/1.0 CFNetwork/3896.200.61 Darwin/27.2.0".to_string(),
                }))
                .set_url(&anisette_url),
        )
        .login(password, Box::new(tfa_closure))
        .await?;

    debug!("Logged in");

    let mut dev_session = DeveloperSession::from_account(&mut account).await?;
    let teams = team_choices(dev_session.list_teams().await?)?;
    let choice = prompt(
        &window,
        "team-selection-required",
        "team-selection-response",
        &teams,
        Duration::from_secs(180),
    )
    .await?;
    let team_id = validate_team_choice(&teams, choice)?;

    let max_certs_callback: MaxCertsCallbackBox =
        Box::new(move |certs: Vec<DevelopmentCertificate>| {
            let window_clone = window.clone();
            Box::pin(async move {
                let cert_infos: Vec<CertificateInfo> = certs
                    .iter()
                    .map(|cert| CertificateInfo {
                        name: cert.name.clone(),
                        certificate_id: cert.certificate_id.clone(),
                        serial_number: cert.serial_number.clone(),
                        machine_name: cert.machine_name.clone(),
                        machine_id: cert.machine_id.clone(),
                    })
                    .collect();
                let selected: Option<Vec<String>> = prompt(
                    &window_clone,
                    "max-certs-reached",
                    "max-certs-response",
                    &cert_infos,
                    Duration::from_secs(300),
                )
                .await?;
                if let Some(serials) = &selected {
                    if serials.is_empty()
                        || serials.iter().any(|serial| {
                            !cert_infos
                                .iter()
                                .any(|cert| cert.serial_number.as_ref() == Some(serial))
                        })
                    {
                        bail!("Select certificates from the current team's list");
                    }
                }
                Ok(selected)
            })
        });

    let mut sideloader = SideloaderBuilder::new(dev_session, email.to_lowercase())
        .team_selection(TeamSelection::Fixed(team_id))
        .machine_name("iloader".into())
        .storage(create_sideloading_storage(app)?)
        .extensions_behavior(ExtensionsBehaviorSelection::Fixed(
            ExtensionsBehavior::ReuseMain,
        ))
        .max_certs_behavior(MaxCertsBehavior::Prompt(max_certs_callback))
        .build();

    // Revalidate against Apple and cache the team before reporting login success.
    sideloader.get_team().await?;

    Ok(sideloader)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CertificateInfo {
    pub name: Option<String>,
    pub certificate_id: Option<String>,
    pub serial_number: Option<String>,
    pub machine_name: Option<String>,
    pub machine_id: Option<String>,
}

#[tauri::command]
pub async fn get_certificates(
    sideloader_state: State<'_, SideloaderMutex>,
) -> Result<Vec<CertificateInfo>, AppError> {
    let mut session = lock_account(&sideloader_state)?;
    let sideloader = session.as_mut().ok_or(AppError::NotLoggedIn)?;
    let team = sideloader.get_team().await?;
    let dev_session = sideloader.get_dev_session();

    let certificates = dev_session.list_all_development_certs(&team, None).await?;

    Ok(certificates
        .into_iter()
        .map(|cert| CertificateInfo {
            name: cert.name,
            certificate_id: cert.certificate_id,
            serial_number: cert.serial_number,
            machine_name: cert.machine_name,
            machine_id: cert.machine_id,
        })
        .collect())
}

#[tauri::command]
pub async fn revoke_certificate(
    serial_number: String,
    sideloader_state: State<'_, SideloaderMutex>,
) -> Result<(), AppError> {
    let mut session = lock_account(&sideloader_state)?;
    let sideloader = session.as_mut().ok_or(AppError::NotLoggedIn)?;
    let team = sideloader.get_team().await?;
    let dev_session = sideloader.get_dev_session();

    dev_session
        .revoke_development_cert(&team, &serial_number, None)
        .await?;

    Ok(())
}

#[tauri::command]
pub async fn list_app_ids(
    sideloader_state: State<'_, SideloaderMutex>,
) -> Result<ListAppIdsResponse, AppError> {
    let mut session = lock_account(&sideloader_state)?;
    let sideloader = session.as_mut().ok_or(AppError::NotLoggedIn)?;
    let team = sideloader.get_team().await?;
    let dev_session = sideloader.get_dev_session();

    let response = dev_session.list_app_ids(&team, None).await?;

    Ok(response.clone())
}

#[tauri::command]
pub async fn delete_app_id(
    app_id_id: String,
    sideloader_state: State<'_, SideloaderMutex>,
) -> Result<(), AppError> {
    let mut session = lock_account(&sideloader_state)?;
    let sideloader = session.as_mut().ok_or(AppError::NotLoggedIn)?;
    let team = sideloader.get_team().await?;
    let dev_session = sideloader.get_dev_session();

    dev_session.delete_app_id(&team, &app_id_id, None).await?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn team(id: &str, name: &str, team_type: &str) -> DeveloperTeam {
        DeveloperTeam {
            team_id: id.into(),
            name: Some(name.into()),
            r#type: Some(team_type.into()),
            status: Some("active".into()),
        }
    }

    #[test]
    fn single_team_requires_confirmation_for_each_membership_type() {
        for (id, name, team_type) in [
            ("T1", "Personal Team", "Individual"),
            ("T2", "Example Organization", "Company"),
        ] {
            let teams = team_choices(vec![team(id, name, team_type)]).unwrap();
            assert_eq!(teams[0].team_type.as_deref(), Some(team_type));
            assert_eq!(teams[0].status.as_deref(), Some("active"));
            assert!(matches!(
                validate_team_choice(&teams, None),
                Err(AppError::Canceled(_))
            ));
            assert_eq!(validate_team_choice(&teams, Some(id.into())).unwrap(), id);
        }
    }

    #[test]
    fn multiple_teams_allow_explicit_choices_and_reject_unavailable_ids() {
        let choices = team_choices(vec![
            team("T2", "Example Organization", "Company"),
            team("T1", "Personal Team", "Individual"),
        ])
        .unwrap();
        for id in ["T1", "T2"] {
            assert_eq!(validate_team_choice(&choices, Some(id.into())).unwrap(), id);
        }
        assert!(validate_team_choice(&choices, Some("REMOVED".into())).is_err());
        assert!(validate_team_choice(&choices, None).is_err());
    }

    #[test]
    fn empty_team_list_has_a_clear_error() {
        let error = team_choices(Vec::new()).err().unwrap();
        assert!(error.to_string().contains("no developer teams"));
    }

    #[test]
    fn prompt_responses_reject_stale_ids() {
        let code = r#"{"requestId":"current","data":"012345"}"#;
        assert_eq!(
            parse_prompt_response::<String>(code, "current").as_deref(),
            Some("012345")
        );
        assert_eq!(parse_prompt_response::<String>(code, "expired"), None);
        let cancel = r#"{"requestId":"current","data":null}"#;
        assert_eq!(
            parse_prompt_response::<Option<String>>(cancel, "current"),
            Some(None)
        );
        assert_eq!(
            parse_prompt_response::<Option<String>>(cancel, "expired"),
            None
        );
        assert_eq!(
            parse_prompt_response::<String>("malformed", "current"),
            None
        );
    }

    #[test]
    fn account_gate_prevents_concurrent_operations_and_releases_on_cancel() {
        let state = SideloaderMutex::new(None);
        let pending_login = lock_account(&state).unwrap();
        assert!(lock_account(&state).is_err());
        drop(pending_login);
        assert!(lock_account(&state).unwrap().is_none());
    }
}
