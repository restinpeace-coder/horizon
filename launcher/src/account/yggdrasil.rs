//! Sign-in with a custom Yggdrasil authentication server (Drasl, Ely.by, any authlib-injector
//! compatible server) instead of a Microsoft account.
//!
//! No Microsoft, Xbox or ownership check is involved: the server's own login decides. An account
//! signed in here keeps the same [`Secrets`] shape as a Microsoft one (the access token in
//! `minecraft_token`), plus a [`Provider`] naming the server it belongs to; the game gets the API
//! root in its session file and talks to that server for the join, the chat signing keys and the
//! skin. Passwords are never stored: only the access token and the client token the server issued.
//!
//! Endpoints (the Yggdrasil API root, as authlib-injector's specification describes them):
//! `GET {root}` metadata, `POST {root}/authserver/{authenticate,refresh,validate}`.
use super::*;
use base64::Engine as _;

/// The server an account belongs to. Kept inside the account's secrets, never in `accounts.json`.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Provider {
    /// The Yggdrasil API root, without a trailing slash.
    pub api_root: String,
    /// The client token the server issued for this install; sent back with every renewal.
    pub client_token: String,
    /// The server's display name from its metadata (`meta.serverName`), for the launcher's card.
    #[serde(default)]
    pub name: String,
    /// The hosts the server's skins may come from (its metadata's `skinDomains`; a name that
    /// starts with a dot matches subdomains too): the heads the launcher draws are fetched from
    /// these hosts only.
    #[serde(default)]
    pub skin_domains: Vec<String>,
}

/// What the player typed for the server, once looked up.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Server {
    pub api_root: String,
    pub name: String,
    pub skin_domains: Vec<String>,
}

/// Servers that have a well-known API root, so that `ely.by` is enough to type.
const PRESETS: &[(&str, &str, &str)] = &[(
    "ely.by",
    "https://authserver.ely.by/api/authlib-injector",
    "Ely.by",
)];

const SERVICE: &str = "the authentication server";
const SIGN_IN_AGAIN_SERVER: &str =
    "Your sign-in on the authentication server expired. Sign in again.";

/// How a server's answer to a renewal reads: no answer, or an answer that says no.
enum Failure {
    Rejected(String),
    Unreachable(String),
}

/// A typed server address as a URL: a preset's root, or `https://` put in front of a bare host.
/// No trailing slash.
pub fn normalize(input: &str) -> Option<String> {
    let text = input.trim();
    if text.is_empty() || text.chars().any(char::is_whitespace) {
        return None;
    }
    let lower = text.to_ascii_lowercase();
    if let Some((_, root, _)) = PRESETS.iter().find(|(key, _, _)| *key == lower) {
        return Some((*root).to_owned());
    }
    let url = if lower.starts_with("http://") || lower.starts_with("https://") {
        text.to_owned()
    } else {
        format!("https://{text}")
    };
    // Plain http only to this computer or the local network: a password goes over it.
    let host_part = url.split_once("://")?.1;
    let host = host_part.split(['/', '?', '#']).next()?;
    if host.is_empty() {
        return None;
    }
    Some(url.trim_end_matches('/').to_owned())
}

/// Whether `url` sends the password in the clear to a host that is not this computer.
fn insecure(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("http://") else {
        return false;
    };
    let host = rest.split(['/', ':']).next().unwrap_or("");
    !(host == "localhost"
        || host.parse::<std::net::IpAddr>().is_ok_and(|ip| {
            ip.is_loopback()
                || match ip {
                    std::net::IpAddr::V4(v4) => v4.is_private(),
                    std::net::IpAddr::V6(_) => false,
                }
        }))
}

fn display_name(root: &str, meta: &Value) -> String {
    if let Some((_, _, name)) = PRESETS.iter().find(|(_, preset, _)| *preset == root) {
        return (*name).to_owned();
    }
    meta.pointer("/meta/serverName")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|n| !n.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| {
            root.split_once("://")
                .map_or(root, |(_, rest)| rest)
                .split('/')
                .next()
                .unwrap_or(root)
                .to_owned()
        })
}

/// Reads `url` as an API root's metadata document. The `X-Authlib-Injector-API-Location` header
/// of a server's home page names its real API root, and is followed once.
fn metadata(url: &str, may_follow: bool) -> Result<(String, Value), String> {
    let response = match request_to("GET", url)
        .inner
        .set("Accept", "application/json")
        .call()
    {
        Ok(r) => r,
        Err(ureq::Error::Status(code, _)) => {
            return Err(format!("{url} answered {code}."));
        }
        Err(ureq::Error::Transport(e)) => {
            let (shown, logged) = transport_failure(SERVICE, &e);
            log_line(format_args!("Horizon: {logged}"));
            return Err(shown);
        }
    };
    if may_follow {
        if let Some(location) = response.header("x-authlib-injector-api-location") {
            let next = if location.starts_with("http://") || location.starts_with("https://") {
                location.to_owned()
            } else {
                format!(
                    "{}/{}",
                    url.trim_end_matches('/'),
                    location.trim_start_matches('/')
                )
            };
            let next = next.trim_end_matches('/').to_owned();
            if next != url {
                return metadata(&next, false);
            }
        }
    }
    let text = response.into_string().unwrap_or_default();
    let value: Value = serde_json::from_str(&text).map_err(|_| {
        format!("{url} is not a Yggdrasil server (its address gave no server information).")
    })?;
    Ok((url.to_owned(), value))
}

/// Looks up the server the player typed: its API root and name. A bare address is tried as it is,
/// then with `/authlib-injector` (Drasl's API root) added.
pub fn discover(input: &str) -> Result<Server, String> {
    let url =
        normalize(input).ok_or("Type the server's address, like https://drasl.example.com.")?;
    let mut tried = vec![url.clone()];
    if !url.ends_with("/authlib-injector") && !url.contains("/api/") {
        tried.push(format!("{url}/authlib-injector"));
    }
    let mut last = String::new();
    for candidate in tried {
        match metadata(&candidate, true) {
            Ok((root, meta)) if meta.get("meta").is_some() || meta.get("skinDomains").is_some() => {
                if insecure(&root) {
                    return Err(
                        "That server uses http://, which would send your password unprotected. \
                         Use its https:// address."
                            .into(),
                    );
                }
                let name = display_name(&root, &meta);
                let skin_domains = meta
                    .get("skinDomains")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .filter_map(|d| d.as_str().map(str::to_owned))
                    .collect();
                return Ok(Server {
                    api_root: root.trim_end_matches('/').to_owned(),
                    name,
                    skin_domains,
                });
            }
            Ok((root, _)) => {
                last = format!("{root} is not a Yggdrasil server (no server information).");
            }
            Err(e) => last = e,
        }
    }
    Err(last)
}

/// A fresh client token: 32 random hex characters, as authlib-injector's own launchers use.
fn new_client_token() -> Result<String, String> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|e| e.to_string())?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

/// The server's own message for an error answer, else a plain one.
fn server_message(body: &Value, fallback: &str) -> String {
    body.get("errorMessage")
        .and_then(Value::as_str)
        .filter(|m| !m.is_empty())
        .map_or_else(|| fallback.to_owned(), str::to_owned)
}

fn post(root: &str, path: &str, body: Value) -> Result<(u16, Value), String> {
    send(
        request_to("POST", &format!("{root}{path}")),
        Some(Body::Json(body)),
        SERVICE,
    )
}

fn profile_id(raw: &str) -> String {
    raw.replace('-', "").to_lowercase()
}

/// Signs in with the server's login (an email or player name, and a password; Ely.by wants
/// `password:code` for an account with two-factor sign-in). `profile` picks one of an account's
/// profiles by name when it has several.
pub fn sign_in(
    server: &Server,
    username: &str,
    password: &str,
    profile: Option<&str>,
) -> Result<(Account, Secrets), String> {
    if username.trim().is_empty() || password.is_empty() {
        return Err("Type the username and the password.".into());
    }
    let client_token = new_client_token()?;
    let (status, body) = post(
        &server.api_root,
        "/authserver/authenticate",
        json!({
            "agent": { "name": "Minecraft", "version": 1 },
            "username": username.trim(),
            "password": password,
            "clientToken": client_token,
            "requestUser": false,
        }),
    )?;
    if status != 200 {
        return Err(match status {
            401 | 403 => server_message(&body, "The server refused the username or password."),
            429 => "The server asks you to wait a moment before trying again.".into(),
            _ => server_message(&body, &format!("The server answered {status}.")),
        });
    }
    let access = str_field(&body, "accessToken").ok_or("The server sent no access token.")?;
    // The server may hand the client token back changed; the one it returns is the one it knows.
    let client_token = str_field(&body, "clientToken").unwrap_or(client_token);
    let profiles: Vec<(String, String)> = body
        .get("availableProfiles")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|p| Some((str_field(p, "id")?, str_field(p, "name")?)))
        .collect();
    let selected = body
        .get("selectedProfile")
        .and_then(|p| Some((str_field(p, "id")?, str_field(p, "name")?)));
    let (id, name) = match (profile, selected, profiles.as_slice()) {
        (Some(wanted), _, list) => list
            .iter()
            .find(|(_, n)| n.eq_ignore_ascii_case(wanted))
            .cloned()
            .ok_or_else(|| format!("This account has no profile called {wanted}."))?,
        (None, Some(one), _) => one,
        (None, None, [one]) => one.clone(),
        (None, None, []) => {
            return Err("This account has no player profile yet. Create one on the server.".into())
        }
        (None, None, list) => {
            return Err(format!(
                "This account has several profiles ({}). Sign in with the profile's name as the \
                 username, or give --profile NAME.",
                list.iter()
                    .map(|(_, n)| n.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ))
        }
    };
    let mut account = Account {
        uuid: profile_id(&id),
        name,
        skin: None,
        cape: None,
    };
    textures(&server.api_root, &mut account);
    let secrets = Secrets {
        refresh_token: String::new(),
        sign_in_required: false,
        minecraft_token: access,
        minecraft_expires_at: now() + 4 * RENEW_BEFORE,
        xuid: None,
        owns: true,
        owns_checked_at: 0,
        provider: Some(Provider {
            api_root: server.api_root.clone(),
            client_token,
            name: server.name.clone(),
            skin_domains: server.skin_domains.clone(),
        }),
    };
    Ok((account, secrets))
}

/// The profile's skin and cape from the session server's profile document, for the launcher's
/// head. Best effort: a server without them leaves the account without.
fn textures(root: &str, account: &mut Account) {
    let url = format!(
        "{root}/sessionserver/session/minecraft/profile/{}?unsigned=true",
        account.uuid
    );
    let Ok((200, body)) = send(request_to("GET", &url), None, SERVICE) else {
        return;
    };
    let Some(value) = body
        .get("properties")
        .and_then(Value::as_array)
        .and_then(|list| {
            list.iter()
                .find(|p| p.get("name").and_then(Value::as_str) == Some("textures"))
        })
        .and_then(|p| p.get("value")?.as_str())
    else {
        return;
    };
    let Some(decoded) = base64::engine::general_purpose::STANDARD
        .decode(value)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
    else {
        return;
    };
    if let Some(skin) = decoded.pointer("/textures/SKIN") {
        if let Some(url) = str_field(skin, "url") {
            let model = skin
                .pointer("/metadata/model")
                .and_then(Value::as_str)
                .unwrap_or("classic")
                .to_lowercase();
            account.skin = Some((url, model));
        }
    }
    account.cape = decoded
        .pointer("/textures/CAPE")
        .and_then(|c| str_field(c, "url"));
}

/// `/authserver/validate`: whether the server still accepts the access token.
fn validate(provider: &Provider, token: &str) -> Result<bool, String> {
    let (status, _) = post(
        &provider.api_root,
        "/authserver/validate",
        json!({ "accessToken": token, "clientToken": provider.client_token }),
    )?;
    match status {
        200 | 204 => Ok(true),
        400 | 401 | 403 => Ok(false),
        s if s >= 500 => Err(format!("The authentication server answered {s}.")),
        _ => Ok(false),
    }
}

/// `/authserver/refresh`: a new access token for the same profile.
fn refresh(provider: &Provider, token: &str) -> Result<(String, Option<String>), Failure> {
    let (status, body) = post(
        &provider.api_root,
        "/authserver/refresh",
        json!({
            "accessToken": token,
            "clientToken": provider.client_token,
            "requestUser": false,
        }),
    )
    .map_err(Failure::Unreachable)?;
    match status {
        200 => {
            let access = str_field(&body, "accessToken")
                .ok_or_else(|| Failure::Unreachable("The server sent no access token.".into()))?;
            let id = body
                .get("selectedProfile")
                .and_then(|p| str_field(p, "id"))
                .map(|id| profile_id(&id));
            Ok((access, id))
        }
        400 | 401 | 403 => Err(Failure::Rejected(server_message(
            &body,
            SIGN_IN_AGAIN_SERVER,
        ))),
        s => Err(Failure::Unreachable(format!(
            "The authentication server answered {s}."
        ))),
    }
}

/// The launch gate for a custom-server account: the server's own say-so, no ownership check.
/// A token the server still accepts passes; one it doesn't is renewed; a renewal it refuses sends
/// the player back to sign in; no answer leaves the last answer standing, like a Microsoft
/// account with no network.
pub(super) fn check(account: &Account, mut secrets: Secrets) -> Check {
    let Some(provider) = secrets.provider.clone() else {
        return Check::NoAnswer(SIGN_IN_AGAIN_SERVER.into(), secrets);
    };
    if secrets.sign_in_required {
        return Check::NoAnswer(SIGN_IN_AGAIN_SERVER.into(), secrets);
    }
    match validate(&provider, &secrets.minecraft_token) {
        Ok(true) => {}
        Ok(false) => match refresh(&provider, &secrets.minecraft_token) {
            Ok((token, id)) => {
                if id.is_some_and(|id| id != account.uuid) {
                    secrets.sign_in_required = true;
                    return Check::NoAnswer(
                        "The account's profile on the server changed. Sign in again.".into(),
                        secrets,
                    );
                }
                secrets.minecraft_token = token;
            }
            Err(Failure::Rejected(why)) => {
                secrets.sign_in_required = true;
                return Check::NoAnswer(why, secrets);
            }
            Err(Failure::Unreachable(why)) => return Check::NoAnswer(why, secrets),
        },
        Err(why) => return Check::NoAnswer(why, secrets),
    }
    secrets.minecraft_expires_at = now() + 4 * RENEW_BEFORE;
    secrets.owns = true;
    Check::Owns(account.clone(), secrets)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_become_urls() {
        assert_eq!(
            normalize(" drasl.example.com/ ").as_deref(),
            Some("https://drasl.example.com")
        );
        assert_eq!(
            normalize("https://drasl.example.com/authlib-injector/").as_deref(),
            Some("https://drasl.example.com/authlib-injector")
        );
        assert_eq!(
            normalize("Ely.by").as_deref(),
            Some("https://authserver.ely.by/api/authlib-injector")
        );
        assert_eq!(normalize("   "), None);
        assert_eq!(normalize("has space.example"), None);
    }

    #[test]
    fn plain_http_is_for_this_network_only() {
        assert!(insecure("http://drasl.example.com"));
        assert!(!insecure("https://drasl.example.com"));
        assert!(!insecure("http://localhost:25585"));
        assert!(!insecure("http://127.0.0.1:25585"));
        assert!(!insecure("http://192.168.1.20"));
    }

    #[test]
    fn a_server_without_a_name_is_named_by_its_host() {
        let meta = json!({});
        assert_eq!(
            display_name("https://drasl.example.com/authlib-injector", &meta),
            "drasl.example.com"
        );
        let named = json!({ "meta": { "serverName": "  Home  " } });
        assert_eq!(display_name("https://x.test", &named), "Home");
    }
}
