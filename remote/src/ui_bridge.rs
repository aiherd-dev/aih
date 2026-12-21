//! Private native-client IPC. Stdout is framed data only; no link, secret or
//! upstream diagnostic crosses the protocol. This entry never starts a herd.
use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::time::Duration;

use base64::{engine::general_purpose::STANDARD, Engine};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::relay_client::{resolve_saved, Creds, Dial};

pub const VERSION: u32 = 1;
pub const MAX_FRAME: usize = 1024 * 1024;
pub const MAX_BODY: usize = 8 * 1024 * 1024;
const CHUNK: usize = 48 * 1024; // 64 KiB after Base64, comfortably below MAX_FRAME.

#[derive(Deserialize)]
struct Command {
    version: u32,
    id: u64,
    op: String,
    #[serde(default)]
    target: String,
    #[serde(default)]
    method: String,
    #[serde(default)]
    path: String,
    #[serde(default)]
    body: String,
    #[serde(default)]
    link: String,
    #[serde(default)]
    name: Option<String>,
}

fn protocol_error() -> io::Error {
    io::Error::other("invalid native bridge protocol")
}
fn write_frame(output: &mut dyn Write, value: &Value) -> io::Result<()> {
    let bytes = serde_json::to_vec(value).map_err(|_| protocol_error())?;
    if bytes.is_empty() || bytes.len() > MAX_FRAME {
        return Err(protocol_error());
    }
    output.write_all(&(bytes.len() as u32).to_le_bytes())?;
    output.write_all(&bytes)?;
    output.flush()
}
fn read_frame(input: &mut dyn Read) -> io::Result<Option<Vec<u8>>> {
    let mut length = [0; 4];
    loop {
        match input.read(&mut length[..1]) {
            Ok(0) => return Ok(None),
            Ok(_) => break,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    input.read_exact(&mut length[1..])?;
    let length = u32::from_le_bytes(length) as usize;
    if length == 0 || length > MAX_FRAME {
        return Err(protocol_error());
    }
    let mut bytes = vec![0; length];
    input.read_exact(&mut bytes)?;
    Ok(Some(bytes))
}
fn failure(output: &mut dyn Write, id: u64, code: &str, message: &str) -> io::Result<()> {
    write_frame(
        output,
        &json!({"type":"error","id":id,"code":code,"message":message}),
    )
}
fn response(
    output: &mut dyn Write,
    id: u64,
    status: u16,
    headers: Vec<(String, String)>,
    body: &[u8],
) -> io::Result<()> {
    if body.len() > MAX_BODY
        || headers.len() > 256
        || headers
            .iter()
            .map(|(k, v)| k.len() + v.len())
            .sum::<usize>()
            > 64 * 1024
    {
        return failure(
            output,
            id,
            "response_too_large",
            "The herd response exceeded the native client limit.",
        );
    }
    // Rekey/location instructions have already been authenticated and committed
    // by Dial. Never let a credential-bearing header reach the managed UI.
    let headers: Vec<_> = headers
        .into_iter()
        .filter(|(name, _)| {
            !matches!(
                name.to_ascii_lowercase().as_str(),
                "aih-rekey"
                    | "aih-location"
                    | "aih-location-version"
                    | "authorization"
                    | "proxy-authorization"
                    | "set-cookie"
                    | "cookie"
                    | "x-aih-device"
            )
        })
        .collect();
    write_frame(
        output,
        &json!({"type":"head","id":id,"status":status,"headers":headers}),
    )?;
    for chunk in body.chunks(CHUNK) {
        write_frame(
            output,
            &json!({"type":"data","id":id,"data":STANDARD.encode(chunk)}),
        )?;
    }
    write_frame(output, &json!({"type":"end","id":id}))
}
fn json_response(output: &mut dyn Write, id: u64, value: &Value) -> io::Result<()> {
    let body = serde_json::to_vec(value).map_err(|_| protocol_error())?;
    response(
        output,
        id,
        200,
        vec![("content-type".into(), "application/json".into())],
        &body,
    )
}
fn public_row(row: &Value) -> Option<Value> {
    let id = row["id"]
        .as_str()
        .filter(|id| !id.is_empty() && id.len() <= 128)?;
    let relay = crate::relay_client::relay_base(row["link"].as_str()?)?;
    let name: String = row["name"]
        .as_str()?
        .chars()
        .take(128)
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    Some(json!({"id":id,"name":name,"relay":relay}))
}
fn request_is_valid(command: &Command) -> bool {
    matches!(command.method.as_str(), "GET" | "POST")
        && command.path.starts_with("/api/")
        && command.path.len() <= 4096
        && !command
            .path
            .bytes()
            .any(|b| b < 0x20 || b == 0x7f || b == b'#')
        && !command.target.is_empty()
        && command.target.len() <= 128
        && (command.method != "GET" || command.body.is_empty())
}

struct Backend {
    cached: Option<(String, Dial)>,
}
impl Backend {
    fn new() -> io::Result<Self> {
        let root = match std::env::var_os("AIH_UI_CLIENT_DIR") {
            Some(path) => PathBuf::from(path),
            None if std::env::var("AIHERD_HERD_TYPE").as_deref() == Ok("scratch") => {
                return Err(protocol_error())
            }
            None => crate::relay_client::remote_json_path()
                .parent()
                .ok_or_else(protocol_error)?
                .join("windows-ui-remote"),
        };
        if !root.is_absolute() {
            return Err(protocol_error());
        }
        aih_platform::private_dir(&root)?;
        // Deliberately separate from older CLI stores: their format and live
        // credential records are not changed by pairing in the native UI.
        std::env::set_var("AIH_REMOTE_JSON", root.join("herds.json"));
        std::env::set_var("AIH_CREDENTIALS_FILE", root.join("credentials.dpapi"));
        #[cfg(windows)]
        std::env::set_var("AIH_CREDENTIALS_DPAPI", "1");
        Ok(Self { cached: None })
    }
    fn dial(&mut self, target: &str, creds: Creds) -> &Dial {
        let replace = self.cached.as_ref().is_none_or(|(id, dial)| {
            let (secret, route) = dial.current();
            id != target || secret != aih_ohttp::hex(&creds.secret) || route != creds.id
        });
        if replace {
            self.cached = Some((target.to_string(), Dial::new(creds)));
        }
        &self.cached.as_ref().unwrap().1
    }
    fn handle(&mut self, command: &Command, output: &mut dyn Write) -> io::Result<()> {
        let id = command.id;
        match command.op.as_str() {
            "list" => match crate::connection::rows() {
                Ok(rows) => json_response(
                    output,
                    id,
                    &Value::Array(rows.iter().filter_map(public_row).take(256).collect()),
                ),
                Err(_) => failure(
                    output,
                    id,
                    "store_unavailable",
                    "Saved herds could not be read.",
                ),
            },
            "pair" => {
                if command.link.is_empty()
                    || command.link.len() > 4096
                    || command
                        .name
                        .as_ref()
                        .is_some_and(|n| n.len() > 128 || n.chars().any(char::is_control))
                {
                    return failure(
                        output,
                        id,
                        "invalid_pairing",
                        "Use a fresh pairing link and a short display name.",
                    );
                }
                let result = crate::connection::pair(
                    &command.link,
                    command.name.as_deref().filter(|n| !n.trim().is_empty()),
                    |pin| {
                        write_frame(output, &json!({"type":"pairing","id":id,"pin":pin}))
                            .map_err(crate::error::AppError::Io)
                    },
                );
                match result {
                    Ok(row) => json_response(output, id, &public_row(&row).ok_or_else(protocol_error)?),
                    Err(crate::error::AppError::Io(_)) => failure(output, id, "store_unavailable", "Protected credentials could not be saved. Run the UI from your signed-in desktop and check its private storage permissions."),
                    Err(_) => failure(output, id, "pairing_failed", "Pairing was not completed. Use a fresh link, approve its code on the herd, and check that credentials can be saved."),
                }
            }
            "forget" => {
                // Resolve by stable ID, not a potentially ambiguous display name.
                match crate::connection::forget_saved(&command.target) {
                    Ok(()) => {
                        self.cached = None;
                        json_response(output, id, &json!({}))
                    }
                    Err(_) => failure(
                        output,
                        id,
                        "store_unavailable",
                        "The saved herd could not be removed.",
                    ),
                }
            }
            "request" => {
                if !request_is_valid(command) {
                    return failure(output, id, "invalid_request", "Unsupported native request.");
                }
                let body = match STANDARD.decode(&command.body) {
                    Ok(body) if body.len() <= MAX_FRAME / 2 => body,
                    _ => {
                        return failure(
                            output,
                            id,
                            "invalid_request",
                            "Invalid or oversized request body.",
                        )
                    }
                };
                let opened = {
                    // Coordinate across UI instances. Reload the durable credential
                    // after acquiring the fence, so stale children cannot roll back
                    // a newer rotation or a newly paired device's saved credential.
                    let _update = match crate::connection::lock_updates() {
                        Ok(lock) => lock,
                        Err(_) => {
                            return failure(
                                output,
                                id,
                                "store_unavailable",
                                "Saved credentials are busy or unavailable.",
                            )
                        }
                    };
                    let creds =
                        match resolve_saved(&command.target) {
                            Ok(creds) => creds,
                            Err(_) => return failure(
                                output,
                                id,
                                "credential_unavailable",
                                "The saved credential is unavailable. Pair with this herd again.",
                            ),
                        };
                    self.dial(&command.target, creds).response_bounded(
                        &command.method,
                        &command.path,
                        &[("content-type", "application/json")],
                        &body,
                        Duration::from_secs(30),
                        MAX_BODY,
                    )
                };
                match opened {
                    Ok(opened) => response(output, id, opened.status, opened.headers, &opened.body),
                    Err(_) => failure(output, id, "transport_unavailable", "The remote herd could not be reached or its response could not be verified. No action was automatically retried."),
                }
            }
            _ => failure(
                output,
                id,
                "unsupported_operation",
                "Unsupported native operation.",
            ),
        }
    }
}
fn serve(
    input: &mut dyn Read,
    output: &mut dyn Write,
    mut handle: impl FnMut(&Command, &mut dyn Write) -> io::Result<()>,
) -> io::Result<()> {
    write_frame(
        output,
        &json!({"type":"hello","version":VERSION,"max_frame":MAX_FRAME,"max_body":MAX_BODY}),
    )?;
    while let Some(bytes) = read_frame(input)? {
        let command: Command = serde_json::from_slice(&bytes).map_err(|_| protocol_error())?;
        if command.version != VERSION || command.id == 0 {
            failure(
                output,
                command.id,
                "incompatible_protocol",
                "The native client and transport versions do not match.",
            )?;
            return Err(protocol_error());
        }
        handle(&command, output)?;
    }
    Ok(())
}
pub fn run() -> io::Result<()> {
    #[cfg(unix)]
    unsafe {
        libc::umask(0o077);
    }
    let mut backend = Backend::new()?;
    serve(
        &mut io::stdin().lock(),
        &mut io::stdout().lock(),
        |command, output| backend.handle(command, output),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    #[test]
    fn fragmented_frames_truncation_and_oversize_are_not_success() {
        struct OneByte(Cursor<Vec<u8>>);
        impl Read for OneByte {
            fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
                {
                    let n = out.len().min(1);
                    self.0.read(&mut out[..n])
                }
            }
        }
        let mut bytes = Vec::new();
        write_frame(&mut bytes, &json!({"version":1,"id":7,"op":"list"})).unwrap();
        let mut count = 0;
        let mut output = Vec::new();
        serve(
            &mut OneByte(Cursor::new(bytes.clone())),
            &mut output,
            |command, out| {
                count += 1;
                json_response(out, command.id, &json!([]))
            },
        )
        .unwrap();
        assert_eq!(count, 1);
        bytes.pop();
        assert!(
            serve(&mut Cursor::new(bytes), &mut Vec::new(), |_, _| panic!(
                "truncated frame dispatched"
            ))
            .is_err()
        );
        assert!(read_frame(&mut Cursor::new(((MAX_FRAME + 1) as u32).to_le_bytes())).is_err());
        assert!(read_frame(&mut Cursor::new(0u32.to_le_bytes())).is_err());
    }
    #[test]
    fn unsupported_versions_and_bad_json_never_dispatch() {
        for command in [
            br#"{"version":9,"id":1,"op":"list"}"#.as_slice(),
            b"not json",
        ] {
            let mut input = (command.len() as u32).to_le_bytes().to_vec();
            input.extend(command);
            assert!(
                serve(&mut Cursor::new(input), &mut Vec::new(), |_, _| panic!(
                    "invalid request dispatched"
                ))
                .is_err()
            );
        }
    }
    #[test]
    fn bodies_are_chunked_with_status_and_application_headers_but_without_secrets() {
        let bytes = vec![0xab; MAX_FRAME + 17];
        let mut output = Vec::new();
        response(
            &mut output,
            3,
            409,
            vec![
                ("AiH-ReKeY".into(), "private-rotation-secret".into()),
                ("x-transcript".into(), "yes".into()),
            ],
            &bytes,
        )
        .unwrap();
        assert!(!output.windows(23).any(|w| w == b"private-rotation-secret"));
        let mut input = Cursor::new(output);
        let head: Value =
            serde_json::from_slice(&read_frame(&mut input).unwrap().unwrap()).unwrap();
        assert_eq!(head["status"], 409);
        assert_eq!(head["headers"], json!([["x-transcript", "yes"]]));
        let mut actual = Vec::new();
        loop {
            let value: Value =
                serde_json::from_slice(&read_frame(&mut input).unwrap().unwrap()).unwrap();
            if value["type"] == "end" {
                break;
            }
            actual.extend(STANDARD.decode(value["data"].as_str().unwrap()).unwrap());
        }
        assert_eq!(actual, bytes);
    }
    #[test]
    fn saved_rows_and_request_errors_do_not_expose_pairing_codes() {
        let row = json!({"id":"id","name":"box","link":format!("aih+relay://127.0.0.1:1?s={}","ab".repeat(32))});
        let public = public_row(&row).unwrap().to_string();
        assert!(!public.contains(&"ab".repeat(32)));
        assert!(!public.contains("link"));
        let mut command: Command=serde_json::from_value(json!({"version":1,"id":1,"op":"request","target":"id","method":"POST","path":"https://bad/api/herd"})).unwrap();
        assert!(!request_is_valid(&command));
        command.path = "/api/herd\r\nsecret".into();
        assert!(!request_is_valid(&command));
        command.path = "/api/herd".into();
        command.method = "DELETE".into();
        assert!(!request_is_valid(&command));
    }
}
