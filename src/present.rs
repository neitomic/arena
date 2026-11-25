//! Sandbox ids, names, and the text the CLI prints.

use serde::Deserialize;

pub const SHORT_LEN: usize = 12;

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct Row {
    pub sandbox_id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub template: String,
    #[serde(default)]
    pub template_version: String,
    #[serde(default)]
    pub created_at: String,
    #[serde(default)]
    pub expires_at: String,
    #[serde(default)]
    pub mem_mib: u32,
    #[serde(default)]
    pub vcpu: u32,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct TemplateRow {
    pub name: String,
    pub version: String,
    #[serde(default)]
    pub vcpu: u32,
    #[serde(default)]
    pub mem_mib: u32,
    #[serde(default)]
    pub volume_slots: u8,
    #[serde(default)]
    pub volume_bytes: u64,
    #[serde(default)]
    pub built_at: String,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct ImageRow {
    pub name: String,
    pub tag: String,
    #[serde(default)]
    pub parent: String,
    #[serde(default)]
    pub built_at: String,
}

pub fn parse_port_spec(spec: &str) -> Result<(u16, u16), String> {
    if let Some((local_raw, guest_raw)) = spec.split_once(':') {
        let local = local_raw
            .parse::<u16>()
            .map_err(|_| format!("bad local port {local_raw:?}"))?;
        let guest = guest_raw
            .parse::<u16>()
            .ok()
            .filter(|p| *p != 0)
            .ok_or_else(|| format!("bad guest port {guest_raw:?}"))?;
        Ok((local, guest))
    } else {
        let guest = spec
            .parse::<u16>()
            .ok()
            .filter(|p| *p != 0)
            .ok_or_else(|| format!("bad guest port {spec:?}"))?;
        Ok((guest, guest))
    }
}

pub fn parse_templates(body: &str) -> Result<Vec<TemplateRow>, String> {
    serde_json::from_str(body).map_err(|err| format!("template list: {err}"))
}

pub fn parse_images(body: &str) -> Result<Vec<ImageRow>, String> {
    serde_json::from_str(body).map_err(|err| format!("image list: {err}"))
}

pub fn format_templates(rows: &[TemplateRow]) -> String {
    if rows.is_empty() {
        return "no templates\n".into();
    }
    let headers = ["TEMPLATE", "VCPU", "MEM", "VOLUMES", "BUILT"];
    let cells: Vec<[String; 5]> = rows
        .iter()
        .map(|row| {
            let volumes = if row.volume_slots == 0 {
                "-".into()
            } else if row.volume_bytes >= 1024 * 1024 * 1024
                && row.volume_bytes % (1024 * 1024 * 1024) == 0
            {
                format!(
                    "{}x{}GiB",
                    row.volume_slots,
                    row.volume_bytes / (1024 * 1024 * 1024)
                )
            } else {
                format!("{}x{}B", row.volume_slots, row.volume_bytes)
            };
            [
                format!("{}@{}", row.name, row.version),
                row.vcpu.to_string(),
                format!("{}MiB", row.mem_mib),
                volumes,
                row.built_at.clone(),
            ]
        })
        .collect();
    format_table(&headers, &cells)
}

pub fn format_images(rows: &[ImageRow]) -> String {
    if rows.is_empty() {
        return "no images\n".into();
    }
    let headers = ["IMAGE", "PARENT", "BUILT"];
    let cells: Vec<[String; 3]> = rows
        .iter()
        .map(|row| {
            [
                format!("{}:{}", row.name, row.tag),
                row.parent.clone(),
                row.built_at.clone(),
            ]
        })
        .collect();
    format_table(&headers, &cells)
}

fn format_table<const N: usize>(headers: &[&str; N], cells: &[[String; N]]) -> String {
    let mut widths = [0usize; N];
    for (idx, header) in headers.iter().enumerate() {
        widths[idx] = header.len();
    }
    for row in cells {
        for (idx, cell) in row.iter().enumerate() {
            widths[idx] = widths[idx].max(cell.len());
        }
    }
    let mut out = String::new();
    let header_cells: Vec<String> = headers.iter().map(|h| (*h).to_string()).collect();
    push_row(&mut out, &header_cells, &widths);
    for row in cells {
        push_row(&mut out, row, &widths);
    }
    out
}

pub fn validate_name(name: &str) -> Result<(), String> {
    let ok = (1..=64).contains(&name.len())
        && name
            .chars()
            .next()
            .is_some_and(|ch| ch.is_ascii_alphanumeric())
        && name
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '_' || ch == '.' || ch == '-')
        && name != "."
        && name != ".."
        && !name.starts_with("sb-");
    if ok {
        Ok(())
    } else {
        Err(format!(
            "name {name:?} must be 1..=64 of [A-Za-z0-9_.-], not starting with sb-"
        ))
    }
}

/// Twelve characters of the id body. `sb-01ABC...` shows as `01ABC...`.
pub fn short_id(id: &str) -> &str {
    let body = id.strip_prefix("sb-").unwrap_or(id);
    if body.is_empty() {
        return id;
    }
    let end = body
        .char_indices()
        .nth(SHORT_LEN)
        .map(|(idx, _)| idx)
        .unwrap_or(body.len());
    &body[..end]
}

pub fn parse_list(body: &str) -> Result<Vec<Row>, String> {
    serde_json::from_str(body).map_err(|err| format!("sandbox list: {err}"))
}

pub fn resolve<'a>(rows: &'a [Row], token: &str) -> Result<&'a Row, String> {
    if let Some(row) = rows.iter().find(|row| row.sandbox_id == token) {
        return Ok(row);
    }
    if let Some(row) = rows
        .iter()
        .find(|row| !row.name.is_empty() && row.name == token)
    {
        return Ok(row);
    }
    let hits: Vec<&Row> = rows
        .iter()
        .filter(|row| {
            id_prefix(&row.sandbox_id, token)
                || (!row.name.is_empty() && row.name.starts_with(token))
        })
        .collect();
    match hits.as_slice() {
        [row] => Ok(*row),
        [] => Err(format!("no such sandbox {token}")),
        _ => Err(format!("sandbox {token} is ambiguous")),
    }
}

fn id_prefix(id: &str, token: &str) -> bool {
    if token.len() < 2 {
        return false;
    }
    id.starts_with(token)
        || id
            .strip_prefix("sb-")
            .is_some_and(|body| body.starts_with(token))
}

pub fn format_created(id: &str, name: &str, template: &str, version: &str) -> String {
    let mut line = format!("{}  {id}", short_id(id));
    if !name.is_empty() {
        line.push(' ');
        line.push_str(name);
    }
    if !template.is_empty() {
        line.push_str(&format!("  {template}:{version}"));
    }
    line
}

pub fn format_ps(rows: &[Row]) -> String {
    if rows.is_empty() {
        return "no sandboxes\n".into();
    }
    let headers = ["ID", "LONG", "NAME", "IMAGE", "EXPIRES"];
    let cells: Vec<[String; 5]> = rows
        .iter()
        .map(|row| {
            let image = if row.template.is_empty() {
                String::new()
            } else {
                format!("{}:{}", row.template, row.template_version)
            };
            [
                short_id(&row.sandbox_id).to_string(),
                row.sandbox_id.clone(),
                row.name.clone(),
                image,
                row.expires_at.clone(),
            ]
        })
        .collect();
    let mut widths = headers.map(|header| header.len());
    for row in &cells {
        for (idx, cell) in row.iter().enumerate() {
            widths[idx] = widths[idx].max(cell.len());
        }
    }
    let mut out = String::new();
    push_row(&mut out, &headers.map(str::to_string), &widths);
    for row in &cells {
        push_row(&mut out, row, &widths);
    }
    out
}

fn push_row(out: &mut String, cells: &[String], widths: &[usize]) {
    for (idx, cell) in cells.iter().enumerate() {
        if idx > 0 {
            out.push_str("  ");
        }
        out.push_str(cell);
        if idx + 1 != cells.len() {
            let pad = widths[idx].saturating_sub(cell.len());
            out.push_str(&" ".repeat(pad));
        }
    }
    out.push('\n');
}

/// Guest script that leaves an interactive bash attached to a pty.
///
/// The published agent closes stdin, so a command cannot be a terminal.
/// This process is started with `setsid` and kept open. Later execs write
/// bytes to its fifo and read new output from the transcript file.
pub fn shell_start_script() -> &'static str {
    r#"set -eu
d=/run/arena-shell
label=$1
if [ -f "$d/pid" ]; then
  old=$(cat "$d/pid" 2>/dev/null || true)
  if [ -n "$old" ]; then
    kill "$old" 2>/dev/null || true
  fi
fi
rm -rf "$d"
mkdir -p "$d"
mkfifo "$d/in"
term=$2
if ! /usr/bin/infocmp "$term" >/dev/null 2>&1; then
  term=xterm-256color
fi
rows=$3
cols=$4
printf '%s\n' "cd /work || true" "export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" "export TERM='${term}'" "PS1='${label}:\w\$ '" "stty rows ${rows} cols ${cols}" "tty > /run/arena-shell/tty" > "$d/rc"
setsid /bin/bash -c '
  d=/run/arena-shell
  exec 3<>"$d/in"
  echo $$ > "$d/pid"
  exec /usr/bin/script -q -f -c "exec /bin/bash --noprofile --rcfile /run/arena-shell/rc" "$d/ts" <"$d/in" >"$d/out" 2>&1
' </dev/null >/dev/null 2>&1 &
for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
  if [ -s "$d/pid" ] && [ -f "$d/out" ]; then
    exit 0
  fi
  sleep 0.1
done
echo "guest shell did not start" >&2
exit 1
"#
}

/// Print `alive size` and any transcript bytes after the caller's offset.
pub fn shell_poll_script() -> &'static str {
    r#"d=/run/arena-shell
off=$1
alive=0
pid=0
if [ -f "$d/pid" ]; then
  pid=$(cat "$d/pid" 2>/dev/null || echo 0)
fi
if [ "$pid" -gt 0 ] 2>/dev/null && kill -0 "$pid" 2>/dev/null; then
  alive=1
fi
size=0
if [ -f "$d/out" ]; then
  size=$(stat -c %s "$d/out")
fi
printf '%s %s\n' "$alive" "$size"
if [ "$size" -gt "$off" ]; then
  tail -c +"$((off + 1))" "$d/out" | head -c "$((size - off))"
fi
"#
}

/// Write raw bytes to the guest tty. `$1` is standard base64 with no newlines.
pub fn shell_send_script() -> &'static str {
    r#"d=/run/arena-shell
pid=$(cat "$d/pid" 2>/dev/null || echo 0)
kill -0 "$pid" 2>/dev/null || exit 3
printf '%s' "$1" | base64 -d > "$d/in"
"#
}

/// Set the guest pty size. `$1` is rows and `$2` is columns.
pub fn shell_resize_script() -> &'static str {
    r#"d=/run/arena-shell
tty=$(cat "$d/tty" 2>/dev/null || true)
[ -n "$tty" ] || exit 0
stty -F "$tty" rows "$1" cols "$2"
"#
}

/// Terminal name safe to interpolate into the guest shell rc.
pub fn shell_term(raw: &str) -> &str {
    let ok = !raw.is_empty()
        && raw.len() <= 64
        && raw
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'+' | b'.'));
    if ok { raw } else { "xterm-256color" }
}

/// First line is `alive size`. The rest is new transcript bytes.
pub fn split_shell_poll(stdout: &str) -> Option<(bool, u64, &str)> {
    let (head, rest) = stdout.split_once('\n')?;
    let mut parts = head.split_whitespace();
    let alive = parts.next()? == "1";
    let size: u64 = parts.next()?.parse().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((alive, size, rest))
}

/// Split a shell transcript on the trailer printed by `arena shell`.
pub fn split_shell(stdout: &str, nonce: &str) -> Option<(String, i32, String)> {
    let marker = format!("__ARENA_{nonce}__ ");
    let (head, tail) = stdout.rsplit_once(&marker)?;
    let mut parts = tail.split_whitespace();
    let code = parts.next()?.parse::<i32>().ok()?;
    let cwd = parts.next()?.to_string();
    let text = head.strip_suffix('\n').unwrap_or(head).to_string();
    Some((text, code, cwd))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(id: &str, name: &str) -> Row {
        Row {
            sandbox_id: id.into(),
            name: name.into(),
            template: "base".into(),
            template_version: "1.0.0".into(),
            created_at: String::new(),
            expires_at: "2026-11-24T06:00:00Z".into(),
            mem_mib: 4096,
            vcpu: 2,
        }
    }

    #[test]
    fn short_id_name_and_unique_prefix() {
        let long = "sb-01M86150FAA58ZCEMVRMCTDHHB";
        assert_eq!(short_id(long), "01M86150FAA5");
        assert!(validate_name("demo").is_ok());
        assert!(validate_name("sb-demo").is_err());
        let rows = vec![row(long, "demo"), row("sb-01M99999ZZZZZZZZZZZZZZZZZZ", "")];
        assert_eq!(resolve(&rows, long).unwrap().name, "demo");
        assert_eq!(resolve(&rows, "demo").unwrap().sandbox_id, long);
        assert_eq!(resolve(&rows, "01M86150FAA5").unwrap().sandbox_id, long);
        assert_eq!(resolve(&rows, "sb-01M86150").unwrap().sandbox_id, long);
        assert!(resolve(&rows, "01M").unwrap_err().contains("ambiguous"));
        assert!(resolve(&rows, "missing").unwrap_err().contains("no such"));
        let text = format_ps(&rows);
        assert!(text.lines().next().unwrap().contains("ID"));
        assert!(text.contains("demo"));
        assert_eq!(format_ps(&[]), "no sandboxes\n");
        let (out, code, cwd) = split_shell("hi\n__ARENA_n__ 0 /work\n", "n").unwrap();
        assert_eq!(out, "hi");
        assert_eq!(code, 0);
        assert_eq!(cwd, "/work");
        let (alive, size, rest) = split_shell_poll("1 11\nhello\nnext").unwrap();
        assert!(alive);
        assert_eq!(size, 11);
        assert_eq!(rest, "hello\nnext");
        let (alive, size, rest) = split_shell_poll("0 4\nab\r\n").unwrap();
        assert!(!alive);
        assert_eq!(size, 4);
        assert_eq!(rest, "ab\r\n");
        assert!(split_shell_poll("nope\n").is_none());
        let start = shell_start_script();
        assert!(start.contains("setsid /bin/bash"));
        assert!(start.contains("export TERM='${term}'"));
        assert!(start.contains("infocmp"));
        assert!(start.contains("stty rows ${rows} cols ${cols}"));
        assert!(!start.contains("stty -echo"));
        assert!(start.contains("PS1='${label}:\\w\\$ '"));
        assert!(shell_poll_script().contains("tail -c"));
        assert!(shell_poll_script().contains("head -c"));
        assert!(shell_send_script().contains("base64 -d"));
        assert!(shell_resize_script().contains("stty -F"));
        assert_eq!(shell_term("xterm-256color"), "xterm-256color");
        assert_eq!(shell_term("tmux-256color"), "tmux-256color");
        assert_eq!(shell_term(""), "xterm-256color");
        assert_eq!(shell_term("bad term"), "xterm-256color");
        assert_eq!(shell_term("$(reboot)"), "xterm-256color");
        assert_eq!(parse_port_spec("4081").unwrap(), (4081, 4081));
        assert_eq!(parse_port_spec("8080:4081").unwrap(), (8080, 4081));
        assert_eq!(parse_port_spec("0:4081").unwrap(), (0, 4081));
        assert!(parse_port_spec("0").is_err());
        assert!(parse_port_spec("8080:0").is_err());
        assert!(parse_port_spec("abc").is_err());
        let tmpls = format_templates(&[TemplateRow {
            name: "base".into(),
            version: "1.1.0".into(),
            vcpu: 2,
            mem_mib: 4096,
            volume_slots: 4,
            volume_bytes: 4 * 1024 * 1024 * 1024,
            built_at: "2026-11-25T00:00:00Z".into(),
        }]);
        assert!(tmpls.contains("base@1.1.0"));
        assert!(tmpls.contains("4x4GiB"));
        assert_eq!(format_templates(&[]), "no templates\n");
        let imgs = format_images(&[ImageRow {
            name: "app".into(),
            tag: "dev".into(),
            parent: "base@1.1.0".into(),
            built_at: "2026-11-25T00:00:00Z".into(),
        }]);
        assert!(imgs.contains("app:dev"));
        assert!(imgs.contains("base@1.1.0"));
        assert_eq!(format_images(&[]), "no images\n");
    }
}
