use std::io::{self, BufRead, Read, Write};

const MAX_LINE_BYTES: usize = 8 * 1024;
const MAX_HEADERS: usize = 64;
const MAX_CHUNK_BYTES: usize = 64 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct Request {
    pub method: String,
    pub path: String,
    pub query: Vec<(String, String)>,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Request {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    pub fn query_value(&self, name: &str) -> Option<&str> {
        self.query
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }
}

#[derive(Debug, Clone)]
pub struct Response {
    pub status: u16,
    pub reason: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Response {
    pub fn new(status: u16, reason: &str, content_type: &str, body: impl Into<Vec<u8>>) -> Self {
        let body = body.into();
        Self {
            status,
            reason: reason.to_string(),
            headers: vec![
                ("Content-Type".into(), content_type.into()),
                ("Content-Length".into(), body.len().to_string()),
                ("Connection".into(), "close".into()),
            ],
            body,
        }
    }

    pub fn json(status: u16, body: impl Into<String>) -> Self {
        let reason = reason_phrase(status);
        Self::new(status, reason, "application/json", body.into())
    }

    pub fn write_to(&self, writer: &mut impl Write) -> io::Result<()> {
        write!(writer, "HTTP/1.1 {} {}\r\n", self.status, self.reason)?;
        for (k, v) in &self.headers {
            write!(writer, "{k}: {v}\r\n")?;
        }
        writer.write_all(b"\r\n")?;
        writer.write_all(&self.body)?;
        writer.flush()
    }
}

pub struct Chunked<W> {
    writer: W,
    headers_sent: bool,
}

impl<W: Write> Chunked<W> {
    pub fn start(mut writer: W, content_type: &str) -> io::Result<Self> {
        write!(writer, "HTTP/1.1 200 OK\r\n")?;
        write!(writer, "Content-Type: {content_type}\r\n")?;
        write!(writer, "Transfer-Encoding: chunked\r\n")?;
        write!(writer, "Connection: close\r\n\r\n")?;
        writer.flush()?;
        Ok(Self {
            writer,
            headers_sent: true,
        })
    }

    pub fn headers_sent(&self) -> bool {
        self.headers_sent
    }

    pub fn write_chunk(&mut self, data: &[u8]) -> io::Result<()> {
        write!(self.writer, "{:X}\r\n", data.len())?;
        self.writer.write_all(data)?;
        self.writer.write_all(b"\r\n")?;
        self.writer.flush()
    }

    pub fn finish(mut self) -> io::Result<()> {
        self.writer.write_all(b"0\r\n\r\n")?;
        self.writer.flush()
    }
}

pub fn read_request(reader: &mut impl BufRead) -> io::Result<Request> {
    read_request_limited(reader, usize::MAX)
}

pub fn read_request_limited(reader: &mut impl BufRead, max_body: usize) -> io::Result<Request> {
    let start = read_line(reader)?;
    let mut parts = start.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "method"))?
        .to_string();
    let target = parts
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "path"))?
        .to_string();
    let (path, query) = split_target(&target);
    let mut headers = Vec::new();
    loop {
        let line = read_line(reader)?;
        if line.is_empty() {
            break;
        }
        if headers.len() >= MAX_HEADERS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "too many headers",
            ));
        }
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "header"))?;
        headers.push((name.trim().to_string(), value.trim().to_string()));
    }
    if headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("transfer-encoding"))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "transfer-encoding on request is not supported",
        ));
    }
    let mut len: Option<usize> = None;
    for (k, v) in &headers {
        if k.eq_ignore_ascii_case("content-length") {
            let parsed = v
                .parse::<usize>()
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad content-length"))?;
            if let Some(prev) = len {
                if prev != parsed {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "conflicting content-length",
                    ));
                }
            }
            len = Some(parsed);
        }
    }
    let len = len.unwrap_or(0);
    if len > max_body {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "file_too_large",
        ));
    }
    let mut body = Vec::new();
    if len > 0 {
        let n = reader.by_ref().take(len as u64).read_to_end(&mut body)?;
        if n != len {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated body",
            ));
        }
    }
    Ok(Request {
        method,
        path,
        query,
        headers,
        body,
    })
}

#[derive(Debug)]
pub struct ResponseHead {
    pub status: u16,
    pub headers: Vec<(String, String)>,
}

impl ResponseHead {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    pub fn is_chunked(&self) -> bool {
        self.headers.iter().any(|(k, v)| {
            k.eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
        })
    }
}

pub fn read_response_head(reader: &mut impl BufRead) -> io::Result<ResponseHead> {
    let status_line = read_line(reader)?;
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "status"))?;
    let mut headers = Vec::new();
    loop {
        let line = read_line(reader)?;
        if line.is_empty() {
            break;
        }
        if headers.len() >= MAX_HEADERS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "too many headers",
            ));
        }
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "header"))?;
        headers.push((name.trim().to_string(), value.trim().to_string()));
    }
    Ok(ResponseHead { status, headers })
}

pub fn read_next_chunk(reader: &mut impl BufRead) -> io::Result<Option<Vec<u8>>> {
    let line = read_line(reader)?;
    let size_txt = line.split(';').next().unwrap_or("").trim();
    let size = usize::from_str_radix(size_txt, 16)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    if size > MAX_CHUNK_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "chunk exceeds limit",
        ));
    }
    if size == 0 {
        loop {
            let trailer = read_line(reader)?;
            if trailer.is_empty() {
                break;
            }
        }
        return Ok(None);
    }
    let mut chunk = Vec::new();
    let n = reader.by_ref().take(size as u64).read_to_end(&mut chunk)?;
    if n != size {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "truncated chunk",
        ));
    }
    let _crlf = read_line(reader)?;
    Ok(Some(chunk))
}

#[derive(Debug)]
pub struct Incoming {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Incoming {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

pub fn read_response(reader: &mut impl BufRead) -> io::Result<Incoming> {
    let head = read_response_head(reader)?;
    let chunked = head.is_chunked();
    // Firecracker answers successful PUTs with `204 No Content` and no
    // Content-Length, and it leaves the socket open. Reading to EOF here
    // blocks forever, so the create call never returns.
    let body = if head.status == 204 || head.status == 304 {
        Vec::new()
    } else if chunked {
        read_chunks(reader)?
    } else if let Some(len) = head
        .headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, v)| v.parse::<usize>().ok())
    {
        let mut body = Vec::new();
        if len > 0 {
            let n = reader.by_ref().take(len as u64).read_to_end(&mut body)?;
            if n != len {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated response body",
                ));
            }
        }
        body
    } else {
        let mut body = Vec::new();
        reader.read_to_end(&mut body)?;
        body
    };
    Ok(Incoming {
        status: head.status,
        headers: head.headers,
        body,
    })
}

pub fn put_json(sock_path: &std::path::Path, url_path: &str, body: &[u8]) -> io::Result<Incoming> {
    use std::os::unix::net::UnixStream;
    let mut stream = UnixStream::connect(sock_path)?;
    write!(
        stream,
        "PUT {url_path} HTTP/1.1\r\nHost: firecracker\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )?;
    stream.write_all(body)?;
    stream.flush()?;
    let mut reader = io::BufReader::new(stream);
    read_response(&mut reader)
}

pub fn patch_json(
    sock_path: &std::path::Path,
    url_path: &str,
    body: &[u8],
) -> io::Result<Incoming> {
    use std::os::unix::net::UnixStream;
    let mut stream = UnixStream::connect(sock_path)?;
    write!(
        stream,
        "PATCH {url_path} HTTP/1.1\r\nHost: firecracker\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )?;
    stream.write_all(body)?;
    stream.flush()?;
    let mut reader = io::BufReader::new(stream);
    read_response(&mut reader)
}

fn read_chunks(reader: &mut impl BufRead) -> io::Result<Vec<u8>> {
    let mut body = Vec::new();
    while let Some(chunk) = read_next_chunk(reader)? {
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

fn read_line(reader: &mut impl BufRead) -> io::Result<String> {
    let mut buf = Vec::new();
    let n = reader
        .by_ref()
        .take((MAX_LINE_BYTES + 1) as u64)
        .read_until(b'\n', &mut buf)?;
    if n == 0 {
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "eof"));
    }
    if buf.len() > MAX_LINE_BYTES && buf.last() != Some(&b'\n') {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "line too long"));
    }
    if buf.last() == Some(&b'\n') {
        buf.pop();
    }
    if buf.last() == Some(&b'\r') {
        buf.pop();
    }
    if buf.len() > MAX_LINE_BYTES {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "line too long"));
    }
    String::from_utf8(buf).map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))
}

fn split_target(target: &str) -> (String, Vec<(String, String)>) {
    let Some((path, query)) = target.split_once('?') else {
        return (target.to_string(), Vec::new());
    };
    let query = query
        .split('&')
        .filter(|part| !part.is_empty())
        .map(|part| {
            let (k, v) = part.split_once('=').unwrap_or((part, ""));
            (percent_decode(k), percent_decode(v))
        })
        .collect();
    (path.to_string(), query)
}

fn hex_val(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        if bytes[i] == b'+' {
            out.push(b' ');
        } else {
            out.push(bytes[i]);
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub fn percent_encode(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char);
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

fn reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        409 => "Conflict",
        410 => "Gone",
        413 => "Payload Too Large",
        429 => "Too Many Requests",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        507 => "Insufficient Storage",
        _ => "Error",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn no_content_does_not_read_a_body() {
        struct HeadersOnly {
            data: &'static [u8],
            pos: usize,
        }
        impl std::io::Read for HeadersOnly {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if self.pos >= self.data.len() {
                    return Err(std::io::Error::other("read past headers"));
                }
                let n = (self.data.len() - self.pos).min(buf.len());
                buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
                self.pos += n;
                Ok(n)
            }
        }
        impl std::io::BufRead for HeadersOnly {
            fn fill_buf(&mut self) -> std::io::Result<&[u8]> {
                if self.pos >= self.data.len() {
                    return Err(std::io::Error::other("read past headers"));
                }
                Ok(&self.data[self.pos..])
            }
            fn consume(&mut self, amt: usize) {
                self.pos += amt;
            }
        }
        let raw = b"HTTP/1.1 204 No Content\r\nServer: Firecracker API\r\n\r\n";
        let resp = read_response(&mut HeadersOnly { data: raw, pos: 0 }).unwrap();
        assert_eq!(resp.status, 204);
        assert!(resp.body.is_empty());
    }

    #[test]
    fn request_roundtrip_with_query() {
        let raw = "PUT /v1/sandboxes/sb-1/files?path=%2Fwork%2Fa.tar&offset=0 HTTP/1.1\r\nHost: x\r\nContent-Length: 4\r\n\r\nbody";
        let req = read_request(&mut Cursor::new(raw)).unwrap();
        assert_eq!(req.method, "PUT");
        assert_eq!(req.path, "/v1/sandboxes/sb-1/files");
        assert_eq!(req.query_value("path"), Some("/work/a.tar"));
        assert_eq!(req.body, b"body");
    }

    #[test]
    fn chunked_response() {
        let mut buf = Vec::new();
        {
            let mut chunked = Chunked::start(&mut buf, "application/x-ndjson").unwrap();
            chunked
                .write_chunk(b"{\"stream\":\"stdout\",\"data\":\"hi\"}\n")
                .unwrap();
            chunked.finish().unwrap();
        }
        let incoming = read_response(&mut Cursor::new(buf)).unwrap();
        assert_eq!(incoming.status, 200);
        assert_eq!(
            std::str::from_utf8(&incoming.body).unwrap(),
            "{\"stream\":\"stdout\",\"data\":\"hi\"}\n"
        );
    }

    #[test]
    fn percent_decode_handles_multibyte_utf8_without_panicking() {
        let req = read_request(&mut Cursor::new(
            "GET /v1/sandboxes?x=%aé&y=%2Fwork HTTP/1.1\r\nHost: x\r\n\r\n",
        ))
        .unwrap();
        assert_eq!(req.query_value("x"), Some("%aé"));
        assert_eq!(req.query_value("y"), Some("/work"));
    }

    #[test]
    fn rejects_bad_or_conflicting_content_length_and_long_lines() {
        assert!(
            read_request(&mut Cursor::new(
                "POST /x HTTP/1.1\r\nContent-Length: nope\r\n\r\n"
            ))
            .is_err()
        );
        assert!(
            read_request(&mut Cursor::new(
                "POST /x HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nab"
            ))
            .is_err()
        );
        assert!(
            read_request(&mut Cursor::new(
                "POST /x HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
            ))
            .is_err()
        );
        let long = format!("GET /{} HTTP/1.1\r\n\r\n", "a".repeat(MAX_LINE_BYTES + 10));
        assert!(read_request(&mut Cursor::new(long)).is_err());
    }
}
