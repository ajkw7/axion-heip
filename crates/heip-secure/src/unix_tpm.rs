//! TPM 2.0 key wrapping on Unix, speaking the TPM command protocol directly
//! to the kernel's resource manager (`/dev/tpmrm0`), so no tpm2-tss library
//! has to be installed or linked.
//!
//! Each named key is an RSA-2048 decryption key created inside the TPM under
//! a storage key derived from the owner seed. The TPM returns the private half
//! encrypted to itself; that blob is kept in a file and is useless on any
//! other machine or after the TPM is cleared. Deleting a key deletes its blob,
//! so a copy of the blob kept elsewhere (a backup) would still work on this
//! machine.
//!
//! Commands use password authorization without session encryption, so someone
//! who can probe the bus of a discrete TPM chip can observe the unwrapped key.

use super::{HardwareKeyError, DEK_LEN};
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, OpenOptionsExt};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use zeroize::Zeroizing;

const ST_NO_SESSIONS: u16 = 0x8001;
const ST_SESSIONS: u16 = 0x8002;
const CC_CREATE_PRIMARY: u32 = 0x131;
const CC_CREATE: u32 = 0x153;
const CC_LOAD: u32 = 0x157;
const CC_RSA_DECRYPT: u32 = 0x159;
const CC_FLUSH_CONTEXT: u32 = 0x165;
const CC_RSA_ENCRYPT: u32 = 0x174;
const RH_OWNER: u32 = 0x4000_0001;
const RS_PW: u32 = 0x4000_0009;
const ALG_RSA: u16 = 0x0001;
const ALG_AES: u16 = 0x0006;
const ALG_SHA256: u16 = 0x000B;
const ALG_NULL: u16 = 0x0010;
const ALG_OAEP: u16 = 0x0017;
const ALG_ECC: u16 = 0x0023;
const ALG_CFB: u16 = 0x0043;
const ECC_NIST_P256: u16 = 0x0003;
/// fixedTPM | fixedParent | sensitiveDataOrigin | userWithAuth | noDA | decrypt
const ATTR_DECRYPT_KEY: u32 = 0x0002_0472;
/// The same, plus restricted: a key that only protects other keys.
const ATTR_STORAGE_KEY: u32 = ATTR_DECRYPT_KEY | 0x0001_0000;
const MAX_RESPONSE: usize = 4096;

fn crypto(msg: impl Into<String>) -> HardwareKeyError {
    HardwareKeyError::CryptoFailure(msg.into())
}

/// `HEIP_TPM2_DEVICE`, else the resource-managed device, else the raw one.
/// The override may also be a Unix socket served by a software TPM.
pub fn device() -> Option<PathBuf> {
    if let Some(path) = std::env::var_os("HEIP_TPM2_DEVICE") {
        return Some(PathBuf::from(path));
    }
    ["/dev/tpmrm0", "/dev/tpm0"]
        .iter()
        .map(PathBuf::from)
        .find(|p| p.exists())
}

pub fn is_available() -> bool {
    Tpm::open().is_ok()
}

trait Channel: Read + Write {}
impl<T: Read + Write> Channel for T {}

struct Tpm(Box<dyn Channel>);

/// Big-endian reader over a TPM response; every read is bounds-checked.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], HardwareKeyError> {
        if n > self.0.len() {
            return Err(crypto("TPM response is truncated"));
        }
        let (head, tail) = self.0.split_at(n);
        self.0 = tail;
        Ok(head)
    }
    fn u16(&mut self) -> Result<u16, HardwareKeyError> {
        Ok(u16::from_be_bytes(
            self.take(2)?.try_into().expect("two bytes"),
        ))
    }
    fn u32(&mut self) -> Result<u32, HardwareKeyError> {
        Ok(u32::from_be_bytes(
            self.take(4)?.try_into().expect("four bytes"),
        ))
    }
    /// A TPM2B: a 16-bit length, then that many bytes.
    fn sized(&mut self) -> Result<&'a [u8], HardwareKeyError> {
        let n = self.u16()? as usize;
        self.take(n)
    }
}

fn put16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_be_bytes());
}
fn put32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_be_bytes());
}
fn put_sized(out: &mut Vec<u8>, bytes: &[u8]) {
    put16(
        out,
        u16::try_from(bytes.len()).expect("TPM buffers are far below 64 KiB"),
    );
    out.extend_from_slice(bytes);
}

/// Template of the storage key: ECC P-256 with AES-128-CFB. The owner seed and
/// this template fully determine the key, so it is re-derived when needed.
fn storage_template() -> Vec<u8> {
    let mut t = Vec::new();
    put16(&mut t, ALG_ECC);
    put16(&mut t, ALG_SHA256);
    put32(&mut t, ATTR_STORAGE_KEY);
    put_sized(&mut t, &[]);
    for v in [ALG_AES, 128, ALG_CFB, ALG_NULL, ECC_NIST_P256, ALG_NULL] {
        put16(&mut t, v);
    }
    put_sized(&mut t, &[]);
    put_sized(&mut t, &[]);
    t
}

fn wrapping_key_template() -> Vec<u8> {
    let mut t = Vec::new();
    put16(&mut t, ALG_RSA);
    put16(&mut t, ALG_SHA256);
    put32(&mut t, ATTR_DECRYPT_KEY);
    put_sized(&mut t, &[]);
    for v in [ALG_NULL, ALG_NULL, 2048] {
        put16(&mut t, v);
    }
    put32(&mut t, 0); // default public exponent, 65537
    put_sized(&mut t, &[]);
    t
}

/// Parameters shared by CreatePrimary and Create.
fn create_params(template: &[u8]) -> Vec<u8> {
    let mut p = Vec::new();
    put_sized(&mut p, &[0, 0, 0, 0]); // no auth value, no caller-supplied data
    put_sized(&mut p, template);
    put_sized(&mut p, &[]); // outsideInfo
    put32(&mut p, 0); // no PCRs recorded
    p
}

fn oaep_params(data: &[u8]) -> Vec<u8> {
    let mut p = Vec::new();
    put_sized(&mut p, data);
    put16(&mut p, ALG_OAEP);
    put16(&mut p, ALG_SHA256);
    put_sized(&mut p, &[]); // label
    p
}

impl Tpm {
    fn open() -> Result<Self, HardwareKeyError> {
        let path = device().ok_or_else(|| {
            HardwareKeyError::Unavailable("no TPM 2.0 device (/dev/tpmrm0)".into())
        })?;
        let fail = |e: std::io::Error| {
            let hint = if e.kind() == ErrorKind::PermissionDenied {
                " (is this user in the 'tss' group?)"
            } else {
                ""
            };
            HardwareKeyError::Unavailable(format!(
                "cannot open TPM at {}: {e}{hint}",
                path.display()
            ))
        };
        let is_socket = fs::metadata(&path).map_err(fail)?.file_type().is_socket();
        let channel: Box<dyn Channel> = if is_socket {
            Box::new(UnixStream::connect(&path).map_err(fail)?)
        } else {
            Box::new(
                OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(&path)
                    .map_err(fail)?,
            )
        };
        Ok(Self(channel))
    }

    /// Sends one command. Returns (response handle if requested, parameters).
    fn call(
        &mut self,
        code: u32,
        handle: u32,
        auth: bool,
        params: &[u8],
        returns_handle: bool,
    ) -> Result<(u32, Zeroizing<Vec<u8>>), HardwareKeyError> {
        let mut body = Zeroizing::new(Vec::new());
        put32(&mut body, handle);
        if auth {
            put32(&mut body, 9);
            put32(&mut body, RS_PW);
            put_sized(&mut body, &[]); // nonce
            body.push(0); // session attributes
            put_sized(&mut body, &[]); // empty password
        }
        body.extend_from_slice(params);
        let mut cmd = Zeroizing::new(Vec::with_capacity(10 + body.len()));
        put16(&mut cmd, if auth { ST_SESSIONS } else { ST_NO_SESSIONS });
        put32(&mut cmd, 10 + body.len() as u32);
        put32(&mut cmd, code);
        cmd.extend_from_slice(&body);

        let io = |e: std::io::Error| HardwareKeyError::Unavailable(format!("TPM I/O failed: {e}"));
        self.0.write_all(&cmd).map_err(io)?;
        // The kernel device hands over a response in one read, a socket may not.
        let mut buf = Zeroizing::new(vec![0u8; MAX_RESPONSE]);
        let mut got = 0;
        let size = loop {
            let n = self.0.read(&mut buf[got..]).map_err(io)?;
            if n == 0 {
                return Err(HardwareKeyError::Unavailable(
                    "TPM closed the connection".into(),
                ));
            }
            got += n;
            if got >= 10 {
                let size = u32::from_be_bytes(buf[2..6].try_into().expect("four bytes")) as usize;
                if !(10..=MAX_RESPONSE).contains(&size) {
                    return Err(crypto("TPM response has an invalid size"));
                }
                if got >= size {
                    break size;
                }
            }
        };
        let mut r = Reader(&buf[6..size]);
        let rc = r.u32()?;
        if rc != 0 {
            return Err(response_error(code, rc));
        }
        let out_handle = if returns_handle { r.u32()? } else { 0 };
        let params = if auth {
            let n = r.u32()? as usize;
            r.take(n)?
        } else {
            r.0
        };
        Ok((out_handle, Zeroizing::new(params.to_vec())))
    }

    fn flush(&mut self, handle: u32) {
        // Best effort: the resource manager also drops it when the device closes.
        let mut cmd = Vec::new();
        put16(&mut cmd, ST_NO_SESSIONS);
        put32(&mut cmd, 14);
        put32(&mut cmd, CC_FLUSH_CONTEXT);
        put32(&mut cmd, handle);
        if self.0.write_all(&cmd).is_ok() {
            let _ = self.0.read(&mut [0u8; 64]);
        }
    }

    /// Runs `f` with the storage key loaded, and unloads it afterwards.
    fn with_storage_key<T>(
        &mut self,
        f: impl FnOnce(&mut Self, u32) -> Result<T, HardwareKeyError>,
    ) -> Result<T, HardwareKeyError> {
        let (parent, _) = self.call(
            CC_CREATE_PRIMARY,
            RH_OWNER,
            true,
            &create_params(&storage_template()),
            true,
        )?;
        let result = f(self, parent);
        self.flush(parent);
        result
    }

    /// Runs `f` with a stored wrapping key loaded, and unloads it afterwards.
    fn with_key<T>(
        &mut self,
        blob: &[u8],
        f: impl FnOnce(&mut Self, u32) -> Result<T, HardwareKeyError>,
    ) -> Result<T, HardwareKeyError> {
        let (key, _) =
            self.with_storage_key(|tpm, parent| tpm.call(CC_LOAD, parent, true, blob, true))?;
        let result = f(self, key);
        self.flush(key);
        result
    }
}

fn response_error(code: u32, rc: u32) -> HardwareKeyError {
    // Format-one codes carry the failing argument in the upper bits.
    let base = if rc & 0x80 != 0 { rc & 0xBF } else { rc };
    match base {
        0x8E | 0xA2 => HardwareKeyError::Unavailable(format!(
            "the TPM owner hierarchy needs a password (command 0x{code:X}, response 0x{rc:X})"
        )),
        0x921 => HardwareKeyError::Unavailable("the TPM is in dictionary-attack lockout".into()),
        0x9F if code == CC_LOAD => {
            crypto("the stored key belongs to another TPM, or this one has been cleared")
        }
        _ => crypto(format!("TPM command 0x{code:X} failed (response 0x{rc:X})")),
    }
}

// ---- key blobs on disk: TPM2B_PRIVATE followed by TPM2B_PUBLIC, exactly the parameters of TPM2_Load

fn key_dir() -> Result<PathBuf, HardwareKeyError> {
    let var = |name: &str| {
        std::env::var_os(name)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    };
    var("HEIP_TPM2_KEY_DIR")
        .or_else(|| var("XDG_DATA_HOME").map(|d| d.join("heip/tpm2")))
        .or_else(|| var("HOME").map(|d| d.join(".local/share/heip/tpm2")))
        .ok_or_else(|| {
            HardwareKeyError::Unavailable("no home directory to keep TPM key blobs in".into())
        })
}

fn key_path(key_name: &str) -> Result<PathBuf, HardwareKeyError> {
    Ok(key_dir()?.join(format!("{key_name}.tpm2key")))
}

fn read_blob(key_name: &str) -> Result<Vec<u8>, HardwareKeyError> {
    fs::read(key_path(key_name)?).map_err(|e| match e.kind() {
        ErrorKind::NotFound => HardwareKeyError::NotFound(key_name.to_string()),
        _ => HardwareKeyError::Unavailable(format!("cannot read TPM key blob: {e}")),
    })
}

/// Stores a new blob unless another process created the key first, and returns
/// whichever one is on disk, so that both processes wrap with the same key.
fn store_blob(key_name: &str, blob: &[u8]) -> Result<Vec<u8>, HardwareKeyError> {
    let io = |e: std::io::Error| {
        HardwareKeyError::Unavailable(format!("cannot store TPM key blob: {e}"))
    };
    let path = key_path(key_name)?;
    let dir = key_dir()?;
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&dir)
        .map_err(io)?;
    let tmp = dir.join(format!(
        ".{key_name}.{}.{:08x}",
        std::process::id(),
        rand::random::<u32>()
    ));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(io)?;
    let linked = file
        .write_all(blob)
        .and_then(|()| file.sync_all())
        .and_then(|()| fs::hard_link(&tmp, &path));
    let _ = fs::remove_file(&tmp);
    match linked {
        Err(e) if e.kind() != ErrorKind::AlreadyExists => Err(io(e)),
        _ => read_blob(key_name),
    }
}

pub fn wrap_dek(key_name: &str, dek: &[u8; DEK_LEN]) -> Result<Vec<u8>, HardwareKeyError> {
    let mut tpm = Tpm::open()?;
    let blob = match read_blob(key_name) {
        Err(HardwareKeyError::NotFound(_)) => {
            let created = tpm.with_storage_key(|tpm, parent| {
                tpm.call(
                    CC_CREATE,
                    parent,
                    true,
                    &create_params(&wrapping_key_template()),
                    false,
                )
            })?;
            let mut r = Reader(&created.1);
            let (private, public) = (r.sized()?, r.sized()?);
            let mut blob = Vec::new();
            put_sized(&mut blob, private);
            put_sized(&mut blob, public);
            store_blob(key_name, &blob)?
        }
        other => other?,
    };
    tpm.with_key(&blob, |tpm, key| {
        let (_, out) = tpm.call(
            CC_RSA_ENCRYPT,
            key,
            false,
            &Zeroizing::new(oaep_params(dek)),
            false,
        )?;
        Ok(Reader(&out).sized()?.to_vec())
    })
}

pub fn unwrap_dek(key_name: &str, wrapped: &[u8]) -> Result<Zeroizing<Vec<u8>>, HardwareKeyError> {
    let blob = read_blob(key_name)?;
    if wrapped.len() > 256 {
        return Err(HardwareKeyError::InvalidInput(
            "wrapped DEK is too long for an RSA-2048 key".into(),
        ));
    }
    Tpm::open()?.with_key(&blob, |tpm, key| {
        let (_, out) = tpm.call(CC_RSA_DECRYPT, key, true, &oaep_params(wrapped), false)?;
        Ok(Zeroizing::new(Reader(&out).sized()?.to_vec()))
    })
}

pub fn delete_key(key_name: &str) -> Result<(), HardwareKeyError> {
    fs::remove_file(key_path(key_name)?).map_err(|e| match e.kind() {
        ErrorKind::NotFound => HardwareKeyError::NotFound(key_name.to_string()),
        _ => HardwareKeyError::Unavailable(format!("cannot delete TPM key blob: {e}")),
    })
}
