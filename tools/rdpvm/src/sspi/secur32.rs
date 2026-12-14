//! Hand-written declarations for `secur32.dll` and the owners that call them. This is the only file of the crate that
//! holds `unsafe`. Signatures and layouts are from Microsoft Learn, numeric values from `sspi.h` and `winerror.h` of
//! Windows SDK 10.0.26100.0 (`docs/notes/rdpvm-sspi.md`).
//!
//! Handles never leave their owner and are released by `Drop`. Buffers allocated by a security package are copied and
//! released with `FreeContextBuffer`. Nothing here prints or formats a token, a key or a message.

#![allow(unsafe_code)]

use core::ffi::c_void;
use core::ptr;

/// `SECURITY_STATUS`, a `LONG`.
pub(super) type SecurityStatus = i32;

pub(super) const SEC_E_OK: SecurityStatus = 0;
pub(super) const SEC_I_CONTINUE_NEEDED: SecurityStatus = 0x0009_0312;
pub(super) const SEC_I_COMPLETE_NEEDED: SecurityStatus = 0x0009_0313;
pub(super) const SEC_I_COMPLETE_AND_CONTINUE: SecurityStatus = 0x0009_0314;

const SECPKG_CRED_INBOUND: u32 = 0x1;
const SECPKG_CRED_OUTBOUND: u32 = 0x2;
const SECURITY_NATIVE_DREP: u32 = 0x10;

const SECBUFFER_VERSION: u32 = 0;
const SECBUFFER_DATA: u32 = 1;
const SECBUFFER_TOKEN: u32 = 2;
const SECBUFFER_PADDING: u32 = 9;
const SECBUFFER_STREAM: u32 = 10;

const SECPKG_ATTR_SIZES: u32 = 0;
const SECPKG_ATTR_NEGOTIATION_INFO: u32 = 12;

/// `ISC_REQ_ALLOCATE_MEMORY`, and `ASC_REQ_ALLOCATE_MEMORY`, which has the same value.
const ALLOCATE_MEMORY: u32 = 0x100;

/// `SecHandle` (`CredHandle`, `CtxtHandle`).
#[repr(C)]
#[derive(Clone, Copy)]
struct SecHandle {
    lower: usize,
    upper: usize,
}

impl SecHandle {
    /// The value `SecInvalidateHandle` writes.
    const INVALID: Self = Self {
        lower: usize::MAX,
        upper: usize::MAX,
    };
}

/// `SecBuffer`.
#[repr(C)]
struct SecBuffer {
    len: u32,
    kind: u32,
    data: *mut c_void,
}

impl SecBuffer {
    /// A buffer over `bytes`. The caller keeps `bytes` alive and unaliased until the last call that reads the buffer.
    fn over(kind: u32, bytes: &mut [u8]) -> Result<Self, Failure> {
        Ok(Self {
            len: length(bytes.len())?,
            kind,
            data: bytes.as_mut_ptr().cast(),
        })
    }

    fn empty(kind: u32) -> Self {
        Self {
            len: 0,
            kind,
            data: ptr::null_mut(),
        }
    }
}

/// `SecBufferDesc`.
#[repr(C)]
struct SecBufferDesc {
    version: u32,
    count: u32,
    buffers: *mut SecBuffer,
}

impl SecBufferDesc {
    /// A descriptor over `buffers`, which the caller keeps alive and unaliased across the call.
    fn over<const N: usize>(buffers: &mut [SecBuffer; N]) -> Self {
        const { assert!(N <= 4) };
        #[allow(clippy::cast_possible_truncation)]
        let count = N as u32;
        Self {
            version: SECBUFFER_VERSION,
            count,
            buffers: buffers.as_mut_ptr(),
        }
    }
}

/// `SecPkgContext_Sizes`.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(super) struct RawSizes {
    pub(super) max_token: u32,
    pub(super) max_signature: u32,
    pub(super) block_size: u32,
    pub(super) security_trailer: u32,
}

/// `SecPkgInfoW`.
#[repr(C)]
struct SecPkgInfoW {
    capabilities: u32,
    version: u16,
    rpc_id: u16,
    max_token: u32,
    name: *const u16,
    comment: *const u16,
}

/// `SecPkgContext_NegotiationInfoW`.
#[repr(C)]
struct NegotiationInfoW {
    package_info: *mut SecPkgInfoW,
    negotiation_state: u32,
}

#[link(name = "secur32")]
unsafe extern "system" {
    fn AcquireCredentialsHandleW(
        principal: *const u16,
        package: *const u16,
        credential_use: u32,
        logon_id: *const c_void,
        auth_data: *const c_void,
        get_key_fn: *const c_void,
        get_key_argument: *const c_void,
        credential: *mut SecHandle,
        expiry: *mut i64,
    ) -> SecurityStatus;

    fn FreeCredentialsHandle(credential: *mut SecHandle) -> SecurityStatus;

    fn InitializeSecurityContextW(
        credential: *mut SecHandle,
        context: *mut SecHandle,
        target_name: *const u16,
        context_req: u32,
        reserved1: u32,
        target_data_rep: u32,
        input: *mut SecBufferDesc,
        reserved2: u32,
        new_context: *mut SecHandle,
        output: *mut SecBufferDesc,
        context_attr: *mut u32,
        expiry: *mut i64,
    ) -> SecurityStatus;

    fn AcceptSecurityContext(
        credential: *mut SecHandle,
        context: *mut SecHandle,
        input: *mut SecBufferDesc,
        context_req: u32,
        target_data_rep: u32,
        new_context: *mut SecHandle,
        output: *mut SecBufferDesc,
        context_attr: *mut u32,
        expiry: *mut i64,
    ) -> SecurityStatus;

    fn CompleteAuthToken(context: *mut SecHandle, token: *mut SecBufferDesc) -> SecurityStatus;
    fn DeleteSecurityContext(context: *mut SecHandle) -> SecurityStatus;
    fn FreeContextBuffer(buffer: *mut c_void) -> SecurityStatus;
    fn QueryContextAttributesW(
        context: *mut SecHandle,
        attribute: u32,
        buffer: *mut c_void,
    ) -> SecurityStatus;
    fn EncryptMessage(
        context: *mut SecHandle,
        qop: u32,
        message: *mut SecBufferDesc,
        sequence: u32,
    ) -> SecurityStatus;
    fn DecryptMessage(
        context: *mut SecHandle,
        message: *mut SecBufferDesc,
        sequence: u32,
        qop: *mut u32,
    ) -> SecurityStatus;
    fn MakeSignature(
        context: *mut SecHandle,
        qop: u32,
        message: *mut SecBufferDesc,
        sequence: u32,
    ) -> SecurityStatus;
    fn VerifySignature(
        context: *mut SecHandle,
        message: *mut SecBufferDesc,
        sequence: u32,
        qop: *mut u32,
    ) -> SecurityStatus;
}

/// Why a call here failed.
pub(super) enum Failure {
    /// The function and the status it returned.
    Call(&'static str, SecurityStatus),
    /// A length does not fit a `SecBuffer`, or a returned buffer is not where it must be.
    Buffer,
    /// The context handle does not exist: nothing was established, or an exchange failed.
    NoContext,
}

fn check(function: &'static str, status: SecurityStatus) -> Result<(), Failure> {
    if status == SEC_E_OK {
        Ok(())
    } else {
        Err(Failure::Call(function, status))
    }
}

fn length(len: usize) -> Result<u32, Failure> {
    u32::try_from(len).map_err(|_| Failure::Buffer)
}

/// `text` as a null-terminated UTF-16 string. The caller has refused an interior NUL.
pub(super) fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(Some(0)).collect()
}

/// An output token buffer that the security package allocates; freed on drop whatever the call returned.
struct Allocated([SecBuffer; 1]);

impl Allocated {
    fn new() -> Self {
        Self([SecBuffer::empty(SECBUFFER_TOKEN)])
    }

    fn to_vec(&self) -> Vec<u8> {
        let buffer = &self.0[0];
        if buffer.data.is_null() || buffer.len == 0 {
            return Vec::new();
        }
        // SAFETY: after a call with the ALLOCATE_MEMORY flag the package leaves `data` pointing at `len` initialised
        // bytes that stay valid until `FreeContextBuffer`, which only `drop` calls; the slice is copied at once.
        unsafe { core::slice::from_raw_parts(buffer.data.cast::<u8>(), buffer.len as usize) }
            .to_vec()
    }
}

impl Drop for Allocated {
    fn drop(&mut self) {
        let data = self.0[0].data;
        if !data.is_null() {
            // SAFETY: `data` was allocated by the security package for this buffer and is freed once, here.
            unsafe { FreeContextBuffer(data) };
        }
    }
}

/// An owned credential handle of the `Negotiate` package for the current user.
pub(super) struct Credential(SecHandle);

impl Credential {
    fn acquire(credential_use: u32) -> Result<Self, Failure> {
        let package = wide("Negotiate");
        let mut handle = SecHandle::INVALID;
        // SAFETY: `package` is a null-terminated UTF-16 string that outlives the call, `handle` is a writable
        // `CredHandle`, and every other pointer is documented as optional. A null principal and null authentication
        // data select the default credentials of the security context the thread runs under.
        let status = unsafe {
            AcquireCredentialsHandleW(
                ptr::null(),
                package.as_ptr(),
                credential_use,
                ptr::null(),
                ptr::null(),
                ptr::null(),
                ptr::null(),
                &raw mut handle,
                ptr::null_mut(),
            )
        };
        check("AcquireCredentialsHandleW", status)?;
        Ok(Self(handle))
    }

    /// Outbound (client) credentials.
    pub(super) fn outbound() -> Result<Self, Failure> {
        Self::acquire(SECPKG_CRED_OUTBOUND)
    }

    /// Inbound (server) credentials.
    pub(super) fn inbound() -> Result<Self, Failure> {
        Self::acquire(SECPKG_CRED_INBOUND)
    }
}

impl Drop for Credential {
    fn drop(&mut self) {
        // SAFETY: the handle came from a successful `AcquireCredentialsHandleW` and is freed once, here.
        unsafe { FreeCredentialsHandle(&raw mut self.0) };
    }
}

/// The result of one leg of the exchange. The token is secret material: it is not `Debug`.
pub(super) struct Leg {
    pub(super) status: SecurityStatus,
    pub(super) token: Vec<u8>,
}

/// A security context. It owns at most one `CtxtHandle`, which exists from the first successful leg.
pub(super) struct Context {
    handle: Option<SecHandle>,
    attributes: u32,
}

impl Context {
    pub(super) const fn new() -> Self {
        Self {
            handle: None,
            attributes: 0,
        }
    }

    /// The `ISC_RET_*` or `ASC_RET_*` flags of the last successful leg.
    pub(super) fn attributes(&self) -> u32 {
        self.attributes
    }

    fn handle(&mut self) -> Result<&mut SecHandle, Failure> {
        self.handle.as_mut().ok_or(Failure::NoContext)
    }

    /// Deletes the context, if there is one.
    pub(super) fn delete(&mut self) {
        self.attributes = 0;
        if let Some(mut handle) = self.handle.take() {
            // SAFETY: the handle came from a successful leg and, taken out of `self`, is deleted once.
            unsafe { DeleteSecurityContext(&raw mut handle) };
        }
    }

    /// One call of `InitializeSecurityContextW`. `target` is null-terminated UTF-16. `input` is the token of the peer
    /// and is `None` on the first leg only. A failed leg leaves the context deleted.
    pub(super) fn initialize(
        &mut self,
        credential: &mut Credential,
        target: &[u16],
        requirements: u32,
        input: Option<&[u8]>,
    ) -> Result<Leg, Failure> {
        if target.last() != Some(&0) {
            return Err(Failure::Buffer);
        }
        let mut received = input.map(<[u8]>::to_vec);
        let mut in_buffers = [match received.as_mut() {
            Some(bytes) => SecBuffer::over(SECBUFFER_TOKEN, bytes)?,
            None => SecBuffer::empty(SECBUFFER_TOKEN),
        }];
        let mut in_desc = SecBufferDesc::over(&mut in_buffers);
        let in_pointer = if input.is_some() {
            &raw mut in_desc
        } else {
            ptr::null_mut()
        };
        let mut out = Allocated::new();
        let mut out_desc = SecBufferDesc::over(&mut out.0);
        let mut attributes = 0;
        let mut handle = self.handle.unwrap_or(SecHandle::INVALID);
        let handle_pointer = &raw mut handle;
        let existing = if self.handle.is_some() {
            handle_pointer
        } else {
            ptr::null_mut()
        };
        // SAFETY: the credential handle is live (borrowed from its owner). `existing` is null on the first leg and the
        // live context handle afterwards; the documentation allows the new handle to be the same object. `target` is
        // null-terminated (checked above). The descriptors and the buffers they name (`in_buffers` over `received`,
        // `out`) are locals that outlive the call. The output buffer is empty and the flag asks the package to
        // allocate it.
        let status = unsafe {
            InitializeSecurityContextW(
                &raw mut credential.0,
                existing,
                target.as_ptr(),
                requirements | ALLOCATE_MEMORY,
                0,
                SECURITY_NATIVE_DREP,
                in_pointer,
                0,
                handle_pointer,
                &raw mut out_desc,
                &raw mut attributes,
                ptr::null_mut(),
            )
        };
        self.finish(
            "InitializeSecurityContextW",
            status,
            handle,
            attributes,
            &mut out,
        )
    }

    /// One call of `AcceptSecurityContext` with the token of the client. A failed leg leaves the context deleted.
    pub(super) fn accept(
        &mut self,
        credential: &mut Credential,
        requirements: u32,
        input: &[u8],
    ) -> Result<Leg, Failure> {
        let mut received = input.to_vec();
        let mut in_buffers = [SecBuffer::over(SECBUFFER_TOKEN, &mut received)?];
        let mut in_desc = SecBufferDesc::over(&mut in_buffers);
        let mut out = Allocated::new();
        let mut out_desc = SecBufferDesc::over(&mut out.0);
        let mut attributes = 0;
        let mut handle = self.handle.unwrap_or(SecHandle::INVALID);
        let handle_pointer = &raw mut handle;
        let existing = if self.handle.is_some() {
            handle_pointer
        } else {
            ptr::null_mut()
        };
        // SAFETY: the credential handle is live, `existing` is null on the first leg and the live context handle
        // afterwards, and the descriptors and the buffers they name (`in_buffers` over `received`, `out`) are locals
        // that outlive the call.
        let status = unsafe {
            AcceptSecurityContext(
                &raw mut credential.0,
                existing,
                &raw mut in_desc,
                requirements | ALLOCATE_MEMORY,
                SECURITY_NATIVE_DREP,
                handle_pointer,
                &raw mut out_desc,
                &raw mut attributes,
                ptr::null_mut(),
            )
        };
        self.finish(
            "AcceptSecurityContext",
            status,
            handle,
            attributes,
            &mut out,
        )
    }

    /// Takes over the handle of a successful leg, completes the token when asked to, and copies it out.
    fn finish(
        &mut self,
        function: &'static str,
        status: SecurityStatus,
        handle: SecHandle,
        attributes: u32,
        out: &mut Allocated,
    ) -> Result<Leg, Failure> {
        let complete = status == SEC_I_COMPLETE_NEEDED || status == SEC_I_COMPLETE_AND_CONTINUE;
        if !(complete || status == SEC_E_OK || status == SEC_I_CONTINUE_NEEDED) {
            self.delete();
            return Err(Failure::Call(function, status));
        }
        self.handle = Some(handle);
        self.attributes = attributes;
        if complete {
            let handle = self.handle()?;
            let mut desc = SecBufferDesc::over(&mut out.0);
            // SAFETY: the context handle is live, and `desc` describes the buffer of `out`, which is borrowed here.
            let completed = unsafe { CompleteAuthToken(handle, &raw mut desc) };
            if completed != SEC_E_OK {
                self.delete();
                return Err(Failure::Call("CompleteAuthToken", completed));
            }
        }
        let status = match status {
            SEC_I_COMPLETE_NEEDED => SEC_E_OK,
            SEC_I_COMPLETE_AND_CONTINUE => SEC_I_CONTINUE_NEEDED,
            other => other,
        };
        Ok(Leg {
            status,
            token: out.to_vec(),
        })
    }

    /// `QueryContextAttributesW(SECPKG_ATTR_SIZES)`.
    pub(super) fn sizes(&mut self) -> Result<RawSizes, Failure> {
        let handle = self.handle()?;
        let mut sizes = RawSizes::default();
        // SAFETY: the context handle is live and the buffer is a writable `SecPkgContext_Sizes`, the structure this
        // attribute fills.
        let status =
            unsafe { QueryContextAttributesW(handle, SECPKG_ATTR_SIZES, (&raw mut sizes).cast()) };
        check("QueryContextAttributesW", status)?;
        Ok(sizes)
    }

    /// `QueryContextAttributesW(SECPKG_ATTR_NEGOTIATION_INFO)`: the package name and the negotiation state.
    pub(super) fn negotiation_info(&mut self) -> Result<(String, u32), Failure> {
        let handle = self.handle()?;
        let mut info = NegotiationInfoW {
            package_info: ptr::null_mut(),
            negotiation_state: 0,
        };
        // SAFETY: the context handle is live and the buffer is a writable `SecPkgContext_NegotiationInfoW`.
        let status = unsafe {
            QueryContextAttributesW(handle, SECPKG_ATTR_NEGOTIATION_INFO, (&raw mut info).cast())
        };
        check("QueryContextAttributesW", status)?;
        if info.package_info.is_null() {
            return Err(Failure::Buffer);
        }
        // SAFETY: on success `package_info` points at a `SecPkgInfoW` the package allocated, freed only below.
        let name_pointer = unsafe { (*info.package_info).name };
        let mut name = Vec::new();
        if !name_pointer.is_null() {
            // The bound is defensive: package names are short.
            for index in 0..256 {
                // SAFETY: `name_pointer` is a null-terminated string and no earlier unit was the terminator.
                let unit = unsafe { *name_pointer.add(index) };
                if unit == 0 {
                    break;
                }
                name.push(unit);
            }
        }
        // SAFETY: the SSP allocated `package_info` for this query; it is freed once and not read again.
        unsafe { FreeContextBuffer(info.package_info.cast()) };
        Ok((String::from_utf16_lossy(&name), info.negotiation_state))
    }

    /// `EncryptMessage` with token, data and padding buffers; returns them concatenated in that order.
    pub(super) fn encrypt(&mut self, sequence: u32, plaintext: &[u8]) -> Result<Vec<u8>, Failure> {
        let sizes = self.sizes()?;
        let mut token = vec![0; sizes.security_trailer as usize];
        let mut data = plaintext.to_vec();
        let mut padding = vec![0; sizes.block_size as usize];
        let mut buffers = [
            SecBuffer::over(SECBUFFER_TOKEN, &mut token)?,
            SecBuffer::over(SECBUFFER_DATA, &mut data)?,
            SecBuffer::over(SECBUFFER_PADDING, &mut padding)?,
        ];
        let mut desc = SecBufferDesc::over(&mut buffers);
        let handle = self.handle()?;
        // SAFETY: the context handle is live; each buffer names a local vector of the stated length that outlives the
        // call and is not otherwise borrowed while the package writes it.
        let status = unsafe { EncryptMessage(handle, 0, &raw mut desc, sequence) };
        check("EncryptMessage", status)?;
        // The package shortens a buffer to what it used; a longer length is refused by the `get`.
        let mut wrapped = Vec::new();
        for (buffer, bytes) in buffers.iter().zip([&token, &data, &padding]) {
            wrapped.extend_from_slice(bytes.get(..buffer.len as usize).ok_or(Failure::Buffer)?);
        }
        Ok(wrapped)
    }

    /// `DecryptMessage` with a stream buffer and an empty data buffer; returns the plaintext and the quality of
    /// protection.
    pub(super) fn decrypt(
        &mut self,
        sequence: u32,
        wrapped: &[u8],
    ) -> Result<(Vec<u8>, u32), Failure> {
        let mut stream = wrapped.to_vec();
        let mut buffers = [
            SecBuffer::over(SECBUFFER_STREAM, &mut stream)?,
            SecBuffer::empty(SECBUFFER_DATA),
        ];
        let mut desc = SecBufferDesc::over(&mut buffers);
        let mut qop = 0;
        let handle = self.handle()?;
        // SAFETY: the context handle is live; the stream buffer names `stream`, which outlives the call and the read
        // of the data buffer below, and `qop` is writable.
        let status = unsafe { DecryptMessage(handle, &raw mut desc, sequence, &raw mut qop) };
        check("DecryptMessage", status)?;
        let data = &buffers[1];
        if data.len == 0 {
            return Ok((Vec::new(), qop));
        }
        // The data buffer comes back pointing into the stream buffer. Its address is checked, not trusted, and the
        // bytes are copied from `stream` by offset.
        let start = (data.data as usize)
            .checked_sub(stream.as_ptr() as usize)
            .ok_or(Failure::Buffer)?;
        let end = start
            .checked_add(data.len as usize)
            .ok_or(Failure::Buffer)?;
        Ok((stream.get(start..end).ok_or(Failure::Buffer)?.to_vec(), qop))
    }

    /// `MakeSignature` over one data buffer; returns the signature.
    pub(super) fn make_signature(
        &mut self,
        sequence: u32,
        message: &[u8],
    ) -> Result<Vec<u8>, Failure> {
        let sizes = self.sizes()?;
        let mut data = message.to_vec();
        let mut signature = vec![0; sizes.max_signature as usize];
        let mut buffers = [
            SecBuffer::over(SECBUFFER_DATA, &mut data)?,
            SecBuffer::over(SECBUFFER_TOKEN, &mut signature)?,
        ];
        let mut desc = SecBufferDesc::over(&mut buffers);
        let handle = self.handle()?;
        // SAFETY: the context handle is live; both buffers name local vectors that outlive the call.
        let status = unsafe { MakeSignature(handle, 0, &raw mut desc, sequence) };
        check("MakeSignature", status)?;
        let used = buffers[1].len as usize;
        if used > signature.len() {
            return Err(Failure::Buffer);
        }
        signature.truncate(used);
        Ok(signature)
    }

    /// `VerifySignature`; returns the quality of protection.
    pub(super) fn verify_signature(
        &mut self,
        sequence: u32,
        message: &[u8],
        signature: &[u8],
    ) -> Result<u32, Failure> {
        let mut data = message.to_vec();
        let mut token = signature.to_vec();
        let mut buffers = [
            SecBuffer::over(SECBUFFER_DATA, &mut data)?,
            SecBuffer::over(SECBUFFER_TOKEN, &mut token)?,
        ];
        let mut desc = SecBufferDesc::over(&mut buffers);
        let mut qop = 0;
        let handle = self.handle()?;
        // SAFETY: the context handle is live; both buffers name local vectors that outlive the call and `qop` is
        // writable.
        let status = unsafe { VerifySignature(handle, &raw mut desc, sequence, &raw mut qop) };
        check("VerifySignature", status)?;
        Ok(qop)
    }
}

impl Drop for Context {
    fn drop(&mut self) {
        self.delete();
    }
}
