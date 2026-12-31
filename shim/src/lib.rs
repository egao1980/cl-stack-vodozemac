//! A small C ABI over vodozemac, made for the Lisp binding in `../src/raw.lisp`.
//!
//! Rules of every function here:
//!
//! * It returns a status, `OK` (0) or one of the codes below. Results go through
//!   out-pointers, which are written only as described.
//! * An object is an opaque pointer made by `*_new`, `*_unpickle` and the like and
//!   released once, by the `*_free` of its type. Each holds a mutex: calls on one
//!   object from several threads are serialised, but freeing an object that is
//!   still in use is the caller's error.
//! * Variable-length output goes into memory of the caller: `(out, cap, out_len)`.
//!   `out_len` always gets the size needed. With `BUFFER_TOO_SMALL` nothing was
//!   written and no object changed state. For the functions that do change one
//!   (encrypt, decrypt, new sessions) the size asked for is an upper bound, so
//!   that it is known before anything happens.
//! * Text (keys, messages, pickles) is unpadded base64, neither terminated nor
//!   expected to be.
//! * No panic leaves: it becomes `INTERNAL`, and the object it happened in answers
//!   `INTERNAL` from then on.
//! * Statuses are all that is said about a failure: no text, so no key material. The
//!   message of a panic is not written to stderr either.

use std::cell::Cell;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Mutex, Once};

use vodozemac::{
    Curve25519PublicKey, Curve25519SecretKey, DecodeError, Ed25519PublicKey, Ed25519SecretKey,
    Ed25519Signature, KeyError, KeyId, LibolmPickleError, PickleError, SignatureError,
    hazmat::Cipher,
    megolm::{
        self, ExportedSessionKey, GroupSession, GroupSessionPickle, InboundGroupSession,
        InboundGroupSessionPickle, MegolmMessage, SessionKey, SessionKeyDecodeError,
        SessionOrdering,
    },
    olm::{
        self, Account, AccountPickle, OlmMessage, PreKeyMessage, Session, SessionCreationError,
        SessionPickle,
    },
    sas::{EstablishedSas, Mac, Sas},
};
use zeroize::Zeroizing;

/// Raised by one whenever a signature, a status or a meaning below changes.
const ABI_VERSION: u32 = 2;

pub const OK: i32 = 0;
/// A null pointer, a length that cannot be, a count out of range.
pub const ARGUMENT: i32 = 1;
pub const BUFFER_TOO_SMALL: i32 = 2;
/// A panic, now or earlier in the same object.
pub const INTERNAL: i32 = 3;
/// A key that is not base64, has the wrong length or is not a valid point.
pub const KEY_FORMAT: i32 = 4;
/// A key exchange with a key that contributes nothing (a small-order point).
pub const NON_CONTRIBUTORY_KEY: i32 = 5;
/// A message, MAC or signature that cannot be parsed.
pub const MESSAGE_FORMAT: i32 = 6;
/// A message of another protocol version.
pub const MESSAGE_VERSION: i32 = 7;
/// A signature that does not verify.
pub const SIGNATURE: i32 = 8;
/// The MAC does not match: another session's message, or a changed one.
pub const MAC: i32 = 9;
/// The MAC matched but the padding is wrong.
pub const PADDING: i32 = 10;
/// The key of this message was used already, or was dropped.
pub const MISSING_MESSAGE_KEY: i32 = 11;
/// The message is too far ahead of the last one.
pub const MESSAGE_GAP: i32 = 12;
/// A message older than what the inbound group session can decrypt or export.
pub const UNKNOWN_MESSAGE_INDEX: i32 = 13;
/// The one-time key of a pre-key message is not one of the account's.
pub const MISSING_ONE_TIME_KEY: i32 = 14;
/// The identity key of a pre-key message is not the one given.
pub const MISMATCHED_IDENTITY_KEY: i32 = 15;
/// A megolm session key that cannot be parsed.
pub const SESSION_KEY_FORMAT: i32 = 16;
/// The pickle does not decrypt: the wrong key, or a changed pickle.
pub const PICKLE_KEY: i32 = 17;
/// The pickle is not base64, or what is in it is not such an object.
pub const PICKLE_FORMAT: i32 = 18;
/// A libolm pickle of a version that is not supported.
pub const PICKLE_VERSION: i32 = 19;
/// Two inbound group sessions that are not of one group session.
pub const UNCONNECTED: i32 = 20;
/// The SAS object has been through its key exchange already.
pub const SAS_USED: i32 = 21;

type Status = i32;
type Fallible<T> = Result<T, Status>;

// --- errors to statuses

fn key_error(error: KeyError) -> Status {
    match error {
        KeyError::NonContributoryKey => NON_CONTRIBUTORY_KEY,
        _ => KEY_FORMAT,
    }
}

fn signature_error(error: SignatureError) -> Status {
    match error {
        SignatureError::Base64(_) => MESSAGE_FORMAT,
        SignatureError::Signature(_) => SIGNATURE,
    }
}

fn decode_error(error: DecodeError) -> Status {
    match error {
        DecodeError::InvalidVersion(..) => MESSAGE_VERSION,
        _ => MESSAGE_FORMAT,
    }
}

fn olm_decryption_error(error: olm::DecryptionError) -> Status {
    use olm::DecryptionError::*;
    match error {
        InvalidMAC(_) | InvalidMACLength(..) => MAC,
        InvalidPadding(_) => PADDING,
        NonContributoryKey => NON_CONTRIBUTORY_KEY,
        MissingMessageKey(_) => MISSING_MESSAGE_KEY,
        TooBigMessageGap(..) => MESSAGE_GAP,
    }
}

fn session_creation_error(error: SessionCreationError) -> Status {
    use SessionCreationError::*;
    match error {
        MissingOneTimeKey(_) => MISSING_ONE_TIME_KEY,
        MismatchedIdentityKey(..) => MISMATCHED_IDENTITY_KEY,
        MismatchedSessionConfig { .. } => MESSAGE_VERSION,
        Decryption(error) => olm_decryption_error(error),
        NonContributoryKey => NON_CONTRIBUTORY_KEY,
    }
}

fn megolm_decryption_error(error: megolm::DecryptionError) -> Status {
    use megolm::DecryptionError::*;
    match error {
        Signature(_) => SIGNATURE,
        InvalidMAC(_) | InvalidMACLength(..) => MAC,
        InvalidPadding(_) => PADDING,
        UnknownMessageIndex(..) => UNKNOWN_MESSAGE_INDEX,
    }
}

fn session_key_error(error: SessionKeyDecodeError) -> Status {
    match error {
        SessionKeyDecodeError::Signature(_) => SIGNATURE,
        _ => SESSION_KEY_FORMAT,
    }
}

fn pickle_error(error: PickleError) -> Status {
    match error {
        PickleError::Decryption(_) => PICKLE_KEY,
        _ => PICKLE_FORMAT,
    }
}

fn libolm_pickle_error(error: LibolmPickleError) -> Status {
    match error {
        LibolmPickleError::Decryption(_) => PICKLE_KEY,
        LibolmPickleError::Version(..) | LibolmPickleError::MissingVersion => PICKLE_VERSION,
        _ => PICKLE_FORMAT,
    }
}

// --- the boundary

thread_local! {
    /// True while this thread runs the body of a `guard`.
    static GUARDED: Cell<bool> = const { Cell::new(false) };
}

/// Rust's hook writes the message of a panic, which may quote data, to stderr. In a
/// guarded body nothing does; elsewhere, in tests, the hook that was there goes on.
fn silence_panics() {
    static HOOK: Once = Once::new();
    HOOK.call_once(|| {
        let hook = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            if !GUARDED.get() {
                hook(info);
            }
        }));
    });
}

/// Runs `body`; its error, or a panic, becomes the status.
fn guard(body: impl FnOnce() -> Fallible<()>) -> Status {
    silence_panics();
    let outer = GUARDED.replace(true);
    let result = catch_unwind(AssertUnwindSafe(body));
    GUARDED.set(outer);
    match result {
        Ok(Ok(())) => OK,
        Ok(Err(status)) => status,
        Err(payload) => {
            // Dropping a payload can panic in its turn.
            std::mem::forget(payload);
            INTERNAL
        }
    }
}

pub struct Handle<T>(Mutex<T>);

/// Runs `body` on the object at `handle`.
///
/// # Safety
/// `handle` is null or a live pointer made by `give` for the same `T`.
unsafe fn with<T, R>(
    handle: *const Handle<T>,
    body: impl FnOnce(&mut T) -> Fallible<R>,
) -> Fallible<R> {
    let handle = unsafe { handle.as_ref() }.ok_or(ARGUMENT)?;
    // Poisoned: a panic left the object half changed.
    let mut object = handle.0.lock().map_err(|_| INTERNAL)?;
    body(&mut object)
}

/// Checked before an object is made or another one changed for it.
fn check_slot<T>(out: *mut *mut Handle<T>) -> Fallible<()> {
    if out.is_null() { Err(ARGUMENT) } else { Ok(()) }
}

/// # Safety
/// `out` is null or valid for a write.
unsafe fn give<T>(out: *mut *mut Handle<T>, object: T) -> Fallible<()> {
    check_slot(out)?;
    unsafe { out.write(Box::into_raw(Box::new(Handle(Mutex::new(object))))) };
    Ok(())
}

/// # Safety
/// `handle` is null or a live pointer made by `give`; it is dead afterwards.
unsafe fn release<T>(handle: *mut Handle<T>) {
    if !handle.is_null() {
        guard(|| {
            drop(unsafe { Box::from_raw(handle) });
            Ok(())
        });
    }
}

/// # Safety
/// `pointer` is valid for reads of `length` bytes, or `length` is 0.
unsafe fn input<'a>(pointer: *const u8, length: usize) -> Fallible<&'a [u8]> {
    if length == 0 {
        Ok(&[])
    } else if pointer.is_null() || length > isize::MAX as usize {
        Err(ARGUMENT)
    } else {
        Ok(unsafe { std::slice::from_raw_parts(pointer, length) })
    }
}

/// Text input; `status` is the answer when it is not UTF-8.
///
/// # Safety
/// As for `input`.
unsafe fn text<'a>(pointer: *const u8, length: usize, status: Status) -> Fallible<&'a str> {
    std::str::from_utf8(unsafe { input(pointer, length) }?).map_err(|_| status)
}

/// # Safety
/// As for `input`.
unsafe fn curve_key(pointer: *const u8, length: usize) -> Fallible<Curve25519PublicKey> {
    let text = unsafe { text(pointer, length, KEY_FORMAT) }?;
    Curve25519PublicKey::from_base64(text).map_err(key_error)
}

/// A 32-byte secret.
///
/// # Safety
/// As for `input`.
unsafe fn secret(pointer: *const u8, length: usize) -> Fallible<Zeroizing<[u8; 32]>> {
    let bytes = unsafe { input(pointer, length) }?;
    let mut key = Zeroizing::new([0u8; 32]);
    if bytes.len() != key.len() {
        return Err(ARGUMENT);
    }
    key.copy_from_slice(bytes);
    Ok(key)
}

/// The caller's output buffer.
struct Out {
    pointer: *mut u8,
    capacity: usize,
    length: *mut usize,
}

impl Out {
    /// Says how much is needed, and fails when there is less.
    fn reserve(&self, needed: usize) -> Fallible<()> {
        if self.length.is_null() {
            return Err(ARGUMENT);
        }
        // SAFETY: not null, and the caller promises it is valid.
        unsafe { self.length.write(needed) };
        if self.capacity < needed {
            Err(BUFFER_TOO_SMALL)
        } else if self.pointer.is_null() && needed > 0 {
            Err(ARGUMENT)
        } else {
            Ok(())
        }
    }

    fn write(&self, bytes: &[u8]) -> Fallible<()> {
        self.reserve(bytes.len())?;
        if !bytes.is_empty() {
            // SAFETY: `reserve` checked the capacity; `bytes` is memory of our own.
            unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), self.pointer, bytes.len()) };
        }
        Ok(())
    }
}

/// Length of a base64 key of 32 bytes.
const KEY_TEXT: usize = 43;

/// An upper bound of the base64 text of a message with `plaintext` bytes in it.
/// The largest, an Olm pre-key message, has 15 bytes of padding at most, three
/// keys, a ratchet key, a MAC, and tags and lengths: under 300 bytes.
fn message_bound(plaintext: usize) -> Fallible<usize> {
    plaintext.checked_add(300).and_then(|raw| raw.checked_mul(4)).map(|n| n / 3 + 4).ok_or(ARGUMENT)
}

/// `(key id, key)` pairs as records of 11 and 43 characters, oldest first.
fn key_records(keys: impl IntoIterator<Item = (KeyId, Curve25519PublicKey)>) -> String {
    let mut keys: Vec<_> = keys.into_iter().collect();
    keys.sort_by_key(|(id, _)| *id);
    keys.iter().map(|(id, key)| id.to_base64() + &key.to_base64()).collect()
}

macro_rules! free {
    ($name:ident, $type:ty) => {
        /// Null is allowed.
        ///
        /// # Safety
        /// The pointer is live, not in use, and dead afterwards.
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn $name(handle: *mut Handle<$type>) {
            unsafe { release(handle) }
        }
    };
}

/// A function that writes bytes made from one object, without changing it.
macro_rules! getter {
    ($name:ident, $type:ty, |$object:ident| $bytes:expr) => {
        /// # Safety
        /// See the rules at the top.
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn $name(
            handle: *const Handle<$type>,
            out: *mut u8,
            cap: usize,
            out_len: *mut usize,
        ) -> i32 {
            let out = Out { pointer: out, capacity: cap, length: out_len };
            guard(|| unsafe { with(handle, |$object| out.write($bytes.as_ref())) })
        }
    };
}

/// A function that writes one number read from an object.
macro_rules! number {
    ($name:ident, $type:ty, $number:ty, |$object:ident| $value:expr) => {
        /// # Safety
        /// See the rules at the top.
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn $name(handle: *const Handle<$type>, out: *mut $number) -> i32 {
            guard(|| {
                if out.is_null() {
                    return Err(ARGUMENT);
                }
                let value: $number = unsafe { with(handle, |$object| Ok($value)) }?;
                unsafe { out.write(value) };
                Ok(())
            })
        }
    };
}

/// The pickling pair of a type, with vodozemac's own format.
macro_rules! pickling {
    ($pickle:ident, $unpickle:ident, $type:ty, $pickled:ty) => {
        /// Encrypts with a key of 32 bytes.
        ///
        /// # Safety
        /// See the rules at the top.
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn $pickle(
            handle: *const Handle<$type>,
            key: *const u8,
            key_len: usize,
            out: *mut u8,
            cap: usize,
            out_len: *mut usize,
        ) -> i32 {
            let out = Out { pointer: out, capacity: cap, length: out_len };
            guard(|| {
                let key = unsafe { secret(key, key_len) }?;
                unsafe {
                    with(handle, |object| out.write(object.pickle().encrypt(&key).as_bytes()))
                }
            })
        }

        /// # Safety
        /// See the rules at the top.
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn $unpickle(
            pickle: *const u8,
            pickle_len: usize,
            key: *const u8,
            key_len: usize,
            out: *mut *mut Handle<$type>,
        ) -> i32 {
            guard(|| {
                let key = unsafe { secret(key, key_len) }?;
                let pickle = unsafe { text(pickle, pickle_len, PICKLE_FORMAT) }?;
                let pickle = <$pickled>::from_encrypted(pickle, &key).map_err(pickle_error)?;
                unsafe { give(out, <$type>::from_pickle(pickle)) }
            })
        }
    };
}

/// The key of a libolm pickle: of any length, but an empty one protects nothing.
///
/// # Safety
/// As for `input`.
unsafe fn libolm_key<'a>(pointer: *const u8, length: usize) -> Fallible<&'a [u8]> {
    if length == 0 { Err(ARGUMENT) } else { unsafe { input(pointer, length) } }
}

/// The layouts of libolm pickles, versions included: for a decrypted pickle, the
/// size it must have by the counts in it, or none when a count is out of it.
///
/// A libolm pickle says its version and not its kind, and vodozemac ignores what
/// is left over at the end. An Olm session read as a group session then gives a
/// working one, with a session key made of the secrets of the Olm session. No
/// size below is one of another kind with the same version.
mod libolm_size {
    /// A version, two key pairs (Ed25519 with an expanded secret), one-time keys
    /// (id, published, pair), at most two fallback keys, the next key id.
    pub fn account(pickle: &[u8]) -> Option<usize> {
        let fallback_count = 164 + counted(pickle, 164, 69)?;
        let fallback_keys = usize::from(*pickle.get(fallback_count)?);
        (fallback_keys <= 2).then_some(fallback_count + 1 + fallback_keys * 69 + 4)
    }

    /// A version, a flag, three public keys, the root key; sender chains,
    /// receiver chains, skipped message keys.
    pub fn session(pickle: &[u8]) -> Option<usize> {
        let receivers = 133 + counted(pickle, 133, 100)?;
        let skipped = receivers + counted(pickle, receivers, 68)?;
        Some(skipped + counted(pickle, skipped, 68)?)
    }

    /// A version, a ratchet with its index, a key pair.
    pub fn group_session(_: &[u8]) -> Option<usize> {
        Some(4 + 132 + 96)
    }

    /// A version, two ratchets with their indexes, a public key, a flag.
    pub fn inbound_group_session(_: &[u8]) -> Option<usize> {
        Some(4 + 2 * 132 + 32 + 1)
    }

    /// The size of the array at `start`: a count, and as many items of `item` bytes.
    fn counted(pickle: &[u8], start: usize, item: usize) -> Option<usize> {
        let count = pickle.get(start..start + 4)?.try_into().ok()?;
        usize::try_from(u32::from_be_bytes(count)).ok()?.checked_mul(item)?.checked_add(4)
    }
}

/// Reads a libolm pickle, which must have the size that `$size` says.
macro_rules! libolm_unpickle {
    ($name:ident, $type:ty, $size:path) => {
        /// # Safety
        /// See the rules at the top.
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn $name(
            pickle: *const u8,
            pickle_len: usize,
            key: *const u8,
            key_len: usize,
            out: *mut *mut Handle<$type>,
        ) -> i32 {
            guard(|| {
                let key = unsafe { libolm_key(key, key_len) }?;
                let pickle = unsafe { text(pickle, pickle_len, PICKLE_FORMAT) }?;
                // This finds the wrong key and the wrong version.
                let object =
                    <$type>::from_libolm_pickle(pickle, key).map_err(libolm_pickle_error)?;
                let bytes = vodozemac::base64_decode(pickle).map_err(|_| PICKLE_FORMAT)?;
                let bytes = Zeroizing::new(
                    Cipher::new_pickle(key).decrypt_pickle(&bytes).map_err(|_| PICKLE_KEY)?,
                );
                if $size(&bytes) != Some(bytes.len()) {
                    return Err(PICKLE_FORMAT);
                }
                unsafe { give(out, object) }
            })
        }
    };
}

// --- the library

#[unsafe(no_mangle)]
pub extern "C" fn vz_abi_version() -> u32 {
    ABI_VERSION
}

/// vodozemac's version, such as `0.12.0`.
///
/// # Safety
/// See the rules at the top.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vz_version(out: *mut u8, cap: usize, out_len: *mut usize) -> i32 {
    let out = Out { pointer: out, capacity: cap, length: out_len };
    guard(|| out.write(vodozemac::VERSION.as_bytes()))
}

// --- keys. A secret is 32 bytes, a public key and a signature are base64.

/// 32 random bytes that are an Ed25519 secret.
///
/// # Safety
/// See the rules at the top.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vz_ed25519_generate(
    out: *mut u8,
    cap: usize,
    out_len: *mut usize,
) -> i32 {
    let out = Out { pointer: out, capacity: cap, length: out_len };
    guard(|| {
        out.reserve(32)?;
        out.write(Zeroizing::new(*Ed25519SecretKey::new().to_bytes()).as_ref())
    })
}

/// # Safety
/// See the rules at the top.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vz_ed25519_public_key(
    key: *const u8,
    key_len: usize,
    out: *mut u8,
    cap: usize,
    out_len: *mut usize,
) -> i32 {
    let out = Out { pointer: out, capacity: cap, length: out_len };
    guard(|| {
        let key = Ed25519SecretKey::from_slice(&*unsafe { secret(key, key_len) }?);
        out.write(key.public_key().to_base64().as_bytes())
    })
}

/// # Safety
/// See the rules at the top.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vz_ed25519_sign(
    key: *const u8,
    key_len: usize,
    message: *const u8,
    message_len: usize,
    out: *mut u8,
    cap: usize,
    out_len: *mut usize,
) -> i32 {
    let out = Out { pointer: out, capacity: cap, length: out_len };
    guard(|| {
        let key = Ed25519SecretKey::from_slice(&*unsafe { secret(key, key_len) }?);
        let message = unsafe { input(message, message_len) }?;
        out.write(key.sign(message).to_base64().as_bytes())
    })
}

/// `OK` when `signature` is the signature of `message` by the public key `key`.
///
/// # Safety
/// See the rules at the top.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vz_ed25519_verify(
    key: *const u8,
    key_len: usize,
    message: *const u8,
    message_len: usize,
    signature: *const u8,
    signature_len: usize,
) -> i32 {
    guard(|| {
        let key = Ed25519PublicKey::from_base64(unsafe { text(key, key_len, KEY_FORMAT) }?)
            .map_err(key_error)?;
        let message = unsafe { input(message, message_len) }?;
        // Any failure to parse it is a malformed signature, not a wrong one.
        let signature = Ed25519Signature::from_base64(unsafe {
            text(signature, signature_len, MESSAGE_FORMAT)
        }?)
        .map_err(|_| MESSAGE_FORMAT)?;
        key.verify(message, &signature).map_err(signature_error)
    })
}

/// 32 random bytes that are a Curve25519 secret.
///
/// # Safety
/// See the rules at the top.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vz_curve25519_generate(
    out: *mut u8,
    cap: usize,
    out_len: *mut usize,
) -> i32 {
    let out = Out { pointer: out, capacity: cap, length: out_len };
    guard(|| {
        out.reserve(32)?;
        out.write(Zeroizing::new(*Curve25519SecretKey::new().to_bytes()).as_ref())
    })
}

/// # Safety
/// See the rules at the top.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vz_curve25519_public_key(
    key: *const u8,
    key_len: usize,
    out: *mut u8,
    cap: usize,
    out_len: *mut usize,
) -> i32 {
    let out = Out { pointer: out, capacity: cap, length: out_len };
    guard(|| {
        let key = Curve25519SecretKey::from_slice(&*unsafe { secret(key, key_len) }?);
        out.write(Curve25519PublicKey::from(&key).to_base64().as_bytes())
    })
}

/// The shared secret of a secret and somebody's public key, 32 bytes.
///
/// # Safety
/// See the rules at the top.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vz_curve25519_diffie_hellman(
    key: *const u8,
    key_len: usize,
    their_key: *const u8,
    their_key_len: usize,
    out: *mut u8,
    cap: usize,
    out_len: *mut usize,
) -> i32 {
    let out = Out { pointer: out, capacity: cap, length: out_len };
    guard(|| {
        let key = Curve25519SecretKey::from_slice(&*unsafe { secret(key, key_len) }?);
        let their_key = unsafe { curve_key(their_key, their_key_len) }?;
        // None for a key that contributes nothing.
        let shared = key.diffie_hellman(&their_key).ok_or(NON_CONTRIBUTORY_KEY)?;
        out.write(shared.as_bytes())
    })
}

// --- Olm: the account

/// # Safety
/// See the rules at the top.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vz_account_new(out: *mut *mut Handle<Account>) -> i32 {
    guard(|| unsafe { give(out, Account::new()) })
}

free!(vz_account_free, Account);
getter!(vz_account_ed25519_key, Account, |account| account.ed25519_key().to_base64());
getter!(vz_account_curve25519_key, Account, |account| account.curve25519_key().to_base64());
// The keys not yet marked as published.
getter!(vz_account_one_time_keys, Account, |account| key_records(account.one_time_keys()));
getter!(vz_account_fallback_key, Account, |account| key_records(account.fallback_key()));
number!(vz_account_max_one_time_keys, Account, usize, |account| account
    .max_number_of_one_time_keys());
number!(vz_account_stored_one_time_keys, Account, usize, |account| account
    .stored_one_time_key_count());
// 1 when there was a previous fallback key to forget.
number!(vz_account_forget_fallback_key, Account, u32, |account| account.forget_fallback_key()
    as u32);

/// # Safety
/// See the rules at the top.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vz_account_sign(
    account: *const Handle<Account>,
    message: *const u8,
    message_len: usize,
    out: *mut u8,
    cap: usize,
    out_len: *mut usize,
) -> i32 {
    let out = Out { pointer: out, capacity: cap, length: out_len };
    guard(|| {
        let message = unsafe { input(message, message_len) }?;
        unsafe { with(account, |account| out.write(account.sign(message).to_base64().as_bytes())) }
    })
}

/// Makes `count` one-time keys, 5000 at most: an account stores no more. `dropped`
/// gets the number of old ones that had to go.
///
/// # Safety
/// See the rules at the top.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vz_account_generate_one_time_keys(
    account: *const Handle<Account>,
    count: usize,
    dropped: *mut usize,
) -> i32 {
    guard(|| {
        if count > 5000 || dropped.is_null() {
            return Err(ARGUMENT);
        }
        let result =
            unsafe { with(account, |account| Ok(account.generate_one_time_keys(count))) }?;
        unsafe { dropped.write(result.removed.len()) };
        Ok(())
    })
}

/// Writes the fallback key that had to go, or nothing.
///
/// # Safety
/// See the rules at the top.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vz_account_generate_fallback_key(
    account: *const Handle<Account>,
    out: *mut u8,
    cap: usize,
    out_len: *mut usize,
) -> i32 {
    let out = Out { pointer: out, capacity: cap, length: out_len };
    guard(|| {
        out.reserve(KEY_TEXT)?;
        let removed = unsafe { with(account, |account| Ok(account.generate_fallback_key())) }?;
        out.write(removed.map(|key| key.to_base64()).unwrap_or_default().as_bytes())
    })
}

/// # Safety
/// See the rules at the top.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vz_account_mark_keys_as_published(account: *const Handle<Account>) -> i32 {
    guard(|| unsafe {
        with(account, |account| {
            account.mark_keys_as_published();
            Ok(())
        })
    })
}

/// # Safety
/// See the rules at the top.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vz_account_outbound_session(
    account: *const Handle<Account>,
    identity_key: *const u8,
    identity_key_len: usize,
    one_time_key: *const u8,
    one_time_key_len: usize,
    out: *mut *mut Handle<Session>,
) -> i32 {
    guard(|| {
        let identity_key = unsafe { curve_key(identity_key, identity_key_len) }?;
        let one_time_key = unsafe { curve_key(one_time_key, one_time_key_len) }?;
        let session = unsafe {
            with(account, |account| {
                account
                    .create_outbound_session(
                        olm::SessionConfig::version_1(),
                        identity_key,
                        one_time_key,
                    )
                    .map_err(session_creation_error)
            })
        }?;
        unsafe { give(out, session) }
    })
}

/// A session from the pre-key message `message`, and the plaintext of it. The
/// account forgets the one-time key. The size asked for is the message's.
///
/// # Safety
/// See the rules at the top.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vz_account_inbound_session(
    account: *const Handle<Account>,
    identity_key: *const u8,
    identity_key_len: usize,
    message: *const u8,
    message_len: usize,
    session: *mut *mut Handle<Session>,
    out: *mut u8,
    cap: usize,
    out_len: *mut usize,
) -> i32 {
    let out = Out { pointer: out, capacity: cap, length: out_len };
    guard(|| {
        check_slot(session)?;
        out.reserve(message_len)?;
        let identity_key = unsafe { curve_key(identity_key, identity_key_len) }?;
        let message = unsafe { text(message, message_len, MESSAGE_FORMAT) }?;
        let message = PreKeyMessage::from_base64(message).map_err(decode_error)?;
        let result = unsafe {
            with(account, |account| {
                account
                    .create_inbound_session(
                        olm::SessionConfig::version_1(),
                        identity_key,
                        &message,
                    )
                    .map_err(session_creation_error)
            })
        }?;
        let plaintext = Zeroizing::new(result.plaintext);
        out.write(&plaintext)?;
        unsafe { give(session, result.session) }
    })
}

pickling!(vz_account_pickle, vz_account_unpickle, Account, AccountPickle);
libolm_unpickle!(vz_account_unpickle_libolm, Account, libolm_size::account);

/// The account as a libolm pickle; the key has any length but 0.
///
/// # Safety
/// See the rules at the top.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vz_account_pickle_libolm(
    account: *const Handle<Account>,
    key: *const u8,
    key_len: usize,
    out: *mut u8,
    cap: usize,
    out_len: *mut usize,
) -> i32 {
    let out = Out { pointer: out, capacity: cap, length: out_len };
    guard(|| {
        let key = unsafe { libolm_key(key, key_len) }?;
        unsafe {
            with(account, |account| {
                out.write(account.to_libolm_pickle(key).map_err(libolm_pickle_error)?.as_bytes())
            })
        }
    })
}

// --- Olm: the session

free!(vz_session_free, Session);
getter!(vz_session_id, Session, |session| session.session_id());
number!(vz_session_has_received_message, Session, u32, |session| session.has_received_message()
    as u32);
pickling!(vz_session_pickle, vz_session_unpickle, Session, SessionPickle);
libolm_unpickle!(vz_session_unpickle_libolm, Session, libolm_size::session);

/// `message_type` gets 0 for a pre-key message and 1 for a normal one, the
/// numbers of Matrix. The size asked for is a bound.
///
/// # Safety
/// See the rules at the top.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vz_session_encrypt(
    session: *const Handle<Session>,
    plaintext: *const u8,
    plaintext_len: usize,
    message_type: *mut u32,
    out: *mut u8,
    cap: usize,
    out_len: *mut usize,
) -> i32 {
    let out = Out { pointer: out, capacity: cap, length: out_len };
    guard(|| {
        if message_type.is_null() {
            return Err(ARGUMENT);
        }
        let plaintext = unsafe { input(plaintext, plaintext_len) }?;
        out.reserve(message_bound(plaintext_len)?)?;
        let message = unsafe {
            with(session, |session| session.encrypt(plaintext).map_err(|_| NON_CONTRIBUTORY_KEY))
        }?;
        let (number, bytes) = message.to_parts();
        out.write(vodozemac::base64_encode(bytes).as_bytes())?;
        unsafe { message_type.write(number as u32) };
        Ok(())
    })
}

/// The size asked for is the message's.
///
/// # Safety
/// See the rules at the top.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vz_session_decrypt(
    session: *const Handle<Session>,
    message_type: u32,
    message: *const u8,
    message_len: usize,
    out: *mut u8,
    cap: usize,
    out_len: *mut usize,
) -> i32 {
    let out = Out { pointer: out, capacity: cap, length: out_len };
    guard(|| {
        out.reserve(message_len)?;
        let bytes = vodozemac::base64_decode(unsafe { input(message, message_len) }?)
            .map_err(|_| MESSAGE_FORMAT)?;
        let message =
            OlmMessage::from_parts(message_type as usize, &bytes).map_err(decode_error)?;
        let plaintext = Zeroizing::new(unsafe {
            with(session, |session| session.decrypt(&message).map_err(olm_decryption_error))
        }?);
        out.write(&plaintext)
    })
}

/// What a pre-key message says in the clear: the session id, the sender's
/// identity key, the one-time key and the base key, 43 characters each.
///
/// # Safety
/// See the rules at the top.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vz_pre_key_message_info(
    message: *const u8,
    message_len: usize,
    out: *mut u8,
    cap: usize,
    out_len: *mut usize,
) -> i32 {
    let out = Out { pointer: out, capacity: cap, length: out_len };
    guard(|| {
        let message = unsafe { text(message, message_len, MESSAGE_FORMAT) }?;
        let message = PreKeyMessage::from_base64(message).map_err(decode_error)?;
        let info = message.session_id()
            + &message.identity_key().to_base64()
            + &message.one_time_key().to_base64()
            + &message.base_key().to_base64();
        out.write(info.as_bytes())
    })
}

// --- Megolm: the sender's session

/// # Safety
/// See the rules at the top.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vz_group_session_new(out: *mut *mut Handle<GroupSession>) -> i32 {
    guard(|| unsafe { give(out, GroupSession::new(megolm::SessionConfig::version_1())) })
}

free!(vz_group_session_free, GroupSession);
getter!(vz_group_session_id, GroupSession, |session| session.session_id());
number!(vz_group_session_message_index, GroupSession, u32, |session| session.message_index());
// The secret to share with the receivers, in bytes and in base64.
getter!(vz_group_session_key, GroupSession, |session| Zeroizing::new(
    session.session_key().to_bytes()
));
getter!(vz_group_session_key_base64, GroupSession, |session| Zeroizing::new(
    session.session_key().to_base64()
)
.as_bytes());
pickling!(vz_group_session_pickle, vz_group_session_unpickle, GroupSession, GroupSessionPickle);
libolm_unpickle!(vz_group_session_unpickle_libolm, GroupSession, libolm_size::group_session);

/// The size asked for is a bound.
///
/// # Safety
/// See the rules at the top.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vz_group_session_encrypt(
    session: *const Handle<GroupSession>,
    plaintext: *const u8,
    plaintext_len: usize,
    out: *mut u8,
    cap: usize,
    out_len: *mut usize,
) -> i32 {
    let out = Out { pointer: out, capacity: cap, length: out_len };
    guard(|| {
        let plaintext = unsafe { input(plaintext, plaintext_len) }?;
        out.reserve(message_bound(plaintext_len)?)?;
        let message = unsafe { with(session, |session| Ok(session.encrypt(plaintext))) }?;
        out.write(message.to_base64().as_bytes())
    })
}

// --- Megolm: a receiver's session

/// From a session key, as bytes or (`base64` not 0) as text.
///
/// # Safety
/// See the rules at the top.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vz_inbound_group_session_new(
    key: *const u8,
    key_len: usize,
    base64: u32,
    out: *mut *mut Handle<InboundGroupSession>,
) -> i32 {
    guard(|| {
        let key = if base64 != 0 {
            SessionKey::from_base64(unsafe { text(key, key_len, SESSION_KEY_FORMAT) }?)
        } else {
            SessionKey::from_bytes(unsafe { input(key, key_len) }?)
        }
        .map_err(session_key_error)?;
        unsafe {
            give(out, InboundGroupSession::new(&key, megolm::SessionConfig::version_1()))
        }
    })
}

/// From an exported session key, as bytes or (`base64` not 0) as text.
///
/// # Safety
/// See the rules at the top.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vz_inbound_group_session_import(
    key: *const u8,
    key_len: usize,
    base64: u32,
    out: *mut *mut Handle<InboundGroupSession>,
) -> i32 {
    guard(|| {
        let key = if base64 != 0 {
            ExportedSessionKey::from_base64(unsafe { text(key, key_len, SESSION_KEY_FORMAT) }?)
        } else {
            ExportedSessionKey::from_bytes(unsafe { input(key, key_len) }?)
        }
        .map_err(session_key_error)?;
        unsafe {
            give(out, InboundGroupSession::import(&key, megolm::SessionConfig::version_1()))
        }
    })
}

free!(vz_inbound_group_session_free, InboundGroupSession);
getter!(vz_inbound_group_session_id, InboundGroupSession, |session| session.session_id());
number!(vz_inbound_group_session_first_known_index, InboundGroupSession, u32, |session| session
    .first_known_index());
pickling!(
    vz_inbound_group_session_pickle,
    vz_inbound_group_session_unpickle,
    InboundGroupSession,
    InboundGroupSessionPickle
);
libolm_unpickle!(
    vz_inbound_group_session_unpickle_libolm,
    InboundGroupSession,
    libolm_size::inbound_group_session
);

/// The size asked for is the message's.
///
/// # Safety
/// See the rules at the top.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vz_inbound_group_session_decrypt(
    session: *const Handle<InboundGroupSession>,
    message: *const u8,
    message_len: usize,
    message_index: *mut u32,
    out: *mut u8,
    cap: usize,
    out_len: *mut usize,
) -> i32 {
    let out = Out { pointer: out, capacity: cap, length: out_len };
    guard(|| {
        if message_index.is_null() {
            return Err(ARGUMENT);
        }
        out.reserve(message_len)?;
        let message = unsafe { text(message, message_len, MESSAGE_FORMAT) }?;
        let message = MegolmMessage::from_base64(message).map_err(decode_error)?;
        let decrypted = unsafe {
            with(session, |session| session.decrypt(&message).map_err(megolm_decryption_error))
        }?;
        let plaintext = Zeroizing::new(decrypted.plaintext);
        out.write(&plaintext)?;
        unsafe { message_index.write(decrypted.message_index) };
        Ok(())
    })
}

/// The exported session key at `index`, as bytes or (`base64` not 0) as text.
///
/// # Safety
/// See the rules at the top.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vz_inbound_group_session_export(
    session: *const Handle<InboundGroupSession>,
    index: u32,
    base64: u32,
    out: *mut u8,
    cap: usize,
    out_len: *mut usize,
) -> i32 {
    let out = Out { pointer: out, capacity: cap, length: out_len };
    guard(|| {
        let key = unsafe {
            with(session, |session| session.export_at(index).ok_or(UNKNOWN_MESSAGE_INDEX))
        }?;
        if base64 != 0 {
            out.write(Zeroizing::new(key.to_base64()).as_bytes())
        } else {
            out.write(&Zeroizing::new(key.to_bytes()))
        }
    })
}

/// Forgets how to decrypt messages before `index`. `advanced` gets 1, or 0 when
/// the session began there or later already.
///
/// # Safety
/// See the rules at the top.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vz_inbound_group_session_advance(
    session: *const Handle<InboundGroupSession>,
    index: u32,
    advanced: *mut u32,
) -> i32 {
    guard(|| {
        if advanced.is_null() {
            return Err(ARGUMENT);
        }
        let done = unsafe { with(session, |session| Ok(session.advance_to(index))) }?;
        unsafe { advanced.write(done as u32) };
        Ok(())
    })
}

/// A copy, so that two sessions are never locked at once: they may be the same
/// object, or be compared the other way round by another thread.
///
/// # Safety
/// As for `with`.
unsafe fn copy(session: *const Handle<InboundGroupSession>) -> Fallible<InboundGroupSession> {
    unsafe { with(session, |session| Ok(InboundGroupSession::from_pickle(session.pickle()))) }
}

/// A second session with the same contents.
///
/// # Safety
/// See the rules at the top.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vz_inbound_group_session_copy(
    session: *const Handle<InboundGroupSession>,
    out: *mut *mut Handle<InboundGroupSession>,
) -> i32 {
    guard(|| unsafe { give(out, copy(session)?) })
}

/// 0 equal, 1 `session` knows more (begins earlier), 2 less, 3 unconnected.
///
/// # Safety
/// See the rules at the top.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vz_inbound_group_session_compare(
    session: *const Handle<InboundGroupSession>,
    other: *const Handle<InboundGroupSession>,
    out: *mut u32,
) -> i32 {
    guard(|| {
        if out.is_null() {
            return Err(ARGUMENT);
        }
        let mut other = unsafe { copy(other) }?;
        let ordering = unsafe { with(session, |session| Ok(session.compare(&mut other))) }?;
        let number = match ordering {
            SessionOrdering::Equal => 0,
            SessionOrdering::Better => 1,
            SessionOrdering::Worse => 2,
            SessionOrdering::Unconnected => 3,
        };
        unsafe { out.write(number) };
        Ok(())
    })
}

/// A new session with the best of both.
///
/// # Safety
/// See the rules at the top.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vz_inbound_group_session_merge(
    session: *const Handle<InboundGroupSession>,
    other: *const Handle<InboundGroupSession>,
    out: *mut *mut Handle<InboundGroupSession>,
) -> i32 {
    guard(|| {
        let mut other = unsafe { copy(other) }?;
        let merged =
            unsafe { with(session, |session| session.merge(&mut other).ok_or(UNCONNECTED)) }?;
        unsafe { give(out, merged) }
    })
}

// --- SAS

/// # Safety
/// See the rules at the top.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vz_sas_new(out: *mut *mut Handle<Option<Sas>>) -> i32 {
    guard(|| unsafe { give(out, Some(Sas::new())) })
}

free!(vz_sas_free, Option<Sas>);
getter!(vz_sas_public_key, Option<Sas>, |sas| sas
    .as_ref()
    .ok_or(SAS_USED)?
    .public_key()
    .to_base64());

/// The key exchange. It uses `sas` up, unless `their_key` is no key at all.
///
/// # Safety
/// See the rules at the top.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vz_sas_establish(
    sas: *const Handle<Option<Sas>>,
    their_key: *const u8,
    their_key_len: usize,
    out: *mut *mut Handle<EstablishedSas>,
) -> i32 {
    guard(|| {
        check_slot(out)?;
        let their_key = unsafe { curve_key(their_key, their_key_len) }?;
        let sas = unsafe { with(sas, |sas| sas.take().ok_or(SAS_USED)) }?;
        unsafe { give(out, sas.diffie_hellman(their_key).map_err(key_error)?) }
    })
}

free!(vz_established_sas_free, EstablishedSas);
getter!(vz_established_sas_our_key, EstablishedSas, |sas| sas.our_public_key().to_base64());
getter!(vz_established_sas_their_key, EstablishedSas, |sas| sas.their_public_key().to_base64());

/// `count` bytes, 8160 at most, for `info`.
///
/// # Safety
/// See the rules at the top.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vz_established_sas_bytes(
    sas: *const Handle<EstablishedSas>,
    info: *const u8,
    info_len: usize,
    count: usize,
    out: *mut u8,
    cap: usize,
    out_len: *mut usize,
) -> i32 {
    let out = Out { pointer: out, capacity: cap, length: out_len };
    guard(|| {
        // The limit of HKDF-SHA256, checked before the memory is allocated.
        if count > 255 * 32 {
            return Err(ARGUMENT);
        }
        let info = unsafe { text(info, info_len, ARGUMENT) }?;
        unsafe {
            with(sas, |sas| {
                out.write(&Zeroizing::new(sas.bytes_raw(info, count).map_err(|_| ARGUMENT)?))
            })
        }
    })
}

/// The seven emoji numbers (`emoji`) and the three decimals for `info`.
///
/// # Safety
/// `emoji` is valid for 7 bytes and `decimals` for 3 numbers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vz_established_sas_short(
    sas: *const Handle<EstablishedSas>,
    info: *const u8,
    info_len: usize,
    emoji: *mut u8,
    decimals: *mut u16,
) -> i32 {
    guard(|| {
        if emoji.is_null() || decimals.is_null() {
            return Err(ARGUMENT);
        }
        let info = unsafe { text(info, info_len, ARGUMENT) }?;
        let bytes = unsafe { with(sas, |sas| Ok(sas.bytes(info))) }?;
        let (first, second, third) = bytes.decimals();
        unsafe {
            emoji.cast::<[u8; 7]>().write(bytes.emoji_indices());
            decimals.write(first);
            decimals.add(1).write(second);
            decimals.add(2).write(third);
        }
        Ok(())
    })
}

/// The MAC of `message` for `info`, base64. With `invalid_base64` not 0, in the
/// broken encoding of old libolm (`hkdf-hmac-sha256`).
///
/// # Safety
/// See the rules at the top.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vz_established_sas_mac(
    sas: *const Handle<EstablishedSas>,
    message: *const u8,
    message_len: usize,
    info: *const u8,
    info_len: usize,
    invalid_base64: u32,
    out: *mut u8,
    cap: usize,
    out_len: *mut usize,
) -> i32 {
    let out = Out { pointer: out, capacity: cap, length: out_len };
    guard(|| {
        let message = unsafe { text(message, message_len, ARGUMENT) }?;
        let info = unsafe { text(info, info_len, ARGUMENT) }?;
        let mac = unsafe {
            with(sas, |sas| {
                Ok(if invalid_base64 != 0 {
                    sas.calculate_mac_invalid_base64(message, info)
                } else {
                    sas.calculate_mac(message, info).to_base64()
                })
            })
        }?;
        out.write(mac.as_bytes())
    })
}

/// `OK` when `mac` is the MAC of `message` for `info`, `MAC` when it is not.
///
/// # Safety
/// See the rules at the top.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vz_established_sas_verify_mac(
    sas: *const Handle<EstablishedSas>,
    message: *const u8,
    message_len: usize,
    info: *const u8,
    info_len: usize,
    mac: *const u8,
    mac_len: usize,
) -> i32 {
    guard(|| {
        let message = unsafe { text(message, message_len, ARGUMENT) }?;
        let info = unsafe { text(info, info_len, ARGUMENT) }?;
        let mac = Mac::from_base64(unsafe { text(mac, mac_len, MESSAGE_FORMAT) }?)
            .map_err(|_| MESSAGE_FORMAT)?;
        unsafe { with(sas, |sas| sas.verify_mac(message, info, &mac).map_err(|_| MAC)) }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_panic_becomes_a_status_and_poisons_the_object() {
        let mut handle = std::ptr::null_mut();
        assert_eq!(guard(|| unsafe { give(&mut handle, 1u32) }), OK);
        let explode = |_: &mut u32| -> Fallible<()> { panic!("expected by this test") };
        assert_eq!(guard(|| unsafe { with(handle, explode) }), INTERNAL);
        assert_eq!(guard(|| unsafe { with(handle, |_| Ok(())) }), INTERNAL);
        unsafe { release(handle) };
    }

    #[test]
    fn a_panic_writes_nothing() {
        // The test above, alone in a process of its own whose output can be read.
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "tests::a_panic_becomes_a_status_and_poisons_the_object"])
            .arg("--nocapture")
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&[output.stdout, output.stderr].concat()).into_owned();
        assert!(output.status.success() && text.contains("1 passed"), "{text}");
        assert!(!text.contains("panicked"), "{text}");
        assert!(!text.contains("expected by this test"), "{text}");
    }

    #[test]
    fn the_bound_holds_for_every_message() {
        let alice = Account::new();
        let mut bob = Account::new();
        bob.generate_one_time_keys(1);
        let one_time_key = *bob.one_time_keys().values().next().unwrap();
        let config = olm::SessionConfig::version_1();
        let mut session =
            alice.create_outbound_session(config, bob.curve25519_key(), one_time_key).unwrap();
        let mut group = GroupSession::new(megolm::SessionConfig::version_1());
        for length in (0..200).chain([1 << 14, 1 << 21]) {
            let plaintext = vec![7; length];
            let bound = message_bound(length).unwrap();
            let olm = vodozemac::base64_encode(session.encrypt(&plaintext).unwrap().to_parts().1);
            assert!(olm.len() <= bound, "olm, {length}: {} > {bound}", olm.len());
            let megolm = group.encrypt(&plaintext).to_base64();
            assert!(megolm.len() <= bound, "megolm, {length}: {} > {bound}", megolm.len());
        }
    }

    #[test]
    fn too_small_a_buffer_changes_nothing() {
        let mut group = std::ptr::null_mut();
        let (mut needed, mut index) = (0, 7);
        unsafe {
            assert_eq!(vz_group_session_new(&mut group), OK);
            let null = std::ptr::null_mut();
            let status =
                vz_group_session_encrypt(group, b"hello".as_ptr(), 5, null, 0, &mut needed);
            assert_eq!((status, needed), (BUFFER_TOO_SMALL, message_bound(5).unwrap()));
            assert_eq!(vz_group_session_message_index(group, &mut index), OK);
            assert_eq!(index, 0);
            vz_group_session_free(group);
        }
    }

    #[test]
    fn null_is_refused() {
        unsafe {
            assert_eq!(vz_account_new(std::ptr::null_mut()), ARGUMENT);
            assert_eq!(vz_account_mark_keys_as_published(std::ptr::null()), ARGUMENT);
            let (mut buffer, mut length) = ([0; 8], 0);
            let out = buffer.as_mut_ptr();
            assert_eq!(vz_account_ed25519_key(std::ptr::null(), out, 8, &mut length), ARGUMENT);
            assert_eq!(vz_version(out, 8, std::ptr::null_mut()), ARGUMENT);
            vz_account_free(std::ptr::null_mut());
        }
    }

    #[test]
    fn a_null_object_is_refused_by_every_reader() {
        let (mut buffer, mut length) = ([0u8; 64], 0usize);
        let out = buffer.as_mut_ptr();
        macro_rules! refuse {
            (read: $($reader:ident)*) => { $(
                let status = unsafe { $reader(std::ptr::null(), out, 64, &mut length) };
                assert_eq!(status, ARGUMENT, stringify!($reader));
            )* };
            (number: $($reader:ident)*) => { $(
                let mut number = Default::default();
                assert_eq!(unsafe { $reader(std::ptr::null(), &mut number) }, ARGUMENT);
                let null = std::ptr::null_mut();
                assert_eq!(unsafe { $reader(std::ptr::null(), null) }, ARGUMENT);
            )* };
            (pickle: $($pickle:ident)*) => { $(
                let key = [0u8; 32];
                let null = std::ptr::null();
                let status = unsafe { $pickle(null, key.as_ptr(), 32, out, 64, &mut length) };
                assert_eq!(status, ARGUMENT, stringify!($pickle));
            )* };
        }
        refuse!(read: vz_account_ed25519_key vz_account_curve25519_key vz_account_one_time_keys
            vz_account_fallback_key vz_session_id vz_group_session_id vz_group_session_key
            vz_group_session_key_base64 vz_inbound_group_session_id vz_sas_public_key
            vz_established_sas_our_key vz_established_sas_their_key);
        refuse!(number: vz_account_max_one_time_keys vz_account_stored_one_time_keys
            vz_account_forget_fallback_key vz_session_has_received_message
            vz_group_session_message_index vz_inbound_group_session_first_known_index);
        refuse!(pickle: vz_account_pickle vz_account_pickle_libolm vz_session_pickle
            vz_group_session_pickle vz_inbound_group_session_pickle);
    }

    // --- libolm pickles
    //
    // ../../tests/libolm.tsv has one of each kind and version: name, version, kind,
    // pickle. `cargo test make_libolm_vectors -- --ignored --nocapture` makes it
    // anew. They are laid out here after the sources of libolm 3.2 (src/pickle.cpp,
    // session.cpp, account.cpp, *_group_session.c), not written by libolm.

    const PICKLE_KEY: &[u8] = b"test only";
    const VECTORS: &str = include_str!("../../tests/libolm.tsv");

    fn decrypted(pickle: &str) -> Vec<u8> {
        let bytes = vodozemac::base64_decode(pickle).unwrap();
        Cipher::new_pickle(PICKLE_KEY).decrypt_pickle(&bytes).unwrap()
    }

    fn encrypted(plaintext: &[u8]) -> String {
        let cipher = Cipher::new_pickle(PICKLE_KEY);
        vodozemac::base64_encode(cipher.encrypt_pickle(plaintext))
    }

    type Unpickle<T> =
        unsafe extern "C" fn(*const u8, usize, *const u8, usize, *mut *mut Handle<T>) -> i32;

    fn status_of<T>(unpickle: Unpickle<T>, pickle: &str, key: &[u8]) -> i32 {
        let mut handle = std::ptr::null_mut();
        let status = unsafe {
            unpickle(pickle.as_ptr(), pickle.len(), key.as_ptr(), key.len(), &mut handle)
        };
        assert_eq!(handle.is_null(), status != OK);
        unsafe { release(handle) };
        status
    }

    /// What reading `pickle` as each kind answers.
    fn as_every_kind(pickle: &str) -> [(&'static str, u32, i32); 4] {
        let key = PICKLE_KEY;
        [
            ("account", 4, status_of(vz_account_unpickle_libolm, pickle, key)),
            ("olm-session", 1, status_of(vz_session_unpickle_libolm, pickle, key)),
            ("group-session", 1, status_of(vz_group_session_unpickle_libolm, pickle, key)),
            (
                "inbound-group-session",
                2,
                status_of(vz_inbound_group_session_unpickle_libolm, pickle, key),
            ),
        ]
    }

    fn vectors() -> impl Iterator<Item = (&'static str, u32, &'static str, &'static str)> {
        VECTORS.lines().filter(|line| !line.starts_with('#')).map(|line| {
            let mut fields = line.split('\t');
            let mut next = || fields.next().unwrap();
            (next(), next().parse().unwrap(), next(), next())
        })
    }

    #[test]
    fn a_libolm_pickle_is_read_as_its_own_kind_only() {
        assert_eq!(vectors().count(), 11);
        for (name, version, true_kind, pickle) in vectors() {
            for (kind, kind_version, status) in as_every_kind(pickle) {
                let expected = match (version == kind_version, kind == true_kind) {
                    (false, _) => PICKLE_VERSION,
                    (true, true) => OK,
                    (true, false) => PICKLE_FORMAT,
                };
                assert_eq!(status, expected, "{name} as {kind}");
            }
        }
    }

    #[test]
    fn a_libolm_pickle_has_its_exact_size() {
        for (name, version, true_kind, pickle) in vectors() {
            let plaintext = decrypted(pickle);
            let (mut longer, mut shorter) = (plaintext.clone(), plaintext);
            longer.push(0);
            shorter.pop();
            for changed in [longer, shorter] {
                for (kind, kind_version, status) in as_every_kind(&encrypted(&changed)) {
                    if kind == true_kind && version == kind_version {
                        assert_eq!(status, PICKLE_FORMAT, "{name}");
                    }
                    assert_ne!(status, OK, "{name} as {kind}");
                }
            }
        }
    }

    #[test]
    fn an_empty_libolm_key_is_refused() {
        let pickle = Account::new().to_libolm_pickle(b"").unwrap();
        assert_eq!(status_of(vz_account_unpickle_libolm, &pickle, b""), ARGUMENT);
        let mut account = std::ptr::null_mut();
        let (mut buffer, mut length) = ([0; 1024], 0);
        unsafe {
            assert_eq!(vz_account_new(&mut account), OK);
            let (key, out) = (b"".as_ptr(), buffer.as_mut_ptr());
            let status = vz_account_pickle_libolm(account, key, 0, out, 1024, &mut length);
            assert_eq!(status, ARGUMENT);
            vz_account_free(account);
        }
    }

    #[test]
    #[ignore = "makes the test vectors"]
    fn make_libolm_vectors() {
        let number = |n: u32| n.to_be_bytes().to_vec();
        let random = || Ed25519SecretKey::new().to_bytes().to_vec();
        let mut account = Account::new();
        let empty = decrypted(&account.to_libolm_pickle(PICKLE_KEY).unwrap());
        account.generate_one_time_keys(2);
        account.generate_fallback_key();
        account.generate_fallback_key();
        let full = decrypted(&account.to_libolm_pickle(PICKLE_KEY).unwrap());

        // Before the fallback keys come two long-term key pairs and a count of 0.
        // Version 3 always has two fallback keys, 2 none, and 1 half a signing key.
        let old = |version, secret: usize, fallback_keys: usize| {
            let (before, after) = (&empty[4..36 + secret], &empty[100..168]);
            [&number(version), before, after, &vec![0; fallback_keys * 69], &number(0)].concat()
        };

        let key = GroupSession::new(megolm::SessionConfig::version_1()).session_key().to_bytes();
        let ratchet = |index: u32| [&key[5..133], &number(index)].concat();
        let pair = &empty[4..100];
        let group = |index| [number(1), ratchet(index), pair.to_vec()].concat();
        let old_inbound = [number(1), ratchet(0), ratchet(3), pair[..32].to_vec()].concat();
        let inbound = [&number(2), &old_inbound[4..], &[1]].concat();

        let public = || Account::new().curve25519_key().to_bytes().to_vec();
        let start = [number(1), vec![1], public(), public(), public(), random()].concat();
        let chain = [public(), random(), number(1)].concat();
        let sender = [number(1), public(), random(), random(), number(0)].concat();
        let receiving = [start.clone(), number(0), number(1), chain.clone(), number(0)].concat();
        let both = [start, sender, number(1), chain.clone(), number(1), chain].concat();

        println!("# Made by make_libolm_vectors in shim/src/lib.rs. Test keys only: they protect nothing.");
        for (name, kind, plaintext) in [
            ("account", "account", empty.clone()),
            ("account-with-keys", "account", full),
            ("old-account-3", "account", old(3, 64, 2)),
            ("old-account-2", "account", old(2, 64, 0)),
            ("old-account-1", "account", old(1, 32, 0)),
            ("session-receiving", "olm-session", receiving),
            ("session-both-ways", "olm-session", both),
            ("group-session", "group-session", group(0)),
            ("group-session-later", "group-session", group(0x0100_0000)),
            ("inbound-group-session", "inbound-group-session", inbound),
            ("old-inbound-group-session", "inbound-group-session", old_inbound),
        ] {
            let version = plaintext[3];
            println!("{name}\t{version}\t{kind}\t{}", encrypted(&plaintext));
        }
    }
}
