//! The maximum fragment length extension of RFC 6066, as OpenSSL's `SSL_set_tlsext_max_fragment_length`
//! uses it.
//!
//! A code from 1 to 4 stands for a fragment of 512, 1024, 2048 or 4096 bytes. The client offers its
//! code. The server takes it and echoes it. A resumed session keeps its own code instead, which may be
//! none. Both sides then send no larger fragment, and refuse a larger one from the peer. Nothing here
//! happens unless a code is set.

use crate::common_state::CommonState;
use crate::enums::AlertDescription;
use crate::error::{Error, PeerMisbehaved};
use crate::msgs::persist::ServerSessionValue;

/// The code of the largest fragment, which is 4096 bytes.
pub(crate) const LARGEST_CODE: u8 = 4;

/// The length of the content of a fragment for `code`, or `None` if the code is not valid.
pub(crate) fn length_of(code: u8) -> Option<usize> {
    match code {
        1..=LARGEST_CODE => Some(512 << (code - 1)),
        _ => None,
    }
}

/// The client's side, after the server's ServerHello or EncryptedExtensions.
///
/// The server must echo the code that the client offered, or the handshake fails, as in RFC 6066.
/// Without an echo, a resumed session's code stays in force, as in OpenSSL.
pub(crate) fn accept_echo(
    common: &mut CommonState,
    offered: Option<u8>,
    echoed: Option<u8>,
    resumed: Option<u8>,
) -> Result<(), Error> {
    if let Some(code) = echoed {
        if length_of(code).is_none() || offered != Some(code) {
            return Err(common.send_fatal_alert(
                AlertDescription::IllegalParameter,
                PeerMisbehaved::MaxFragmentLengthNotOffered,
            ));
        }
    }
    match echoed.or(resumed) {
        Some(code) => common.set_max_fragment_length(code),
        None => Ok(()),
    }
}

/// A code in a ClientHello must be valid. OpenSSL refuses a bad one as it reads the ClientHello,
/// before it chooses anything, so this is checked there too.
pub(crate) fn check_offer(common: &mut CommonState, offered: Option<u8>) -> Result<(), Error> {
    match offered {
        Some(code) if length_of(code).is_none() => Err(common.send_fatal_alert(
            AlertDescription::IllegalParameter,
            PeerMisbehaved::MaxFragmentLengthInvalid,
        )),
        _ => Ok(()),
    }
}

/// The server's side, for the code in a ClientHello and the session that it resumes, if any.
///
/// A code that the client sends must be valid. A resumed session keeps its own code, which may be
/// none, and the client's code is then ignored. Returns the code in force, which the server echoes.
pub(crate) fn server_accept(
    common: &mut CommonState,
    offered: Option<u8>,
    resumed: Option<&ServerSessionValue>,
) -> Result<Option<u8>, Error> {
    check_offer(common, offered)?;
    let code = match resumed {
        Some(session) => session.max_fragment_length(),
        None => offered,
    };
    if let Some(code) = code {
        common.set_max_fragment_length(code)?;
    }
    Ok(code)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_are_512_to_4096_bytes() {
        assert_eq!(length_of(1), Some(512));
        assert_eq!(length_of(2), Some(1024));
        assert_eq!(length_of(3), Some(2048));
        assert_eq!(length_of(4), Some(4096));
        for code in [0, 5, 255] {
            assert_eq!(length_of(code), None);
        }
    }
}
