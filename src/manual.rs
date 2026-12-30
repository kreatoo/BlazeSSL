//! The manual of BlazeSSL. Each module is one chapter.
//!
//! The text of a chapter is a Markdown file. This module includes the files, so that rustdoc shows them. GitHub
//! shows the same files. Their links are full URLs, which work in both places.
//!
//! This module is compiled only for documentation. See `lib.rs`.

/// Building, running and checking the library.
pub mod using {
    #![doc = include_str!("../docs/manual/using.md")]
}

/// What differs from OpenSSL, and what does not work.
pub mod compatibility {
    #![doc = include_str!("../docs/manual/compatibility.md")]
}

/// How the parts of the library fit together.
pub mod architecture {
    #![doc = include_str!("../docs/manual/architecture.md")]
}

/// How to add a function, and how the tests work.
pub mod contributing {
    #![doc = include_str!("../docs/manual/contributing.md")]
}

/// The table of the functions that libssl exports.
pub mod functions {
    #![doc = include_str!("../docs/manual/functions.md")]
}

/// The TLS tests of real programs, with OpenSSL and with BlazeSSL.
pub mod programs {
    #![doc = include_str!("../docs/PROGRAMS.md")]
}

/// Speed measurements against OpenSSL.
pub mod benchmarks {
    #![doc = include_str!("../docs/BENCHMARKS.md")]
}

/// The targets, phases, status and design rules.
pub mod plan {
    #![doc = include_str!("../docs/PLAN.md")]
}

/// The plan for a drop-in libcrypto.
pub mod libcrypto {
    #![doc = include_str!("../docs/PLAN-libcrypto.md")]
}
