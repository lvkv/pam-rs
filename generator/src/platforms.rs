//! The PAM headers that the constants are generated from.

/// A platform, and the published source of its PAM headers.
pub struct Platform {
    /// The name of the generated file, without its extension.
    pub name: &'static str,
    /// The target that the headers are parsed for.
    pub target: &'static str,
    /// The release or branch that `commit` belongs to.
    pub release: &'static str,
    pub repository: &'static str,
    /// The full hash of a commit, rather than a tag or branch, which could move.
    pub commit: &'static str,
    /// The directory in the repository that contains the headers.
    pub directory: &'static str,
    /// `pam_appl.h` and the headers it includes, with their SHA-256 checksums.
    pub headers: &'static [(&'static str, &'static str)],
}

pub const PLATFORMS: &[Platform] = &[
    Platform {
        name: "linux",
        target: "x86_64-unknown-linux-gnu",
        release: "Linux-PAM 1.7.4",
        repository: "https://github.com/linux-pam/linux-pam",
        commit: "a9eba8dc365abcf52e747240a67c280cf7050bfd",
        directory: "libpam/include/security",
        headers: &[
            (
                "pam_appl.h",
                "b17abd539c885e10dea23145ebfbd98be60e1bc52cf16166cad00edb18d0d588",
            ),
            (
                "_pam_types.h",
                "44600b6b087dd93b850c418a397c0b837573ceb863de127265fbf74a2a2b6e16",
            ),
            (
                "_pam_compat.h",
                "675a39fb8e51edceb66de0d6399f4a027a49ce0e47d2d14fad519019efdede0f",
            ),
        ],
    },
    Platform {
        name: "freebsd",
        target: "x86_64-unknown-freebsd",
        release: "FreeBSD main, 1 January 2027",
        repository: "https://github.com/freebsd/freebsd-src",
        commit: "60f4b28362bd8a2409432dca8ec613cdb64ec68f",
        directory: "contrib/openpam/include/security",
        headers: &[
            (
                "pam_appl.h",
                "41623ea325ebfd5e4d63d18c0c753cbc346d6b553014daadec41296868aedfb5",
            ),
            (
                "pam_constants.h",
                "3da8acdd3e64c00326fedec49c741403596a32a2494e9c09e8002db8f2c78e70",
            ),
            (
                "pam_types.h",
                "464d955ea2afeb9c48bf579fd5271ddd76e7324e4691703ab1c0e236c6859b06",
            ),
            (
                "openpam_attr.h",
                "53d5624402a03ced77d6f38eba06cf139a015ed3481bca2785ac16ec15579509",
            ),
            (
                "openpam_version.h",
                "3ed0ff94716da901b6ff340e7eb162a6a819157f95c1f22878a48f93b0d19632",
            ),
        ],
    },
    Platform {
        name: "macos",
        target: "aarch64-apple-darwin",
        release: "Apple OpenPAM-35",
        repository: "https://github.com/apple-oss-distributions/OpenPAM",
        commit: "4109ed3e83de0ff27e0e5b8a2be9cf911ffda483",
        directory: "openpam/include/security",
        headers: &[
            (
                "pam_appl.h",
                "201784c2b8ef4c7ff607321783d03c456cdb8aa7a665cd2e53c18f87546ba0d2",
            ),
            (
                "pam_constants.h",
                "593a34e1597e870b74cac98b1acc314eed5b3a93c3379f005bcf335212e2c9fc",
            ),
            (
                "pam_types.h",
                "2f2f9c92f8f7b48492b170f54700767cf0959afb4bb267081d076f6de2708ce2",
            ),
            (
                "openpam_attr.h",
                "cbab0cbf4a95c9e8c15a18c3cfb2d649d3313b9540136aba2f589556522eb0b0",
            ),
            (
                "openpam_version.h",
                "d8a0d208f4bd32650e4c5762367fa7d716ea06354c7353c18ba95ecf4aef16cb",
            ),
        ],
    },
];
