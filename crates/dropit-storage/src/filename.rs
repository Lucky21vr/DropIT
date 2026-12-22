// This file has been modified by DropIT contributors.
// It includes code derived from LocalSend (https://github.com/localsend/localsend),
// commit c9c3e3fc01fbf96a835838b067a30f51787344bc, file `packages/core/src/util/filename.rs`.
// Original copyright: Copyright 2022-2026 Tien Nam Do.
// Licensed under the Apache License, Version 2.0.

//! Filename sanitization for untrusted, peer-supplied file names.

use unicode_normalization::UnicodeNormalization;

const ILLEGAL_WINDOWS_CHARS: &[char] = &['<', '>', ':', '"', '/', '\\', '|', '?', '*'];
const ILLEGAL_HFS_CHARS: &[char] = &['/', ':'];
const ILLEGAL_POSIX_CHARS: &[char] = &['/'];

const RESERVED_WINDOWS_NAMES: &[&str] = &[
    "con", "prn", "aux", "nul", "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8",
    "com9", "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
];

const MAX_LEN: usize = 255;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rules {
    Windows,
    Hfs,
    Fat,
    Posix,
    Universal,
}

impl Rules {
    pub const fn current() -> Self {
        if cfg!(target_os = "windows") {
            Self::Windows
        } else if cfg!(any(target_os = "macos", target_os = "ios")) {
            Self::Hfs
        } else if cfg!(target_os = "android") {
            Self::Fat
        } else if cfg!(unix) {
            Self::Posix
        } else {
            Self::Universal
        }
    }

    fn illegal_chars(self) -> &'static [char] {
        match self {
            Self::Windows | Self::Fat => ILLEGAL_WINDOWS_CHARS,
            Self::Hfs => ILLEGAL_HFS_CHARS,
            Self::Posix => ILLEGAL_POSIX_CHARS,
            Self::Universal => &[],
        }
    }

    fn is_illegal_char(self, c: char) -> bool {
        if c.is_control() {
            return true;
        }
        match self {
            Self::Universal => ILLEGAL_WINDOWS_CHARS.contains(&c) || ILLEGAL_HFS_CHARS.contains(&c),
            _ => self.illegal_chars().contains(&c),
        }
    }

    fn is_windows_like(self) -> bool {
        matches!(self, Self::Windows | Self::Universal)
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Options<'a> {
    pub replacement: &'a str,
    pub placeholder: &'a str,
}

impl Default for Options<'_> {
    fn default() -> Self {
        Self {
            replacement: "_",
            placeholder: "untitled",
        }
    }
}

pub fn sanitize(name: &str, rules: Rules) -> String {
    sanitize_with(name, rules, &Options::default())
}

pub fn normalize(name: &str) -> String {
    name.nfc().collect()
}

pub fn sanitize_with(name: &str, rules: Rules, options: &Options) -> String {
    let normalized = normalize(name);
    let mut result = String::with_capacity(normalized.len());
    for c in normalized.chars() {
        if rules.is_illegal_char(c) {
            result.push_str(options.replacement);
        } else {
            result.push(c);
        }
    }

    if rules.is_windows_like() {
        collapse_trailing_run(&mut result, options.replacement);
        if let Some(reserved) = reserved_prefix(&result) {
            result = format!("{}{}", options.replacement, &result[reserved.len()..]);
        }
    }

    truncate_bytes(&mut result, MAX_LEN);

    if rules.is_windows_like() {
        collapse_trailing_run(&mut result, options.replacement);
        truncate_bytes(&mut result, MAX_LEN);
    }

    if result.is_empty() || is_relative(&result) {
        result = options.placeholder.to_string();
        truncate_bytes(&mut result, MAX_LEN);
    }

    result
}

fn collapse_trailing_run(result: &mut String, replacement: &str) {
    let trimmed_len = result.trim_end_matches(['.', ' ']).len();
    if trimmed_len != result.len() {
        result.truncate(trimmed_len);
        result.push_str(replacement);
    }
}

pub fn is_valid(name: &str, rules: Rules) -> bool {
    let normalized = normalize(name);
    let name = normalized.as_str();

    if name.is_empty() || name.len() > MAX_LEN || is_relative(name) {
        return false;
    }

    if name.chars().any(|c| rules.is_illegal_char(c)) {
        return false;
    }

    if rules.is_windows_like()
        && (name.ends_with('.') || name.ends_with(' ') || reserved_prefix(name).is_some())
    {
        return false;
    }

    true
}

pub fn sanitize_path(path: &str, rules: Rules) -> String {
    let last = path
        .rsplit(['/', '\\'])
        .find(|segment| !segment.is_empty() && !is_relative(segment))
        .unwrap_or("");
    sanitize(last, rules)
}

fn reserved_prefix(name: &str) -> Option<&'static str> {
    let stem = name.split('.').next().unwrap_or(name);
    RESERVED_WINDOWS_NAMES
        .iter()
        .copied()
        .find(|reserved| stem.eq_ignore_ascii_case(reserved))
}

fn is_relative(name: &str) -> bool {
    name == "." || name == ".."
}

fn truncate_bytes(value: &mut String, max: usize) {
    if value.len() <= max {
        return;
    }
    let mut end = max;
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    value.truncate(end);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_traversal_and_reserved() {
        assert_eq!(sanitize_path("../../etc/passwd", Rules::Windows), "passwd");
        assert_eq!(sanitize("CON.txt", Rules::Windows), "_.txt");
        assert_eq!(sanitize("report...", Rules::Windows), "report_");
        assert!(!is_valid("NUL", Rules::Windows));
        assert!(is_valid("video_4k.mkv", Rules::Windows));
    }
}
