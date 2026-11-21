//! Diceware-style passphrases, as `SPD.generatePassphrase()` in the TypeScript library makes them
//! (src/internal/spd-passphrase.ts): words from the same 240-word list (~7.9 bits each), drawn by
//! rejection sampling from 16-bit CSPRNG values so no word is favoured (65536 is not a multiple of 240).

use crate::error::{Error, Result};
use crate::util::random_bytes;

/// The TypeScript library's list, word for word (copied from its source, not retyped).
pub const WORDLIST: [&str; 240] = [
    "acid", "arch", "army", "auto", "axle", "baby", "back", "bail", "bake", "balm", "band", "bang",
    "bank", "barn", "base", "bath", "beam", "bean", "bear", "beat", "beef", "bell", "best", "bike",
    "bill", "bird", "bite", "blob", "blow", "blue", "blur", "bolt", "bone", "book", "boom", "bore",
    "boss", "both", "bowl", "buck", "bulb", "bull", "bump", "burn", "burp", "buzz", "cage", "cake",
    "calm", "camp", "cape", "card", "care", "carp", "cart", "case", "cash", "cast", "cave", "cell",
    "chad", "chef", "chip", "city", "clam", "clap", "clay", "clip", "club", "clue", "coal", "coat",
    "coil", "coin", "cold", "colt", "comb", "cone", "cook", "cool", "cope", "cord", "core", "corn",
    "cost", "cozy", "crab", "crew", "crop", "crow", "cube", "curb", "cure", "curl", "damp", "dare",
    "dark", "dart", "dash", "data", "date", "dawn", "dead", "deal", "dear", "deck", "deed", "deep",
    "deft", "dell", "deny", "desk", "diet", "dirt", "dive", "dock", "dome", "door", "dose", "dote",
    "dove", "down", "drag", "draw", "drip", "drop", "drum", "duck", "dull", "dump", "dusk", "dust",
    "duty", "each", "earn", "ease", "east", "echo", "edge", "epic", "even", "exam", "exit", "face",
    "fact", "fade", "fail", "fair", "fake", "fall", "fame", "farm", "fast", "fate", "fawn", "feel",
    "feet", "fell", "felt", "fern", "file", "fill", "film", "find", "fine", "fire", "firm", "fish",
    "fist", "flag", "flat", "flaw", "flop", "flow", "foam", "foil", "fold", "folk", "fond", "font",
    "food", "foot", "ford", "fork", "form", "fort", "foul", "free", "frog", "from", "fuel", "full",
    "fume", "fund", "fuse", "gale", "game", "gang", "gate", "gave", "gaze", "gear", "germ", "gift",
    "gill", "give", "glad", "glen", "glow", "glue", "goal", "goat", "gold", "golf", "gone", "good",
    "grab", "gram", "gray", "grew", "grid", "grim", "grip", "grit", "grow", "gulf", "gust", "guts",
    "half", "hall", "halt", "hand", "hang", "hard", "harm", "harp", "hate", "haul", "hawk", "haze",
];

/// Fewest words allowed: about 55 bits with this list.
pub const MIN_WORDS: usize = 7;
/// What `SPD.generatePassphrase()` uses when not told otherwise: about 71 bits.
pub const DEFAULT_WORDS: usize = 9;

const LIMIT: u32 = 65536 - (65536 % WORDLIST.len() as u32);

/// `words` words joined by single spaces.
pub fn generate_passphrase(words: usize) -> Result<String> {
    if words < MIN_WORDS {
        return Err(Error::InvalidParam(format!(
            "Minimum {MIN_WORDS} words required (~55 bits with this 240-word list)."
        )));
    }
    let mut out: Vec<&str> = Vec::with_capacity(words);
    while out.len() < words {
        let buf = random_bytes((words - out.len()) * 2);
        for pair in buf.as_chunks::<2>().0 {
            let v = u32::from(u16::from_be_bytes(*pair));
            if v < LIMIT && out.len() < words {
                out.push(WORDLIST[v as usize % WORDLIST.len()]);
            }
        }
    }
    Ok(out.join(" "))
}

// ── Strength check ──────────────────────────────────────────────────────────
//
// The TypeScript library's `checkPassphraseStrength` (src/internal/spd-crypto.ts), rule for rule, so
// a passphrase one side refuses the other refuses too. Lengths and indexes are in UTF-16 code units,
// as JavaScript counts them.

fn normalize_leet(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            '@' | '4' => 'a',
            '0' => 'o',
            '3' => 'e',
            '1' | '!' => 'i',
            '5' | '$' => 's',
            '7' => 't',
            c => c,
        })
        .collect()
}

fn bigram_penalty(s: &[u16]) -> f64 {
    const COMMON: [&[u8; 2]; 20] = [
        b"th", b"he", b"in", b"er", b"an", b"re", b"on", b"at", b"en", b"nd", b"ti", b"es", b"or",
        b"te", b"of", b"ed", b"is", b"it", b"al", b"ar",
    ];
    if s.len() < 2 {
        return 0.0;
    }
    let hits = s
        .windows(2)
        .filter(|w| {
            COMMON
                .iter()
                .any(|b| w[0] == b[0] as u16 && w[1] == b[1] as u16)
        })
        .count();
    (hits as f64 / (s.len() - 1) as f64 * 1.5).min(0.5)
}

fn is_line_terminator(u: u16) -> bool {
    matches!(u, 0x0a | 0x0d | 0x2028 | 0x2029)
}

/// `^(.+)\1{2,}$`: one unit repeated three or more times (`.` stops at line terminators).
fn is_gross_repetition(s: &[u16]) -> bool {
    let n = s.len();
    if s.iter().any(|&u| is_line_terminator(u)) {
        return false;
    }
    (1..=n / 3).any(|l| n.is_multiple_of(l) && (l..n).all(|i| s[i] == s[i - l]))
}

/// `^[a-zA-Z]+[0-9]{1,4}[^a-zA-Z0-9]?$`: a word, a few digits, maybe one symbol.
fn is_word_then_digits(s: &[u16]) -> bool {
    let alpha = |u: u16| u < 128 && (u as u8).is_ascii_alphabetic();
    let digit = |u: u16| u < 128 && (u as u8).is_ascii_digit();
    let letters = s.iter().take_while(|&&u| alpha(u)).count();
    let digits = s[letters..].iter().take_while(|&&u| digit(u)).count();
    let rest = s.len() - letters - digits;
    letters > 0 && (1..=4).contains(&digits) && rest <= 1
}

/// Refuses a passphrase that is short, contains a common phrase, matches a weak pattern, or has too
/// little estimated entropy (60 bits; 55 for space-separated words), as TypeScript does in
/// `SPD.setPassKey`. A loaded keyfile supplies the entropy itself, so any passphrase passes then.
pub fn check_passphrase_strength(passcode: &str) -> Result<()> {
    if crate::key_material::has_keyfile() {
        return Ok(());
    }
    let weak = |m: String| Err(Error::InvalidParam(m));
    let utf16: Vec<u16> = passcode.encode_utf16().collect();
    if utf16.len() < 12 {
        return weak("Passcode must be at least 12 characters long.".into());
    }
    let normalized = normalize_leet(&passcode.to_lowercase());
    for phrase in [
        "password", "letmein", "iloveyou", "welcome", "monkey", "dragon", "sunshine", "princess",
        "superman", "trustno", "qwerty", "secret",
    ] {
        if normalized.contains(phrase) {
            return weak(format!(
                "Passcode contains a common phrase (\"{phrase}\"). Use SPD.generatePassphrase() for a strong passphrase."
            ));
        }
    }

    let words: Vec<&str> = passcode.split(' ').collect();
    let is_words = words.len() >= 5
        && words
            .iter()
            .all(|w| (2..=8).contains(&w.len()) && w.bytes().all(|b| b.is_ascii_lowercase()));
    let (bits, threshold) = if is_words {
        (words.len() as f64 * 8.0, 55.0)
    } else {
        let mut pool = 0u32;
        if passcode.bytes().any(|b| b.is_ascii_lowercase()) {
            pool += 26;
        }
        if passcode.bytes().any(|b| b.is_ascii_uppercase()) {
            pool += 26;
        }
        if passcode.bytes().any(|b| b.is_ascii_digit()) {
            pool += 10;
        }
        if passcode.chars().any(|c| !c.is_ascii_alphanumeric()) {
            pool += 32;
        }
        let raw = utf16.len() as f64 * f64::from(pool.max(1)).log2();
        let unique = passcode
            .chars()
            .collect::<std::collections::HashSet<_>>()
            .len();
        let diversity = unique as f64 / utf16.len() as f64;
        let lower: Vec<u16> = passcode.to_lowercase().encode_utf16().collect();
        (raw * diversity * (1.0 - bigram_penalty(&lower)), 60.0)
    };

    let norm16: Vec<u16> = normalized.encode_utf16().collect();
    let walk = [
        "01234", "12345", "23456", "34567", "45678", "56789", "qwert", "asdfg", "zxcvb",
    ]
    .iter()
    .any(|w| normalized.contains(w));
    if is_gross_repetition(&norm16) || is_word_then_digits(&norm16) || walk {
        return weak(
            "Passcode matches a common weak pattern. Use SPD.generatePassphrase() for a cryptographically strong passphrase."
                .into(),
        );
    }
    if bits < threshold {
        return weak(format!(
            "Passcode has insufficient entropy (~{} bits effective). Use SPD.generatePassphrase() to generate a strong passphrase.",
            bits.round()
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn list_is_240_distinct_four_letter_words() {
        let set: HashSet<&str> = WORDLIST.iter().copied().collect();
        assert_eq!(set.len(), 240);
        assert!(
            WORDLIST
                .iter()
                .all(|w| w.len() == 4 && w.bytes().all(|b| b.is_ascii_lowercase()))
        );
        assert_eq!((WORDLIST[0], WORDLIST[239]), ("acid", "haze"));
    }

    #[test]
    fn makes_the_asked_number_of_list_words_and_refuses_too_few() {
        let p = generate_passphrase(DEFAULT_WORDS).unwrap();
        let words: Vec<&str> = p.split(' ').collect();
        assert_eq!(words.len(), 9);
        assert!(words.iter().all(|w| WORDLIST.contains(w)));
        assert_eq!(generate_passphrase(12).unwrap().split(' ').count(), 12);
        assert!(matches!(
            generate_passphrase(6),
            Err(Error::InvalidParam(_))
        ));
    }

    #[test]
    fn draws_every_word_and_favours_none() {
        // 24,000 draws: each word expected 100 times; the first 16 would get ~37% more under `% 240`.
        let mut counts = [0u32; 240];
        for _ in 0..(24_000 / 12) {
            for w in generate_passphrase(12).unwrap().split(' ') {
                counts[WORDLIST.iter().position(|x| *x == w).unwrap()] += 1;
            }
        }
        assert!(counts.iter().all(|&c| c > 40 && c < 180), "{counts:?}");
        let first16: u32 = counts[..16].iter().sum();
        assert!(
            first16 < 16 * 100 * 125 / 100,
            "first 16 words drawn {first16} times"
        );
    }

    #[test]
    fn refuses_weak_passphrases_and_takes_strong_ones() {
        let _g = crate::key_material::TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        for weak in [
            "short",
            "correct horse battery staple xkcd", // 5 words, 40 bits
            "MyP4ssw0rd-is-long",                // leet "password"
            "abcabcabcabc",
            "Summertime2026!",
            "zxcvbnm-zxcvbnm-zxcvbnm",
            "aaaaaaaaaaaaaaaaaaaa",
        ] {
            assert!(check_passphrase_strength(weak).is_err(), "{weak}");
        }
        assert!(
            crate::Spd::new()
                .set_passkey("correct horse battery staple xkcd")
                .is_err(),
            "set_passkey checks"
        );
        for strong in [
            "rust-fixture-passphrase-Tr0ub4dor&3",
            "acid bank gulf fern drop chef echo",
            &generate_passphrase(DEFAULT_WORDS).unwrap(),
        ] {
            assert!(check_passphrase_strength(strong).is_ok(), "{strong}");
        }
    }
}
