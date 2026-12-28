//! NFKC with format controls removed before normalization. The tables are
//! checked in so neither builds nor scans need an external Unicode library.
mod tables;

use std::borrow::Cow;
use tables::{CCC, CF, NFC, NFKD};

const L: u32 = 0x1100;
const V: u32 = 0x1161;
const T: u32 = 0x11a7;
const S: u32 = 0xac00;
const V_COUNT: u32 = 21;
const T_COUNT: u32 = 28;
const N: u32 = V_COUNT * T_COUNT;
const S_COUNT: u32 = 19 * N;

fn compose(a: char, b: char) -> Option<char> {
    if b.is_ascii() {
        return None;
    }
    let (a, b) = (a as u32, b as u32);
    if (L..L + 19).contains(&a) && (V..V + V_COUNT).contains(&b) {
        return char::from_u32(S + (a - L) * N + (b - V) * T_COUNT);
    }
    if (S..S + S_COUNT).contains(&a)
        && (a - S).is_multiple_of(T_COUNT)
        && (T + 1..T + T_COUNT).contains(&b)
    {
        return char::from_u32(a + (b - T));
    }
    let i = NFC.binary_search_by_key(&(a, b), |p| p.0).ok()?;
    char::from_u32(NFC[i].1)
}

fn class(c: char) -> u8 {
    if c.is_ascii() {
        return 0;
    }
    CCC.binary_search_by_key(&(c as u32), |p| p.0)
        .map_or(0, |i| CCC[i].1)
}

// Keep the gate's explicit lookalikes in addition to compatibility forms.
fn lookalike(c: char) -> char {
    match c {
        '\u{2223}' | '\u{2758}' => '|',
        '\u{430}' => 'a',
        '\u{441}' => 'c',
        '\u{435}' => 'e',
        '\u{3bd}' | '\u{475}' => 'v',
        '\u{445}' => 'x',
        _ => c,
    }
}

pub(super) fn fold(text: &str) -> Cow<'_, str> {
    if text.is_ascii() {
        return Cow::Borrowed(text);
    }
    let mut parts = Vec::with_capacity(text.len());
    for c in text.chars() {
        let cp = c as u32;
        if c.is_ascii() {
            parts.push((c, 0));
        } else if CF.binary_search(&cp).is_ok()
            || matches!(cp, 0x34f | 0x2065 | 0xfe00..=0xfe0f | 0xe0100..=0xe01ef)
        {
            continue;
        } else if (S..S + S_COUNT).contains(&cp) {
            let index = cp - S;
            parts.push((char::from_u32(L + index / N).unwrap(), 0));
            parts.push((char::from_u32(V + index % N / T_COUNT).unwrap(), 0));
            if !index.is_multiple_of(T_COUNT) {
                parts.push((char::from_u32(T + index % T_COUNT).unwrap(), 0));
            }
        } else if let Ok(i) = NFKD.binary_search_by_key(&cp, |p| p.0) {
            parts.extend(NFKD[i].1.chars().map(|d| (d, class(d))));
        } else {
            parts.push((c, class(c)));
        }
    }
    // Stable ordering avoids quadratic insertion on long runs of marks.
    for run in parts.chunk_by_mut(|_, next| next.1 != 0) {
        if run.len() > 1 {
            run.sort_by_key(|p| p.1);
        }
    }
    let mut out = Vec::with_capacity(parts.len());
    let mut starter = None;
    let mut last_class = 0;
    for (c, cc) in parts {
        if last_class == 0 || last_class < cc {
            if let Some(i) = starter {
                if let Some(composed) = compose(out[i], c) {
                    out[i] = composed;
                    continue;
                }
            }
        }
        if cc == 0 {
            starter = Some(out.len());
        }
        out.push(c);
        last_class = cc;
    }
    Cow::Owned(out.into_iter().map(lookalike).collect())
}

#[cfg(test)]
mod tests {
    use super::fold;

    #[test]
    fn normalization_reorders_composes_and_expands() {
        assert_eq!(fold("a\u{315}\u{300}"), "à\u{315}");
        assert_eq!(fold("Ａ\u{600}\u{30a} ﬃ Ⅳ ①"), "Å ffi IV 1");
        assert_eq!(fold("\u{1100}\u{1161}\u{11a8} 가\u{11a8}"), "각 각");
        assert_eq!(fold("\u{301}\u{323}\u{300}"), "\u{323}\u{301}\u{300}");
    }
}
