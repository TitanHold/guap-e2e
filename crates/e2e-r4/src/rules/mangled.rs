pub(crate) fn has_digit_upper_boundary(text: &str) -> bool {
    let b = text.as_bytes();
    for i in 1..b.len() {
        if b[i - 1].is_ascii_digit() && b[i].is_ascii_uppercase() {
            return true;
        }
    }
    false
}

pub(crate) fn is_trailing_digit_run(bytes: &[u8], digit_start: usize) -> bool {
    if digit_start == 0
        || digit_start >= bytes.len()
        || !bytes[digit_start - 1].is_ascii_alphabetic()
        || !bytes[digit_start].is_ascii_digit()
    {
        return false;
    }
    let mut j = digit_start;
    while j < bytes.len() && bytes[j].is_ascii_digit() {
        j += 1;
    }
    if j == bytes.len() || !bytes[j].is_ascii_alphanumeric() {
        return true;
    }
    let mut k = j;
    while k < bytes.len() && bytes[k].is_ascii_lowercase() && k - j < 3 {
        k += 1;
    }
    (1..=2).contains(&(k - j)) && (k == bytes.len() || !bytes[k].is_ascii_alphanumeric())
}

pub(crate) fn has_trailing_digit_boundary(text: &str) -> bool {
    let b = text.as_bytes();
    (1..b.len()).any(|i| is_trailing_digit_run(b, i))
}

pub(crate) fn has_camel_or_mangled_boundary(text: &str) -> bool {
    has_camel_boundary(text)
        || has_digit_upper_boundary(text)
        || has_trailing_digit_boundary(text)
        || text.contains("_R")
        || text.contains("_Z")
}

pub(crate) fn is_rust_legacy_hash_suffix(bytes: &[u8], digit_start: usize) -> bool {
    let mut j = digit_start;
    while j < bytes.len() && bytes[j].is_ascii_digit() {
        j += 1;
    }
    if j == digit_start || j >= bytes.len() || bytes[j] != b'h' {
        return false;
    }
    let hex_start = j + 1;
    let mut k = hex_start;
    while k < bytes.len() && bytes[k].is_ascii_hexdigit() {
        k += 1;
    }
    k >= hex_start + 4
        && (k == bytes.len() || bytes[k] == b'E' || !bytes[k].is_ascii_alphanumeric())
}

pub(crate) fn push_mangled_seg(
    text: &str,
    pos: usize,
    seg_len: usize,
    buf: &mut String,
    seg_map: &mut Vec<(usize, usize, usize)>,
) -> bool {
    if seg_len == 0 || pos + seg_len > text.len() {
        return false;
    }
    if !text.is_char_boundary(pos) || !text.is_char_boundary(pos + seg_len) {
        return false;
    }
    let seg = &text[pos..pos + seg_len];
    if seg.bytes().any(|b| b.is_ascii_whitespace()) {
        return false;
    }
    let buf_s = buf.len();
    buf.push_str(seg);
    let buf_e = buf.len();
    buf.push('\n');
    seg_map.push((buf_s, buf_e, pos));
    true
}

pub(crate) fn skip_base62_term(bytes: &[u8], pos: &mut usize) -> bool {
    let start = *pos;
    while *pos < bytes.len() && bytes[*pos].is_ascii_alphanumeric() {
        *pos += 1;
    }
    if *pos < bytes.len() && bytes[*pos] == b'_' {
        *pos += 1;
        true
    } else {
        *pos = start;
        false
    }
}

pub(crate) fn parse_v0_ident(
    text: &str,
    bytes: &[u8],
    pos: &mut usize,
    buf: &mut String,
    seg_map: &mut Vec<(usize, usize, usize)>,
) -> bool {
    if *pos < bytes.len() && bytes[*pos] == b's' {
        *pos += 1;
        if !skip_base62_term(bytes, pos) {
            return false;
        }
    }
    if *pos + 1 < bytes.len() && bytes[*pos] == b'u' && bytes[*pos + 1].is_ascii_digit() {
        *pos += 1;
    }
    if *pos >= bytes.len() || !bytes[*pos].is_ascii_digit() {
        return false;
    }
    let len_start = *pos;
    let mut seg_len = 0usize;
    while *pos < bytes.len() && bytes[*pos].is_ascii_digit() {
        seg_len = seg_len
            .saturating_mul(10)
            .saturating_add((bytes[*pos] - b'0') as usize);
        *pos += 1;
    }
    if *pos == len_start {
        return false;
    }
    if seg_len == 0 {
        return true;
    }
    if seg_len > bytes.len() - *pos {
        return false;
    }
    if bytes.get(*pos) == Some(&b'_') {
        *pos += 1;
        if seg_len > bytes.len() - *pos {
            return false;
        }
    }
    if !push_mangled_seg(text, *pos, seg_len, buf, seg_map) {
        return false;
    }
    *pos += seg_len;
    true
}

pub(crate) fn parse_v0_impl_path(
    text: &str,
    bytes: &[u8],
    pos: &mut usize,
    buf: &mut String,
    seg_map: &mut Vec<(usize, usize, usize)>,
    depth: usize,
) -> bool {
    if *pos < bytes.len() && bytes[*pos] == b's' {
        *pos += 1;
        if !skip_base62_term(bytes, pos) {
            return false;
        }
    }
    parse_v0_path(text, bytes, pos, buf, seg_map, depth + 1)
}

pub(crate) fn parse_v0_path(
    text: &str,
    bytes: &[u8],
    pos: &mut usize,
    buf: &mut String,
    seg_map: &mut Vec<(usize, usize, usize)>,
    depth: usize,
) -> bool {
    if depth > 64 || *pos >= bytes.len() {
        return false;
    }
    let tag = bytes[*pos];
    match tag {
        b'C' => {
            *pos += 1;
            parse_v0_ident(text, bytes, pos, buf, seg_map)
        }
        b'M' => {
            *pos += 1;
            parse_v0_impl_path(text, bytes, pos, buf, seg_map, depth + 1)
                && parse_v0_type(text, bytes, pos, buf, seg_map, depth + 1)
        }
        b'X' => {
            *pos += 1;
            parse_v0_impl_path(text, bytes, pos, buf, seg_map, depth + 1)
                && parse_v0_type(text, bytes, pos, buf, seg_map, depth + 1)
                && parse_v0_path(text, bytes, pos, buf, seg_map, depth + 1)
        }
        b'Y' => {
            *pos += 1;
            parse_v0_type(text, bytes, pos, buf, seg_map, depth + 1)
                && parse_v0_path(text, bytes, pos, buf, seg_map, depth + 1)
        }
        b'N' => {
            *pos += 1;
            if *pos >= bytes.len() || !bytes[*pos].is_ascii_alphabetic() {
                return false;
            }
            *pos += 1;
            parse_v0_path(text, bytes, pos, buf, seg_map, depth + 1)
                && parse_v0_ident(text, bytes, pos, buf, seg_map)
        }
        b'I' => {
            *pos += 1;
            if !parse_v0_path(text, bytes, pos, buf, seg_map, depth + 1) {
                return false;
            }
            while *pos < bytes.len() && bytes[*pos] != b'E' && !bytes[*pos].is_ascii_whitespace() {
                let prev = *pos;
                if !parse_v0_generic_arg(text, bytes, pos, buf, seg_map, depth + 1) || *pos == prev
                {
                    return false;
                }
            }
            if bytes.get(*pos) == Some(&b'E') {
                *pos += 1;
            }
            true
        }
        b'B' => {
            *pos += 1;
            skip_base62_term(bytes, pos)
        }
        b'0'..=b'9' => parse_v0_ident(text, bytes, pos, buf, seg_map),
        _ => false,
    }
}

pub(crate) fn parse_v0_generic_arg(
    text: &str,
    bytes: &[u8],
    pos: &mut usize,
    buf: &mut String,
    seg_map: &mut Vec<(usize, usize, usize)>,
    depth: usize,
) -> bool {
    if depth > 64 || *pos >= bytes.len() {
        return false;
    }
    match bytes[*pos] {
        b'L' => {
            *pos += 1;
            skip_base62_term(bytes, pos)
        }
        b'K' => {
            *pos += 1;
            parse_v0_const(bytes, pos, depth + 1)
        }
        _ => parse_v0_type(text, bytes, pos, buf, seg_map, depth + 1),
    }
}

pub(crate) fn parse_v0_const(bytes: &[u8], pos: &mut usize, depth: usize) -> bool {
    if depth > 64 || *pos >= bytes.len() {
        return false;
    }
    if bytes[*pos] == b'B' {
        *pos += 1;
        return skip_base62_term(bytes, pos);
    }
    let tag = bytes[*pos];
    *pos += 1;
    if tag == b'p' {
        return true;
    }
    if bytes.get(*pos) == Some(&b'n') {
        *pos += 1;
    }
    while *pos < bytes.len() && bytes[*pos].is_ascii_hexdigit() {
        *pos += 1;
    }
    if bytes.get(*pos) == Some(&b'_') {
        *pos += 1;
        true
    } else {
        false
    }
}

pub(crate) fn parse_v0_type(
    text: &str,
    bytes: &[u8],
    pos: &mut usize,
    buf: &mut String,
    seg_map: &mut Vec<(usize, usize, usize)>,
    depth: usize,
) -> bool {
    if depth > 64 || *pos >= bytes.len() {
        return false;
    }
    match bytes[*pos] {
        b'a'..=b'z' => {
            *pos += 1;
            true
        }
        b'A' => {
            *pos += 1;
            parse_v0_type(text, bytes, pos, buf, seg_map, depth + 1)
                && parse_v0_const(bytes, pos, depth + 1)
        }
        b'S' | b'P' | b'O' => {
            *pos += 1;
            parse_v0_type(text, bytes, pos, buf, seg_map, depth + 1)
        }
        b'R' | b'Q' => {
            *pos += 1;
            if bytes.get(*pos) == Some(&b'L') {
                *pos += 1;
                if !skip_base62_term(bytes, pos) {
                    return false;
                }
            }
            parse_v0_type(text, bytes, pos, buf, seg_map, depth + 1)
        }
        b'T' => {
            *pos += 1;
            while *pos < bytes.len() && bytes[*pos] != b'E' && !bytes[*pos].is_ascii_whitespace() {
                let prev = *pos;
                if !parse_v0_type(text, bytes, pos, buf, seg_map, depth + 1) || *pos == prev {
                    return false;
                }
            }
            if bytes.get(*pos) == Some(&b'E') {
                *pos += 1;
            }
            true
        }
        b'F' => {
            *pos += 1;
            if bytes.get(*pos) == Some(&b'G') {
                *pos += 1;
                if !skip_base62_term(bytes, pos) {
                    return false;
                }
            }
            if bytes.get(*pos) == Some(&b'U') {
                *pos += 1;
            }
            if bytes.get(*pos) == Some(&b'K') {
                *pos += 1;
                if bytes.get(*pos) == Some(&b'C') {
                    *pos += 1;
                } else if !parse_v0_ident(text, bytes, pos, buf, seg_map) {
                    return false;
                }
            }
            while *pos < bytes.len() && bytes[*pos] != b'E' && !bytes[*pos].is_ascii_whitespace() {
                let prev = *pos;
                if !parse_v0_type(text, bytes, pos, buf, seg_map, depth + 1) || *pos == prev {
                    return false;
                }
            }
            if bytes.get(*pos) == Some(&b'E') {
                *pos += 1;
            }
            parse_v0_type(text, bytes, pos, buf, seg_map, depth + 1)
        }
        b'D' => {
            *pos += 1;
            if bytes.get(*pos) == Some(&b'G') {
                *pos += 1;
                if !skip_base62_term(bytes, pos) {
                    return false;
                }
            }
            while *pos < bytes.len() && bytes[*pos] != b'E' && !bytes[*pos].is_ascii_whitespace() {
                let prev = *pos;
                if !parse_v0_path(text, bytes, pos, buf, seg_map, depth + 1) {
                    return false;
                }
                while *pos < bytes.len() && bytes[*pos] == b'p' {
                    *pos += 1;
                    if !parse_v0_ident(text, bytes, pos, buf, seg_map)
                        || !parse_v0_type(text, bytes, pos, buf, seg_map, depth + 1)
                    {
                        return false;
                    }
                }
                if *pos == prev {
                    return false;
                }
            }
            if bytes.get(*pos) == Some(&b'E') {
                *pos += 1;
            }
            if bytes.get(*pos) == Some(&b'L') {
                *pos += 1;
                let _ = skip_base62_term(bytes, pos);
            }
            true
        }
        b'B' => {
            *pos += 1;
            skip_base62_term(bytes, pos)
        }
        b'C' | b'M' | b'X' | b'Y' | b'N' | b'I' => {
            parse_v0_path(text, bytes, pos, buf, seg_map, depth + 1)
        }
        _ => false,
    }
}

pub(crate) fn extract_v0_segments(
    text: &str,
    bytes: &[u8],
    start: usize,
    buf: &mut String,
    seg_map: &mut Vec<(usize, usize, usize)>,
) -> usize {
    let mut pos = start + 2;
    let mut digits = pos;
    while digits < bytes.len() && bytes[digits].is_ascii_digit() {
        digits += 1;
    }
    if digits > pos
        && digits < bytes.len()
        && matches!(
            bytes[digits],
            b'C' | b'M' | b'X' | b'Y' | b'N' | b'I' | b'B'
        )
    {
        pos = digits;
    }
    let _ = parse_v0_path(text, bytes, &mut pos, buf, seg_map, 0);
    pos.max(start + 2)
}

pub(crate) fn extract_itanium_segments(
    text: &str,
    bytes: &[u8],
    start: usize,
    buf: &mut String,
    seg_map: &mut Vec<(usize, usize, usize)>,
) -> usize {
    let mut pos = start + 2;
    if pos >= bytes.len() {
        return pos;
    }

    let mut parse_len_seg = |p: &mut usize| -> bool {
        if *p >= bytes.len() || !bytes[*p].is_ascii_digit() {
            return false;
        }
        let len_start = *p;
        let mut seg_len = 0usize;
        while *p < bytes.len() && bytes[*p].is_ascii_digit() {
            seg_len = seg_len
                .saturating_mul(10)
                .saturating_add((bytes[*p] - b'0') as usize);
            *p += 1;
        }
        if *p == len_start || seg_len == 0 || seg_len > bytes.len() - *p {
            return false;
        }
        if !push_mangled_seg(text, *p, seg_len, buf, seg_map) {
            return false;
        }
        *p += seg_len;
        true
    };

    if matches!(bytes[pos], b'1'..=b'9') {
        if !parse_len_seg(&mut pos) {
            return start + 2;
        }
        if bytes.get(pos) != Some(&b'I') {
            return pos;
        }
    }

    if !matches!(
        bytes[pos],
        b'N' | b'L' | b'Z' | b'T' | b'I' | b'S' | b'U' | b'F'
    ) {
        return pos.max(start + 2);
    }

    let mut nest_depth = 0usize;
    let mut local_scopes = 0usize;
    while pos < bytes.len() && !bytes[pos].is_ascii_whitespace() {
        match bytes[pos] {
            b'T' => {
                pos += 1;
                if matches!(bytes.get(pos), Some(b'V' | b'I' | b'S' | b'C' | b'D')) {
                    pos += 1;
                }
            }
            b'Z' => {
                local_scopes += 1;
                pos += 1;
            }
            b'L' | b'K' | b'V' | b'r' | b'R' | b'O' | b'P' | b'M' | b'_' => {
                pos += 1;
            }
            b'A' => {
                pos += 1;
                let mut d = pos;
                while d < bytes.len() && bytes[d].is_ascii_digit() {
                    d += 1;
                }
                if d < bytes.len() && bytes[d] == b'_' {
                    pos = d + 1;
                }
            }
            b'B' => {
                pos += 1;
                if bytes.get(pos).is_some_and(|b| matches!(b, b'1'..=b'9')) {
                    let mut seg_len = 0usize;
                    let mut d = pos;
                    while d < bytes.len() && bytes[d].is_ascii_digit() {
                        seg_len = seg_len
                            .saturating_mul(10)
                            .saturating_add((bytes[d] - b'0') as usize);
                        d += 1;
                    }
                    if seg_len > 0 && seg_len <= bytes.len() - d {
                        pos = d + seg_len;
                    }
                }
            }
            b'U' => {
                if bytes.get(pos + 1) == Some(&b'l') {
                    nest_depth += 1;
                    pos += 2;
                } else if bytes.get(pos + 1) == Some(&b't') {
                    pos += 2;
                    while pos < bytes.len() && bytes[pos].is_ascii_digit() {
                        pos += 1;
                    }
                    if bytes.get(pos) == Some(&b'_') {
                        pos += 1;
                    }
                } else {
                    pos += 1;
                }
            }
            b'N' | b'I' | b'F' | b'J' => {
                nest_depth += 1;
                pos += 1;
            }
            b'E' => {
                pos += 1;
                if nest_depth > 0 {
                    nest_depth -= 1;
                    if nest_depth == 0 && local_scopes == 0 {
                        break;
                    }
                } else if local_scopes > 0 {
                    local_scopes -= 1;
                } else {
                    break;
                }
            }
            b'1'..=b'9' => {
                if !parse_len_seg(&mut pos) {
                    break;
                }
            }
            b'S' => {
                pos += 1;
                if bytes.get(pos) == Some(&b'_') {
                    pos += 1;
                } else if bytes
                    .get(pos)
                    .is_some_and(|b| b.is_ascii_digit() || b.is_ascii_uppercase())
                {
                    while pos < bytes.len()
                        && (bytes[pos].is_ascii_digit() || bytes[pos].is_ascii_uppercase())
                    {
                        pos += 1;
                    }
                    if bytes.get(pos) == Some(&b'_') {
                        pos += 1;
                    }
                } else if pos < bytes.len() {
                    pos += 1;
                }
            }
            b'C' if matches!(bytes.get(pos + 1), Some(b'0'..=b'9')) => {
                pos += 2;
            }
            b'D' => {
                if matches!(bytes.get(pos + 1), Some(b'0'..=b'9')) {
                    pos += 2;
                } else if matches!(bytes.get(pos + 1), Some(b't' | b'T')) {
                    nest_depth += 1;
                    pos += 2;
                } else {
                    pos += 1;
                }
            }
            b'a'..=b'z' => {
                pos += 1;
            }
            _ => break,
        }
    }
    pos.max(start + 2)
}

pub(crate) fn build_mangled_segments_buf(text: &str) -> (String, Vec<(usize, usize, usize)>) {
    let mut buf = String::new();
    let mut seg_map = Vec::new();
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i + 2 < bytes.len() {
        if bytes[i] == b'_'
            && (bytes[i + 1] == b'R' || bytes[i + 1] == b'Z')
            && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric())
        {
            let next_i = if bytes[i + 1] == b'R' {
                extract_v0_segments(text, bytes, i, &mut buf, &mut seg_map)
            } else {
                extract_itanium_segments(text, bytes, i, &mut buf, &mut seg_map)
            };
            i = next_i.max(i + 2);
        } else {
            i += 1;
        }
    }
    (buf, seg_map)
}

pub(crate) fn map_mangled_match(
    seg_map: &[(usize, usize, usize)],
    s: usize,
    e: usize,
) -> Option<(usize, usize)> {
    let idx = seg_map
        .partition_point(|&(bs, _, _)| bs <= s)
        .checked_sub(1)?;
    let (bs, be, orig_s) = seg_map[idx];
    if s >= bs && e <= be {
        Some((orig_s + (s - bs), orig_s + (e - bs)))
    } else {
        None
    }
}

pub(crate) fn split_camel_and_hash_with_map(text: &str) -> (String, Vec<usize>) {
    let bytes = text.as_bytes();
    let mut split_text = String::with_capacity(text.len() + 32);
    let mut orig_map = Vec::with_capacity(text.len() + 33);

    if text.is_ascii() {
        let mut split_bytes = Vec::with_capacity(text.len() + 32);
        for idx in 0..bytes.len() {
            let cur = bytes[idx];
            let insert_space = if idx > 0 {
                let prev = bytes[idx - 1];
                (prev.is_ascii_lowercase() && cur.is_ascii_uppercase())
                    || (prev.is_ascii_uppercase()
                        && cur.is_ascii_uppercase()
                        && bytes.get(idx + 1).is_some_and(u8::is_ascii_lowercase))
                    || (prev.is_ascii_alphabetic()
                        && cur.is_ascii_digit()
                        && (is_rust_legacy_hash_suffix(bytes, idx)
                            || is_trailing_digit_run(bytes, idx)))
            } else {
                false
            };
            if insert_space {
                split_bytes.push(b' ');
                orig_map.push(idx);
            }
            split_bytes.push(cur);
            orig_map.push(idx);
        }
        orig_map.push(text.len());
        let split_str = String::from_utf8(split_bytes).unwrap_or_else(|_| text.to_string());
        return (split_str, orig_map);
    }

    let mut prev_byte: Option<u8> = None;
    for (idx, ch) in text.char_indices() {
        let cur_ascii = if ch.is_ascii() { Some(ch as u8) } else { None };
        let next_ascii = bytes.get(idx + ch.len_utf8()).copied();

        let insert_space = match (prev_byte, cur_ascii, next_ascii) {
            (Some(p), Some(c), _) if p.is_ascii_lowercase() && c.is_ascii_uppercase() => true,
            (Some(p), Some(c), Some(n))
                if p.is_ascii_uppercase() && c.is_ascii_uppercase() && n.is_ascii_lowercase() =>
            {
                true
            }
            (Some(p), Some(c), _)
                if p.is_ascii_alphabetic()
                    && c.is_ascii_digit()
                    && (is_rust_legacy_hash_suffix(bytes, idx)
                        || is_trailing_digit_run(bytes, idx)) =>
            {
                true
            }
            _ => false,
        };

        if insert_space {
            split_text.push(' ');
            orig_map.push(idx);
        }
        split_text.push(ch);
        for k in 0..ch.len_utf8() {
            orig_map.push(idx + k);
        }
        prev_byte = cur_ascii;
    }
    orig_map.push(text.len());
    (split_text, orig_map)
}

pub(crate) fn split_binary_boundaries_with_map(text: &str) -> (String, Vec<usize>) {
    let bytes = text.as_bytes();
    let mut split_text = String::with_capacity(text.len() + 32);
    let mut orig_map = Vec::with_capacity(text.len() + 33);

    if text.is_ascii() {
        let mut split_bytes = Vec::with_capacity(text.len() + 32);
        for idx in 0..bytes.len() {
            let cur = bytes[idx];
            let insert_space = if idx > 0 {
                let prev = bytes[idx - 1];
                (prev.is_ascii_lowercase() && cur.is_ascii_uppercase())
                    || (prev.is_ascii_uppercase()
                        && cur.is_ascii_uppercase()
                        && bytes.get(idx + 1).is_some_and(u8::is_ascii_lowercase))
                    || (prev.is_ascii_digit() && cur.is_ascii_uppercase())
                    || (prev.is_ascii_alphabetic()
                        && cur.is_ascii_digit()
                        && (is_rust_legacy_hash_suffix(bytes, idx)
                            || is_trailing_digit_run(bytes, idx)))
            } else {
                false
            };
            if insert_space {
                split_bytes.push(b' ');
                orig_map.push(idx);
            }
            split_bytes.push(cur);
            orig_map.push(idx);
        }
        orig_map.push(text.len());
        let split_str = String::from_utf8(split_bytes).unwrap_or_else(|_| text.to_string());
        return (split_str, orig_map);
    }

    let mut prev_byte: Option<u8> = None;
    for (idx, ch) in text.char_indices() {
        let cur_ascii = if ch.is_ascii() { Some(ch as u8) } else { None };
        let next_ascii = bytes.get(idx + ch.len_utf8()).copied();

        let insert_space = match (prev_byte, cur_ascii, next_ascii) {
            (Some(p), Some(c), _) if p.is_ascii_lowercase() && c.is_ascii_uppercase() => true,
            (Some(p), Some(c), Some(n))
                if p.is_ascii_uppercase() && c.is_ascii_uppercase() && n.is_ascii_lowercase() =>
            {
                true
            }
            (Some(p), Some(c), _) if p.is_ascii_digit() && c.is_ascii_uppercase() => true,
            (Some(p), Some(c), _)
                if p.is_ascii_alphabetic()
                    && c.is_ascii_digit()
                    && (is_rust_legacy_hash_suffix(bytes, idx)
                        || is_trailing_digit_run(bytes, idx)) =>
            {
                true
            }
            _ => false,
        };

        if insert_space {
            split_text.push(' ');
            orig_map.push(idx);
        }
        split_text.push(ch);
        for k in 0..ch.len_utf8() {
            orig_map.push(idx + k);
        }
        prev_byte = cur_ascii;
    }
    orig_map.push(text.len());
    (split_text, orig_map)
}
pub(crate) fn has_camel_boundary(text: &str) -> bool {
    let b = text.as_bytes();
    for i in 1..b.len() {
        if b[i - 1].is_ascii_lowercase() && b[i].is_ascii_uppercase() {
            return true;
        }
        if i + 1 < b.len()
            && b[i - 1].is_ascii_uppercase()
            && b[i].is_ascii_uppercase()
            && b[i + 1].is_ascii_lowercase()
        {
            return true;
        }
    }
    false
}

pub(crate) fn split_camel_and_trailing_digits_with_map(text: &str) -> (String, Vec<usize>) {
    let bytes = text.as_bytes();
    let mut split_text = String::with_capacity(text.len() + 16);
    let mut orig_map = Vec::with_capacity(text.len() + 17);

    let mut prev_byte: Option<u8> = None;
    for (idx, ch) in text.char_indices() {
        let cur_ascii = if ch.is_ascii() { Some(ch as u8) } else { None };
        let next_ascii = bytes.get(idx + ch.len_utf8()).copied();

        let insert_space = match (prev_byte, cur_ascii, next_ascii) {
            (Some(p), Some(c), _) if p.is_ascii_lowercase() && c.is_ascii_uppercase() => true,
            (Some(p), Some(c), Some(n))
                if p.is_ascii_uppercase() && c.is_ascii_uppercase() && n.is_ascii_lowercase() =>
            {
                true
            }
            (Some(p), Some(c), _)
                if p.is_ascii_alphabetic()
                    && c.is_ascii_digit()
                    && is_trailing_digit_run(bytes, idx) =>
            {
                true
            }
            _ => false,
        };

        if insert_space {
            split_text.push(' ');
            orig_map.push(idx);
        }
        split_text.push(ch);
        for k in 0..ch.len_utf8() {
            orig_map.push(idx + k);
        }
        prev_byte = cur_ascii;
    }
    orig_map.push(text.len());
    (split_text, orig_map)
}

pub(crate) fn expand_ident_around(text: &str, m_start: usize, m_end: usize) -> &str {
    let b = text.as_bytes();
    let mut s = m_start;
    while s > 0 && (b[s - 1].is_ascii_alphanumeric() || b[s - 1] == b'_') {
        s -= 1;
    }
    let mut e = m_end;
    while e < b.len() && (b[e].is_ascii_alphanumeric() || b[e] == b'_') {
        e += 1;
    }
    &text[s..e]
}

pub(crate) fn should_skip_benign_match(
    rule_id: &str,
    text: &str,
    m_start: usize,
    m_end: usize,
    matched: &str,
) -> bool {
    let norm: String = matched
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .flat_map(|c| c.to_lowercase())
        .collect();

    if (rule_id == "R4-CRED-02" || rule_id == "R4-LEGACY-30") && norm == "netpass" {
        let after = text[m_end..].trim_start_matches(['-', '_', ' ']);
        let after_lower = after.to_ascii_lowercase();
        for kw in ["through", "thru"] {
            if let Some(rest) = after_lower.strip_prefix(kw)
                && (rest.is_empty() || !rest.as_bytes()[0].is_ascii_alphanumeric())
            {
                return true;
            }
        }
    }

    if rule_id == "R4-API-CRED-06" && norm == "syskey" {
        let orig_ident = expand_ident_around(text, m_start, m_end);
        let full_ident = orig_ident.to_ascii_lowercase();
        const UI_SYSKEY_EXACT: &[&str] = &[
            "handle_sys_key",
            "handlesyskey",
            "handle_syskey",
            "on_sys_key",
            "onsyskey",
            "on_syskey",
            "wm_syskey",
            "wm_syskeydown",
            "wm_syskeyup",
            "wm_syskeychar",
            "wm_sysdeadchar",
            "wmsyskeydown",
            "wmsyskeyup",
            "sys_key_down",
            "syskeydown",
            "sys_key_up",
            "syskeyup",
            "sys_key_event",
            "syskeyevent",
            "sys_key_code",
            "syskeycode",
            "sys_key_press",
            "syskeypress",
            "sys_key_char",
            "syskeychar",
            "translate_sys_key",
            "translatesyskey",
            "process_sys_key",
            "processsyskey",
            "dispatch_sys_key",
            "dispatchsyskey",
        ];
        let is_exact_ui_syskey = UI_SYSKEY_EXACT.contains(&full_ident.as_str());
        let is_mangled_ui_syskey = (orig_ident.starts_with("_R") || orig_ident.starts_with("_Z"))
            && {
                let (mbuf, _) = build_mangled_segments_buf(orig_ident);
                let has_winsafe_traits = mbuf.split_whitespace().any(|s| s == "winsafe")
                    && mbuf.split_whitespace().any(|s| s == "traits");
                let from_gui_crate = mbuf.split_whitespace().any(|s| {
                    let sl = s.to_ascii_lowercase();
                    sl == "winsafe"
                        || sl.ends_with("_win32")
                        || sl.ends_with("-win32")
                        || sl.starts_with("winctl2rust")
                        || sl.starts_with("guap_gui")
                });
                from_gui_crate
                    && !mbuf.is_empty()
                    && mbuf
                        .split_whitespace()
                        .any(|seg| UI_SYSKEY_EXACT.contains(&seg.to_ascii_lowercase().as_str()))
                    && !mbuf.split_whitespace().any(|seg| {
                        !(has_winsafe_traits
                            && (seg.eq_ignore_ascii_case("msgsend")
                                || seg.eq_ignore_ascii_case("msgsendrecv")))
                            && has_syskey_offensive_context(seg)
                    })
            };
        if (is_exact_ui_syskey || is_mangled_ui_syskey)
            && !has_syskey_offensive_context(&full_ident)
            && !has_syskey_offensive_context(text)
        {
            return true;
        }
    }

    if rule_id == "R4-LEGACY-32" && norm == "windowsmail" {
        let full_ident = expand_ident_around(text, m_start, m_end).to_ascii_lowercase();
        let is_header_parser = [
            "windows_mail_header",
            "windowsmailheader",
            "windows_mail_subject",
            "windows_mail_from",
            "windows_mail_to",
            "windows_mail_date",
            "windows_mail_mime",
        ]
        .iter()
        .any(|pat| full_ident.contains(pat));
        let line_lower = text.to_ascii_lowercase();
        let is_cmd_or_cred = line_lower.contains("#[command")
            || line_lower.contains("tool_id")
            || line_lower.contains("command_id")
            || line_lower.contains("\"name\"")
            || line_lower.contains("pass")
            || line_lower.contains("dump");
        if is_header_parser && !is_cmd_or_cred {
            return true;
        }
    }

    false
}
pub(crate) fn has_syskey_offensive_context(text: &str) -> bool {
    let cleaned_storage;
    let scan_text = if text.contains("7winsafe") || text.contains("winsafe::") {
        cleaned_storage = text
            .replace("6traits11MsgSendRecv", "")
            .replace("6traits7MsgSend", "")
            .replace("traits::MsgSendRecv", "")
            .replace("traits::MsgSend", "");
        cleaned_storage.as_str()
    } else {
        text
    };
    let lower = scan_text.to_ascii_lowercase();
    if [
        "bootkey", "boot_key", "secret", "decrypt", "dump", "steal", "extract", "exfil", "fetch",
        "retrieve", "grab", "harvest", "leak", "recover", "upload", "transmit", "decode",
    ]
    .iter()
    .any(|kw| lower.contains(kw))
    {
        return true;
    }
    let mut raw_tokens: Vec<String> = Vec::new();
    let mut cur = String::new();
    let bytes = scan_text.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if !b.is_ascii_alphabetic() {
            if !cur.is_empty() {
                raw_tokens.push(std::mem::take(&mut cur));
            }
            continue;
        }
        if i > 0 && bytes[i - 1].is_ascii_alphabetic() {
            let prev = bytes[i - 1];
            let camel = (prev.is_ascii_lowercase() && b.is_ascii_uppercase())
                || (prev.is_ascii_uppercase()
                    && b.is_ascii_uppercase()
                    && bytes.get(i + 1).is_some_and(u8::is_ascii_lowercase));
            if camel && !cur.is_empty() {
                raw_tokens.push(std::mem::take(&mut cur));
            }
        }
        cur.push((b as char).to_ascii_lowercase());
    }
    if !cur.is_empty() {
        raw_tokens.push(cur);
    }
    raw_tokens.iter().any(|tok| {
        matches!(
            tok.as_str(),
            "sam"
                | "security"
                | "lsa"
                | "rc4"
                | "hive"
                | "copy"
                | "send"
                | "read"
                | "write"
                | "log"
                | "print"
                | "emit"
                | "save"
                | "export"
                | "collect"
                | "siphon"
                | "capture"
                | "sniff"
                | "scrape"
                | "store"
                | "persist"
                | "get"
                | "put"
                | "post"
                | "parse"
                | "obtain"
                | "acquire"
                | "pull"
        )
    })
}
