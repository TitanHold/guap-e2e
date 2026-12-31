use super::*;

pub(crate) fn is_known_windows_system_dll(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.starts_with("api-ms-win-")
        || matches!(
            lower.as_str(),
            "advapi32.dll"
                | "bcrypt.dll"
                | "bcryptprimitives.dll"
                | "cfgmgr32.dll"
                | "combase.dll"
                | "comctl32.dll"
                | "comdlg32.dll"
                | "crypt32.dll"
                | "d2d1.dll"
                | "d3d11.dll"
                | "dbghelp.dll"
                | "dwmapi.dll"
                | "dxgi.dll"
                | "gdi32.dll"
                | "imm32.dll"
                | "iphlpapi.dll"
                | "kernel32.dll"
                | "kernelbase.dll"
                | "libgcc_s_dw2-1.dll"
                | "mfplat.dll"
                | "msi.dll"
                | "msimg32.dll"
                | "ntdll.dll"
                | "ole32.dll"
                | "oleaut32.dll"
                | "powrprof.dll"
                | "propsys.dll"
                | "psapi.dll"
                | "rpcrt4.dll"
                | "secur32.dll"
                | "setupapi.dll"
                | "shell32.dll"
                | "shlwapi.dll"
                | "thumbcache.dll"
                | "user32.dll"
                | "userenv.dll"
                | "uxtheme.dll"
                | "version.dll"
                | "wininet.dll"
                | "winmm.dll"
                | "wlanapi.dll"
                | "ws2_32.dll"
        )
}

pub(crate) struct PeSecHdr {
    pub(crate) virtual_size: u32,
    pub(crate) virtual_addr: u32,
    pub(crate) raw_size: u32,
    pub(crate) raw_ptr: u32,
    pub(crate) characteristics: u32,
}

pub(crate) fn rva_to_file_off(secs: &[PeSecHdr], rva: u32) -> Option<u64> {
    for s in secs {
        let span = s.raw_size.max(s.virtual_size);
        if rva >= s.virtual_addr && rva < s.virtual_addr.saturating_add(span) {
            let off = rva - s.virtual_addr;
            if off < s.raw_size {
                return Some(s.raw_ptr as u64 + off as u64);
            }
        }
    }
    None
}

pub(crate) fn read_u16_le(b: &[u8], off: usize) -> Option<u16> {
    b.get(off..off + 2).map(|s| u16::from_le_bytes([s[0], s[1]]))
}

pub(crate) fn read_u32_le(b: &[u8], off: usize) -> Option<u32> {
    b.get(off..off + 4)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

pub(crate) fn read_u64_le(b: &[u8], off: usize) -> Option<u64> {
    b.get(off..off + 8)
        .map(|s| u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]))
}

pub(crate) fn read_cstr_at(f: &mut File, file_len: u64, off: u64, max_len: usize) -> Option<Vec<u8>> {
    if off >= file_len {
        return None;
    }
    f.seek(SeekFrom::Start(off)).ok()?;
    let to_read = usize::try_from(file_len - off).unwrap_or(max_len).min(max_len);
    let mut buf = vec![0u8; to_read];
    f.read_exact(&mut buf).ok()?;
    if let Some(nul) = buf.iter().position(|&c| c == 0) {
        buf.truncate(nul);
    }
    Some(buf)
}

pub(crate) fn pe_has_non_winsafe_wpm_call_sites(bin_path: &Path) -> Result<bool> {
    const MAX_PE_HEADER_READ: usize = 1024 * 1024;
    let mut f = File::open(bin_path)?;
    let file_len = f.metadata()?.len();
    if file_len < 0x100 {
        // Fail closed: cannot verify a truncated/non-PE binary importing WriteProcessMemory.
        return Ok(true);
    }
    let hdr_read_len = usize::try_from(file_len).unwrap_or(16384).min(16384);
    let mut hdr = vec![0u8; hdr_read_len];
    f.read_exact(&mut hdr)?;
    if &hdr[0..2] != b"MZ" {
        return Ok(true);
    }
    let Some(e_lfanew) = read_u32_le(&hdr, 0x3C) else {
        return Ok(true);
    };
    let pe_off = e_lfanew as usize;
    if e_lfanew < 0x40
        || (pe_off as u64)
            .checked_add(24)
            .is_none_or(|end| end > file_len || end > MAX_PE_HEADER_READ as u64)
    {
        return Ok(true);
    }
    if pe_off + 24 > hdr.len() {
        let prev_len = hdr.len();
        let needed = pe_off + 24;
        hdr.resize(needed, 0);
        f.seek(SeekFrom::Start(prev_len as u64))?;
        f.read_exact(&mut hdr[prev_len..needed])?;
    }
    if &hdr[pe_off..pe_off + 4] != b"PE\0\0" {
        return Ok(true);
    }
    let coff_off = pe_off + 4;
    let machine = read_u16_le(&hdr, coff_off).unwrap_or(0);
    if machine != 0x8664 {
        // Fail closed on non-x86_64 binaries (e.g. ARM64, x86) whose call sites we cannot disassemble.
        return Ok(true);
    }
    let num_sections = read_u16_le(&hdr, coff_off + 2).unwrap_or(0) as usize;
    let sym_off = read_u32_le(&hdr, coff_off + 8).unwrap_or(0);
    let num_syms = read_u32_le(&hdr, coff_off + 12).unwrap_or(0);
    let opt_hdr_size = read_u16_le(&hdr, coff_off + 16).unwrap_or(0) as usize;
    let opt_off = coff_off + 20;
    let sec_tbl_off = opt_off + opt_hdr_size;
    let Some(sec_tbl_bytes) = num_sections.checked_mul(40) else {
        return Ok(true);
    };
    let Some(sec_tbl_end) = sec_tbl_off.checked_add(sec_tbl_bytes) else {
        return Ok(true);
    };
    if opt_hdr_size < 128 || (sec_tbl_end as u64) > file_len || sec_tbl_end > MAX_PE_HEADER_READ {
        return Ok(true);
    }
    if sec_tbl_end > hdr.len() {
        let prev_len = hdr.len();
        hdr.resize(sec_tbl_end, 0);
        f.seek(SeekFrom::Start(prev_len as u64))?;
        f.read_exact(&mut hdr[prev_len..sec_tbl_end])?;
    }
    if read_u16_le(&hdr, opt_off).unwrap_or(0) != 0x020B {
        return Ok(true);
    }
    let image_base = read_u64_le(&hdr, opt_off + 24).unwrap_or(0);
    let num_dd = read_u32_le(&hdr, opt_off + 108).unwrap_or(0);
    if num_dd < 2 {
        return Ok(true);
    }
    let import_rva = read_u32_le(&hdr, opt_off + 120).unwrap_or(0);
    if import_rva == 0 {
        return Ok(true);
    }
    let (reloc_rva, reloc_sz) = if num_dd >= 6 {
        (
            read_u32_le(&hdr, opt_off + 152).unwrap_or(0),
            read_u32_le(&hdr, opt_off + 156).unwrap_or(0),
        )
    } else {
        (0, 0)
    };

    let mut secs = Vec::with_capacity(num_sections);
    for i in 0..num_sections {
        let so = sec_tbl_off + i * 40;
        secs.push(PeSecHdr {
            virtual_size: read_u32_le(&hdr, so + 8).unwrap_or(0),
            virtual_addr: read_u32_le(&hdr, so + 12).unwrap_or(0),
            raw_size: read_u32_le(&hdr, so + 16).unwrap_or(0),
            raw_ptr: read_u32_le(&hdr, so + 20).unwrap_or(0),
            characteristics: read_u32_le(&hdr, so + 36).unwrap_or(0),
        });
    }

    let Some(imp_file_off) = rva_to_file_off(&secs, import_rva) else {
        return Ok(true);
    };
    let mut wpm_iat_rva: Option<u32> = None;
    let mut wpm_hint_name_rva: Option<u32> = None;
    let mut desc_idx = 0u64;
    loop {
        let desc_off = imp_file_off + desc_idx * 20;
        if desc_off + 20 > file_len {
            break;
        }
        f.seek(SeekFrom::Start(desc_off))?;
        let mut d = [0u8; 20];
        f.read_exact(&mut d)?;
        let oft = read_u32_le(&d, 0).unwrap_or(0);
        let name_rva = read_u32_le(&d, 12).unwrap_or(0);
        let ft = read_u32_le(&d, 16).unwrap_or(0);
        if oft == 0 && name_rva == 0 && ft == 0 {
            break;
        }
        let lookup_rva = if oft != 0 { oft } else { ft };
        if let Some(mut lt_off) = rva_to_file_off(&secs, lookup_rva) {
            let mut slot = 0u32;
            while lt_off + 8 <= file_len && slot < 65536 {
                f.seek(SeekFrom::Start(lt_off))?;
                let mut eb = [0u8; 8];
                f.read_exact(&mut eb)?;
                let entry = read_u64_le(&eb, 0).unwrap_or(0);
                if entry == 0 {
                    break;
                }
                if (entry & (1u64 << 63)) == 0 {
                    let hn_rva = (entry & 0x7FFF_FFFF) as u32;
                    if let Some(hn_off) = rva_to_file_off(&secs, hn_rva)
                        && let Some(cname) = read_cstr_at(&mut f, file_len, hn_off + 2, 64)
                        && cname.as_slice() == b"WriteProcessMemory"
                    {
                        wpm_iat_rva = Some(ft.saturating_add(slot.saturating_mul(8)));
                        wpm_hint_name_rva = Some(hn_rva.saturating_add(2));
                        break;
                    }
                }
                lt_off += 8;
                slot += 1;
            }
        }
        if wpm_iat_rva.is_some() {
            break;
        }
        desc_idx += 1;
        if desc_idx > 4096 {
            break;
        }
    }

    let Some(wpm_iat_rva) = wpm_iat_rva else {
        return Ok(true);
    };

    let mut wpm_thunk_rva: Option<u32> = None;
    let mut winsafe_wpm_ranges: Vec<(u32, u32)> = Vec::new();
    let has_symtab = sym_off != 0 && num_syms > 0;
    if !has_symtab {
        return Ok(true);
    }

    let sym_bytes_len = (num_syms as u64).saturating_mul(18);
    let str_tbl_off = (sym_off as u64).saturating_add(sym_bytes_len);
    if str_tbl_off + 4 <= file_len {
        f.seek(SeekFrom::Start(str_tbl_off))?;
        let mut sz_b = [0u8; 4];
        f.read_exact(&mut sz_b)?;
        let str_tbl_size = u32::from_le_bytes(sz_b) as u64;
        let capped_str_size = str_tbl_size.min(file_len - str_tbl_off).min(128 * 1024 * 1024) as usize;
        let mut str_tbl = vec![0u8; capped_str_size];
        if capped_str_size >= 4 {
            f.seek(SeekFrom::Start(str_tbl_off))?;
            f.read_exact(&mut str_tbl)?;
        }

        let mut text_syms: Vec<(u32, Option<String>)> = Vec::new();
        let mut wpm_winsafe_starts: Vec<u32> = Vec::new();
        f.seek(SeekFrom::Start(sym_off as u64))?;
        let mut sym_rec = [0u8; 18];
        let mut idx = 0u32;
        while idx < num_syms {
            if f.read_exact(&mut sym_rec).is_err() {
                break;
            }
            let aux = sym_rec[17] as u32;
            let sec_num = i16::from_le_bytes([sym_rec[12], sym_rec[13]]);
            let val = read_u32_le(&sym_rec, 8).unwrap_or(0);
            if sec_num > 0 && ((sec_num as usize) <= secs.len()) {
                let sec = &secs[(sec_num - 1) as usize];
                if (sec.characteristics & 0x20) != 0 {
                    let rva = sec.virtual_addr.saturating_add(val);
                    let name_bytes: &[u8] = if read_u32_le(&sym_rec, 0) == Some(0) {
                        let soff = read_u32_le(&sym_rec, 4).unwrap_or(0) as usize;
                        if soff < str_tbl.len() {
                            let rem = &str_tbl[soff..];
                            let nul = rem.iter().position(|&b| b == 0).unwrap_or(rem.len());
                            &rem[..nul]
                        } else {
                            b""
                        }
                    } else {
                        let raw = &sym_rec[0..8];
                        let nul = raw.iter().position(|&b| b == 0).unwrap_or(8);
                        &raw[..nul]
                    };
                    let name_s = String::from_utf8_lossy(name_bytes);
                    let keep_name = if name_s == "WriteProcessMemory" {
                        wpm_thunk_rva = Some(rva);
                        Some(name_s.into_owned())
                    } else if is_v0_crate_root_winsafe_hprocess(&name_s) && !name_s.starts_with("_RNC") {
                        wpm_winsafe_starts.push(rva);
                        Some(name_s.into_owned())
                    } else {
                        None
                    };
                    text_syms.push((rva, keep_name));
                }
            }
            if aux > 0 {
                let skip = (aux as i64).saturating_mul(18);
                let _ = f.seek(SeekFrom::Current(skip));
            }
            idx = idx.saturating_add(1 + aux);
        }

        text_syms.sort_unstable_by_key(|(rva, _)| *rva);
        for start_rva in wpm_winsafe_starts {
            let end_rva = text_syms
                .iter()
                .find(|(rva, _)| *rva > start_rva)
                .map(|(rva, _)| *rva)
                .unwrap_or_else(|| start_rva.saturating_add(4096));
            winsafe_wpm_ranges.push((start_rva, end_rva));
        }
    }

    if winsafe_wpm_ranges.is_empty() {
        return Ok(true);
    }

    let targets_any_wpm_addr = |tgt: u32| -> bool {
        tgt == wpm_iat_rva
            || wpm_thunk_rva.is_some_and(|t| tgt == t)
            || winsafe_wpm_ranges.iter().any(|&(ws, we)| tgt >= ws && tgt < we)
    };

    if reloc_rva != 0
        && reloc_sz >= 8
        && let Some(reloc_off) = rva_to_file_off(&secs, reloc_rva)
        && reloc_off + (reloc_sz as u64) <= file_len
    {
        let mut rbuf = vec![0u8; (reloc_sz as usize).min(16 * 1024 * 1024)];
        f.seek(SeekFrom::Start(reloc_off))?;
        f.read_exact(&mut rbuf)?;
        let mut rpos = 0usize;
        while rpos + 8 <= rbuf.len() {
            let page_rva = read_u32_le(&rbuf, rpos).unwrap_or(0);
            let block_sz = read_u32_le(&rbuf, rpos + 4).unwrap_or(0) as usize;
            if block_sz < 8 || rpos + block_sz > rbuf.len() {
                break;
            }
            let count = (block_sz - 8) / 2;
            for k in 0..count {
                let ent = read_u16_le(&rbuf, rpos + 8 + k * 2).unwrap_or(0);
                if (ent >> 12) == 10 {
                    let slot_rva = page_rva.wrapping_add((ent & 0x0FFF) as u32);
                    if let Some(slot_off) = rva_to_file_off(&secs, slot_rva)
                        && slot_off + 8 <= file_len
                    {
                        f.seek(SeekFrom::Start(slot_off))?;
                        let mut vb = [0u8; 8];
                        f.read_exact(&mut vb)?;
                        let abs_val = u64::from_le_bytes(vb);
                        if abs_val >= image_base {
                            let rel_target = abs_val - image_base;
                            if let Ok(tgt32) = u32::try_from(rel_target)
                                && targets_any_wpm_addr(tgt32)
                            {
                                return Ok(true);
                            }
                        }
                    }
                }
            }
            rpos += block_sz;
        }
    }

    let mut wpm_str_rvas: Vec<u32> = Vec::new();
    if let Some(hn) = wpm_hint_name_rva {
        wpm_str_rvas.push(hn);
    }
    let wpm_needle = b"WriteProcessMemory\0";
    let mut data_buf = vec![0u8; CHUNK_SIZE + 64];
    for sec in &secs {
        if (sec.characteristics & 0x20) != 0 || (sec.characteristics & 0x0200_0000) != 0 || sec.raw_size == 0 {
            continue;
        }
        let sec_start = sec.raw_ptr as u64;
        let sec_end = sec_start.saturating_add(sec.raw_size as u64).min(file_len);
        let mut off = sec_start;
        while off < sec_end {
            let chunk_len = usize::try_from(sec_end - off).unwrap_or(CHUNK_SIZE).min(CHUNK_SIZE);
            let read_len = usize::try_from(sec_end - off)
                .unwrap_or(chunk_len + 64)
                .min(chunk_len + 64);
            f.seek(SeekFrom::Start(off))?;
            f.read_exact(&mut data_buf[..read_len])?;
            let bytes = &data_buf[..read_len];
            let base_rva = sec
                .virtual_addr
                .saturating_add(u32::try_from(off - sec_start).unwrap_or(u32::MAX));
            for i in 0..chunk_len {
                if i + wpm_needle.len() <= read_len && &bytes[i..i + wpm_needle.len()] == wpm_needle {
                    let str_rva = base_rva.saturating_add(u32::try_from(i).unwrap_or(u32::MAX));
                    if !wpm_str_rvas.contains(&str_rva) {
                        wpm_str_rvas.push(str_rva);
                    }
                }
                if reloc_sz == 0 && i % 8 == 0 && i + 8 <= read_len {
                    let abs_val = u64::from_le_bytes([
                        bytes[i],
                        bytes[i + 1],
                        bytes[i + 2],
                        bytes[i + 3],
                        bytes[i + 4],
                        bytes[i + 5],
                        bytes[i + 6],
                        bytes[i + 7],
                    ]);
                    if abs_val >= image_base
                        && let Ok(tgt32) = u32::try_from(abs_val - image_base)
                        && targets_any_wpm_addr(tgt32)
                    {
                        return Ok(true);
                    }
                }
            }
            off += chunk_len as u64;
        }
    }

    let mut text_buf = vec![0u8; CHUNK_SIZE + 16];
    for sec in &secs {
        if (sec.characteristics & 0x20) == 0 || sec.raw_size == 0 {
            continue;
        }
        let sec_start = sec.raw_ptr as u64;
        let sec_end = sec_start.saturating_add(sec.raw_size as u64).min(file_len);
        let mut off = sec_start;
        while off < sec_end {
            let chunk_len = usize::try_from(sec_end - off).unwrap_or(CHUNK_SIZE).min(CHUNK_SIZE);
            let read_len = usize::try_from(sec_end - off)
                .unwrap_or(chunk_len + 16)
                .min(chunk_len + 16);
            f.seek(SeekFrom::Start(off))?;
            f.read_exact(&mut text_buf[..read_len])?;
            let bytes = &text_buf[..read_len];
            let base_rva = sec
                .virtual_addr
                .saturating_add(u32::try_from(off - sec_start).unwrap_or(u32::MAX));

            for i in 0..chunk_len {
                let insn_rva = base_rva.saturating_add(u32::try_from(i).unwrap_or(u32::MAX));
                let in_thunk = wpm_thunk_rva.is_some_and(|t| insn_rva >= t && insn_rva < t.saturating_add(8));
                let in_winsafe = winsafe_wpm_ranges
                    .iter()
                    .any(|&(ws, we)| insn_rva >= ws && insn_rva < we);

                if i + 6 <= read_len && bytes[i] == 0xFF && (bytes[i + 1] == 0x15 || bytes[i + 1] == 0x25) {
                    let disp = i32::from_le_bytes([bytes[i + 2], bytes[i + 3], bytes[i + 4], bytes[i + 5]]);
                    let target = insn_rva.wrapping_add(6).wrapping_add(disp as u32);
                    if target == wpm_iat_rva && !in_thunk && !in_winsafe {
                        return Ok(true);
                    }
                } else if i + 5 <= read_len && (bytes[i] == 0xE8 || bytes[i] == 0xE9) {
                    let rel = i32::from_le_bytes([bytes[i + 1], bytes[i + 2], bytes[i + 3], bytes[i + 4]]);
                    let target = insn_rva.wrapping_add(5).wrapping_add(rel as u32);
                    let targets_thunk = wpm_thunk_rva.is_some_and(|t| target == t) && !in_thunk && !in_winsafe;
                    let targets_winsafe = winsafe_wpm_ranges.iter().any(|&(ws, _)| target == ws) && !in_winsafe;
                    if targets_thunk || targets_winsafe {
                        return Ok(true);
                    }
                } else if i + 7 <= read_len
                    && (bytes[i] == 0x48 || bytes[i] == 0x4C)
                    && (bytes[i + 1] == 0x8D || bytes[i + 1] == 0x8B)
                    && (bytes[i + 2] & 0xC7) == 0x05
                {
                    let disp = i32::from_le_bytes([bytes[i + 3], bytes[i + 4], bytes[i + 5], bytes[i + 6]]);
                    let target = insn_rva.wrapping_add(7).wrapping_add(disp as u32);
                    let targets_iat = target == wpm_iat_rva && !in_thunk && !in_winsafe;
                    let targets_thunk = wpm_thunk_rva.is_some_and(|t| target == t) && !in_thunk && !in_winsafe;
                    let targets_winsafe = winsafe_wpm_ranges.iter().any(|&(ws, _)| target == ws) && !in_winsafe;
                    let targets_wpm_str = wpm_str_rvas.contains(&target) && !in_thunk && !in_winsafe;
                    if targets_iat || targets_thunk || targets_winsafe || targets_wpm_str {
                        return Ok(true);
                    }
                }
            }
            off += chunk_len as u64;
        }
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_stub_pe(
        dir: &Path,
        name: &str,
        pe_off: usize,
        machine: u16,
        opt_magic: u16,
        num_sections: u16,
    ) -> PathBuf {
        let opt_hdr_size = 240usize;
        let sec_tbl_end = pe_off + 24 + opt_hdr_size + (num_sections as usize) * 40;
        let mut buf = vec![0u8; sec_tbl_end.max(0x200)];
        buf[0..2].copy_from_slice(b"MZ");
        buf[0x3C..0x40].copy_from_slice(&u32::try_from(pe_off).unwrap().to_le_bytes());
        buf[pe_off..pe_off + 4].copy_from_slice(b"PE\0\0");
        buf[pe_off + 4..pe_off + 6].copy_from_slice(&machine.to_le_bytes());
        buf[pe_off + 6..pe_off + 8].copy_from_slice(&num_sections.to_le_bytes());
        buf[pe_off + 20..pe_off + 22].copy_from_slice(&u16::try_from(opt_hdr_size).unwrap().to_le_bytes());
        buf[pe_off + 24..pe_off + 26].copy_from_slice(&opt_magic.to_le_bytes());
        let path = dir.join(name);
        std::fs::write(&path, &buf).unwrap();
        path
    }

    #[test]
    fn pe_wpm_check_fails_closed_on_non_x86_64_or_malformed_headers() {
        let dir = tempfile::tempdir().unwrap();

        let tiny = dir.path().join("tiny.bin");
        std::fs::write(&tiny, b"MZshort").unwrap();
        assert!(pe_has_non_winsafe_wpm_call_sites(&tiny).unwrap());

        let non_pe = dir.path().join("non_pe.bin");
        std::fs::write(&non_pe, vec![0x7Fu8; 0x200]).unwrap();
        assert!(pe_has_non_winsafe_wpm_call_sites(&non_pe).unwrap());

        let arm64 = write_stub_pe(dir.path(), "arm64.exe", 0x80, 0xAA64, 0x020B, 1);
        assert!(pe_has_non_winsafe_wpm_call_sites(&arm64).unwrap());

        let x86 = write_stub_pe(dir.path(), "x86.exe", 0x80, 0x014C, 0x010B, 1);
        assert!(pe_has_non_winsafe_wpm_call_sites(&x86).unwrap());

        let pe32_magic = write_stub_pe(dir.path(), "pe32.exe", 0x80, 0x8664, 0x010B, 1);
        assert!(pe_has_non_winsafe_wpm_call_sites(&pe32_magic).unwrap());

        // Header > 16 KiB must still be read and fail closed when imports are missing.
        let large_hdr = write_stub_pe(dir.path(), "large_hdr.exe", 0x5000, 0x8664, 0x020B, 2);
        assert!(pe_has_non_winsafe_wpm_call_sites(&large_hdr).unwrap());

        // Header beyond MAX_PE_HEADER_READ (1 MiB) fails closed.
        let huge_path = dir.path().join("huge_hdr.exe");
        let mut huge = vec![0u8; 0x200];
        huge[0..2].copy_from_slice(b"MZ");
        huge[0x3C..0x40].copy_from_slice(&(0x20_0000u32).to_le_bytes());
        std::fs::write(&huge_path, &huge).unwrap();
        assert!(pe_has_non_winsafe_wpm_call_sites(&huge_path).unwrap());
    }
}
