use super::*;

pub(crate) fn stage_mail_nk2_file() -> anyhow::Result<TempDir> {
    let tmp = TempDir::new()?;
    let mut out = Vec::new();
    out.extend_from_slice(&0x0D0A_04BAu32.to_le_bytes());
    out.extend_from_slice(&10u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&2u32.to_le_bytes());

    let push_slot = |dst: &mut Vec<u8>, prop_type: u16, prop_id: u16, val: u64| {
        dst.extend_from_slice(&prop_type.to_le_bytes());
        dst.extend_from_slice(&prop_id.to_le_bytes());
        dst.extend_from_slice(&0u32.to_le_bytes());
        dst.extend_from_slice(&val.to_le_bytes());
    };
    let push_u16_blob = |dst: &mut Vec<u8>, s: &str| {
        let mut raw: Vec<u8> = s.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        raw.extend_from_slice(&[0u8, 0u8]);
        dst.extend_from_slice(&(raw.len() as u32).to_le_bytes());
        dst.extend_from_slice(&raw);
    };

    for (nick, name, email, weight) in [
        (
            "Alice Vance",
            "Alice Vance",
            "alice.vance@example.org",
            500u64,
        ),
        ("Bob Chen", "Bob Chen", "bob.chen@example.org", 250u64),
    ] {
        out.extend_from_slice(&6u32.to_le_bytes());
        push_slot(&mut out, 0x001F, 0x6001, 0);
        push_slot(&mut out, 0x001F, 0x3001, 0);
        push_slot(&mut out, 0x001F, 0x3002, 0);
        push_slot(&mut out, 0x001F, 0x3003, 0);
        push_slot(&mut out, 0x0003, 0x0C15, 1);
        push_slot(&mut out, 0x0003, 0x6002, weight);
        push_u16_blob(&mut out, nick);
        push_u16_blob(&mut out, name);
        push_u16_blob(&mut out, "SMTP");
        push_u16_blob(&mut out, email);
    }

    out.extend_from_slice(&0u64.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    std::fs::write(tmp.path().join("staged_outlook.NK2"), out)?;
    Ok(tmp)
}

pub(crate) fn stage_forensics_compat_dir(
    fixtures: &MaterializedFixtures,
) -> anyhow::Result<TempDir> {
    let tmp = TempDir::new()?;
    std::fs::write(
        tmp.path().join("staged_watch.reg"),
        "Windows Registry Editor Version 5.00\r\n\r\n[HKEY_CURRENT_USER\\Software\\GUAP]\r\n\"Test\"=\"ok\"\r\n",
    )?;
    std::fs::write(
        tmp.path().join("staged_vss_catalog.json"),
        r#"[{"shadow_copy_name":"HarddiskVolumeShadowCopy1","device_object":"\\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy1","volume_name":"C:\\","created_time":"2026-11-22T14:30:00Z","snapshot_id":"{11111111-2222-3333-4444-555555555555}","originating_machine":"WORKSTATION","service_machine":"WORKSTATION","provider_id":"{b5946137-7b9f-4925-af80-51abd60b20d5}"}]"#,
    )?;
    let prev_user = tmp
        .path()
        .join("staged_previous_dir")
        .join("Users")
        .join("Test");
    std::fs::create_dir_all(&prev_user)?;
    std::fs::write(prev_user.join("sample.txt"), b"shadow copy test file\n")?;

    let wmi_raw = std::fs::read(fixtures.crash_dir.join("wmi_posture.json"))
        .context("missing wmi_posture.json for security_center staging")?;
    let wmi_val: Value = serde_json::from_slice(&wmi_raw)?;
    let sc2 = wmi_val
        .get("security_center2")
        .context("wmi_posture.json missing security_center2")?;
    std::fs::write(
        tmp.path().join("staged_security_center2.json"),
        serde_json::to_vec_pretty(sc2)?,
    )?;
    std::fs::write(
        tmp.path().join("staged_SRUDB.dat"),
        build_staged_srudb_ese(),
    )?;
    std::fs::write(
        tmp.path().join("staged_DataStore.edb"),
        build_staged_datastore_ese(),
    )?;
    Ok(tmp)
}

pub(crate) fn ese_encode_record(fixed_cols: &[(u16, &[u8])], var_cols: &[(u16, &[u8])]) -> Vec<u8> {
    let fid_fixed_last = fixed_cols.iter().map(|(id, _)| *id).max().unwrap_or(0) as u8;
    let fid_var_last = var_cols.iter().map(|(id, _)| *id).max().unwrap_or(127) as u8;
    let mut out = vec![0u8; 4];
    for (_, bytes) in fixed_cols {
        out.extend_from_slice(bytes);
    }
    if fid_fixed_last > 0 {
        let bmp_len = (fid_fixed_last as usize).div_ceil(8);
        out.resize(out.len() + bmp_len, 0);
    }
    let cb_var = out.len() as u16;
    out[0] = fid_fixed_last;
    out[1] = fid_var_last;
    out[2..4].copy_from_slice(&cb_var.to_le_bytes());

    if fid_var_last >= 128 {
        let var_count = (fid_var_last - 127) as usize;
        let tbl_start = out.len();
        out.resize(tbl_start + var_count * 2, 0);
        let mut var_data = Vec::new();
        for i in 0..var_count {
            let fid = 128 + i as u16;
            let word = if let Some((_, bytes)) = var_cols.iter().find(|(id, _)| *id == fid) {
                var_data.extend_from_slice(bytes);
                (var_data.len() as u16) & 0x7FFF
            } else {
                0x8000 | ((var_data.len() as u16) & 0x7FFF)
            };
            out[tbl_start + i * 2..tbl_start + i * 2 + 2].copy_from_slice(&word.to_le_bytes());
        }
        out.extend_from_slice(&var_data);
    }
    out
}

pub(crate) fn ese_msys_row(
    objid_table: i32,
    obj_type: i16,
    id: i32,
    coltyp_or_pgno: i32,
    size: i32,
    locale: i32,
    name: &str,
) -> Vec<u8> {
    let o = objid_table.to_le_bytes();
    let t = obj_type.to_le_bytes();
    let i = id.to_le_bytes();
    let c = coltyp_or_pgno.to_le_bytes();
    let s = size.to_le_bytes();
    let z4 = 0i32.to_le_bytes();
    let l = locale.to_le_bytes();
    let r1 = [0u8];
    let z2 = 0i16.to_le_bytes();
    ese_encode_record(
        &[
            (1, &o),
            (2, &t),
            (3, &i),
            (4, &c),
            (5, &s),
            (6, &z4),
            (7, &l),
            (8, &r1),
            (9, &z2),
            (10, &z4),
            (11, &z2),
        ],
        &[(128, name.as_bytes())],
    )
}

pub(crate) fn ese_write_leaf_page(
    buf: &mut [u8],
    pgno: u32,
    objid_fdp: u32,
    flags: u32,
    records: &[Vec<u8>],
) {
    let ps = 4096usize;
    let start = (pgno as usize + 1) * ps;
    let page = &mut buf[start..start + ps];
    page.fill(0);
    let tag_count = records.len() + 1;
    page[24..28].copy_from_slice(&objid_fdp.to_le_bytes());
    page[34..36].copy_from_slice(&(tag_count as u16).to_le_bytes());
    page[36..40].copy_from_slice(&flags.to_le_bytes());

    let mut cur = 40usize;
    let write_tag = |dst: &mut [u8], itag: usize, rel_off: usize, sz: usize| {
        let pos = ps - 4 * (itag + 1);
        dst[pos..pos + 2].copy_from_slice(&(sz as u16).to_le_bytes());
        dst[pos + 2..pos + 4].copy_from_slice(&(rel_off as u16).to_le_bytes());
    };
    write_tag(page, 0, 0, 16);
    cur += 16;

    for (idx, rec) in records.iter().enumerate() {
        let rel = cur - 40;
        let key = (idx as u32 + 1).to_be_bytes();
        page[cur..cur + 2].copy_from_slice(&4u16.to_le_bytes());
        page[cur + 2..cur + 6].copy_from_slice(&key);
        page[cur + 6..cur + 6 + rec.len()].copy_from_slice(rec);
        let sz = 6 + rec.len();
        write_tag(page, idx + 1, rel, sz);
        cur += sz;
    }
    let ib_mic_free = (cur - 40) as u16;
    let cb_free = (ps - tag_count * 4 - cur) as u16;
    page[28..30].copy_from_slice(&cb_free.to_le_bytes());
    page[32..34].copy_from_slice(&ib_mic_free.to_le_bytes());
}

pub(crate) fn ese_finalize_db(total_logical_pages: u32) -> Vec<u8> {
    let ps = 4096usize;
    let mut buf = vec![0u8; (total_logical_pages as usize + 2) * ps];
    let hdr = &mut buf[0..ps];
    hdr[4..8].copy_from_slice(&0x89AB_CDEFu32.to_le_bytes());
    hdr[8..12].copy_from_slice(&0x0000_0620u32.to_le_bytes());
    hdr[0x34..0x38].copy_from_slice(&3u32.to_le_bytes());
    hdr[0xE8..0xEC].copy_from_slice(&0x17u32.to_le_bytes());
    hdr[0xEC..0xF0].copy_from_slice(&(ps as u32).to_le_bytes());
    let mut xor = 0x89AB_CDEFu32;
    for chunk in hdr[4..668].as_chunks::<4>().0 {
        xor ^= u32::from_le_bytes(*chunk);
    }
    hdr[0..4].copy_from_slice(&xor.to_le_bytes());
    let (h0, h1) = buf.split_at_mut(ps);
    h1[0..ps].copy_from_slice(&h0[0..ps]);
    // Space tree pages on pgno 2 and 3
    ese_write_leaf_page(&mut buf, 2, 1, 0x0023, &[]);
    ese_write_leaf_page(&mut buf, 3, 1, 0x0023, &[]);
    buf
}

pub(crate) fn utf16le_nul_bytes(s: &str) -> Vec<u8> {
    s.encode_utf16()
        .chain([0])
        .flat_map(u16::to_le_bytes)
        .collect()
}

pub(crate) fn build_staged_srudb_ese() -> Vec<u8> {
    let mut buf = ese_finalize_db(9);
    let msys = vec![
        ese_msys_row(1, 1, 10, 5, 0, 0, "SruDbIdMapTable"),
        ese_msys_row(10, 2, 1, 2, 1, 0, "IdType"),
        ese_msys_row(10, 2, 2, 4, 4, 0, "IdIndex"),
        ese_msys_row(10, 2, 128, 11, 0, 0, "IdBlob"),
        ese_msys_row(1, 1, 20, 6, 0, 0, "{973F5D5C-1D90-4944-BE8E-24B94231A174}"),
        ese_msys_row(20, 2, 1, 4, 4, 0, "AutoIncId"),
        ese_msys_row(20, 2, 2, 8, 8, 0, "TimeStamp"),
        ese_msys_row(20, 2, 3, 4, 4, 0, "AppId"),
        ese_msys_row(20, 2, 4, 4, 4, 0, "UserId"),
        ese_msys_row(20, 2, 5, 15, 8, 0, "InterfaceLuid"),
        ese_msys_row(20, 2, 6, 15, 8, 0, "L2ProfileId"),
        ese_msys_row(20, 2, 7, 4, 4, 0, "L2ProfileFlags"),
        ese_msys_row(20, 2, 8, 15, 8, 0, "BytesSent"),
        ese_msys_row(20, 2, 9, 15, 8, 0, "BytesRecvd"),
        ese_msys_row(1, 1, 30, 7, 0, 0, "{D10CA2FE-6FCF-4F6D-848E-B2E99266FA89}"),
        ese_msys_row(30, 2, 1, 8, 8, 0, "TimeStamp"),
        ese_msys_row(30, 2, 2, 4, 4, 0, "AppId"),
        ese_msys_row(30, 2, 3, 4, 4, 0, "UserId"),
        ese_msys_row(30, 2, 4, 15, 8, 0, "ForegroundCycleTime"),
        ese_msys_row(30, 2, 5, 15, 8, 0, "BackgroundCycleTime"),
        ese_msys_row(30, 2, 6, 4, 4, 0, "FaceTime"),
        ese_msys_row(30, 2, 7, 15, 8, 0, "ForegroundBytesRead"),
        ese_msys_row(30, 2, 8, 15, 8, 0, "BackgroundBytesRead"),
        ese_msys_row(30, 2, 9, 15, 8, 0, "ForegroundBytesWritten"),
        ese_msys_row(30, 2, 10, 15, 8, 0, "BackgroundBytesWritten"),
        ese_msys_row(30, 2, 11, 4, 4, 0, "ForegroundContextSwitches"),
        ese_msys_row(30, 2, 12, 4, 4, 0, "BackgroundContextSwitches"),
        ese_msys_row(1, 1, 40, 8, 0, 0, "{FEE4E14F-02A9-4550-B5CE-5FA2DA202E37}"),
        ese_msys_row(40, 2, 1, 8, 8, 0, "TimeStamp"),
        ese_msys_row(40, 2, 2, 4, 4, 0, "AppId"),
        ese_msys_row(40, 2, 3, 4, 4, 0, "UserId"),
        ese_msys_row(40, 2, 4, 15, 8, 0, "TotalEnergyConsumption"),
        ese_msys_row(40, 2, 5, 15, 8, 0, "CPUEnergyConsumption"),
        ese_msys_row(40, 2, 6, 15, 8, 0, "NetworkTailEnergyConsumption"),
        ese_msys_row(40, 2, 7, 4, 4, 0, "DisplayRequiredTime"),
        ese_msys_row(1, 1, 50, 9, 0, 0, "{DD6636C4-8929-4683-974E-22C046A43763}"),
        ese_msys_row(50, 2, 1, 8, 8, 0, "TimeStamp"),
        ese_msys_row(50, 2, 2, 4, 4, 0, "AppId"),
        ese_msys_row(50, 2, 3, 4, 4, 0, "UserId"),
        ese_msys_row(50, 2, 4, 15, 8, 0, "InterfaceLuid"),
        ese_msys_row(50, 2, 5, 15, 8, 0, "L2ProfileId"),
        ese_msys_row(50, 2, 6, 4, 4, 0, "ConnectedTime"),
        ese_msys_row(50, 2, 7, 15, 8, 0, "ConnectStartTime"),
    ];
    ese_write_leaf_page(&mut buf, 4, 2, 0x2003, &msys);

    let app_blob = utf16le_nul_bytes(r"\Device\HarddiskVolume3\Tools\forensics_sample.exe");
    let sid_blob: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0];
    let id_rows = vec![
        ese_encode_record(
            &[(1, &[0u8]), (2, &1i32.to_le_bytes())],
            &[(128, &app_blob)],
        ),
        ese_encode_record(
            &[(1, &[3u8]), (2, &2i32.to_le_bytes())],
            &[(128, &sid_blob)],
        ),
    ];
    ese_write_leaf_page(&mut buf, 5, 10, 0x2003, &id_rows);

    let ts = 45600.5f64.to_le_bytes();
    let app1 = 1i32.to_le_bytes();
    let usr2 = 2i32.to_le_bytes();
    let luid = ((6i64 << 48) | 1i64).to_le_bytes();
    let prof = 1i64.to_le_bytes();
    let z4 = 0i32.to_le_bytes();
    let net_rows = vec![ese_encode_record(
        &[
            (1, &app1),
            (2, &ts),
            (3, &app1),
            (4, &usr2),
            (5, &luid),
            (6, &prof),
            (7, &z4),
            (8, &1_048_576i64.to_le_bytes()),
            (9, &262_144i64.to_le_bytes()),
        ],
        &[],
    )];
    ese_write_leaf_page(&mut buf, 6, 20, 0x2003, &net_rows);

    let app_rows = vec![ese_encode_record(
        &[
            (1, &ts),
            (2, &app1),
            (3, &usr2),
            (4, &500_000_000i64.to_le_bytes()),
            (5, &25_000_000i64.to_le_bytes()),
            (6, &120i32.to_le_bytes()),
            (7, &65_536i64.to_le_bytes()),
            (8, &4_096i64.to_le_bytes()),
            (9, &16_384i64.to_le_bytes()),
            (10, &1_024i64.to_le_bytes()),
            (11, &320i32.to_le_bytes()),
            (12, &45i32.to_le_bytes()),
        ],
        &[],
    )];
    ese_write_leaf_page(&mut buf, 7, 30, 0x2003, &app_rows);

    let energy_rows = vec![ese_encode_record(
        &[
            (1, &ts),
            (2, &app1),
            (3, &usr2),
            (4, &10_000i64.to_le_bytes()),
            (5, &6_000i64.to_le_bytes()),
            (6, &2_000i64.to_le_bytes()),
            (7, &300i32.to_le_bytes()),
        ],
        &[],
    )];
    ese_write_leaf_page(&mut buf, 8, 40, 0x2003, &energy_rows);

    let conn_rows = vec![ese_encode_record(
        &[
            (1, &ts),
            (2, &app1),
            (3, &usr2),
            (4, &luid),
            (5, &prof),
            (6, &3600i32.to_le_bytes()),
            (7, &133_751_856_000_000_000i64.to_le_bytes()),
        ],
        &[],
    )];
    ese_write_leaf_page(&mut buf, 9, 50, 0x2003, &conn_rows);
    buf
}

pub(crate) fn build_staged_datastore_ese() -> Vec<u8> {
    let mut buf = ese_finalize_db(7);
    let msys = vec![
        ese_msys_row(1, 1, 10, 5, 0, 0, "tbHistory"),
        ese_msys_row(10, 2, 1, 4, 4, 0, "IdEvent"),
        ese_msys_row(10, 2, 2, 4, 4, 0, "Status"),
        ese_msys_row(10, 2, 3, 4, 4, 0, "Flags"),
        ese_msys_row(10, 2, 4, 4, 4, 0, "MappedResult"),
        ese_msys_row(10, 2, 5, 4, 4, 0, "UnmappedResult"),
        ese_msys_row(10, 2, 6, 8, 8, 0, "Date"),
        ese_msys_row(10, 2, 128, 9, 16, 0, "UpdateId"),
        ese_msys_row(10, 2, 129, 12, 0, 1200, "Title"),
        ese_msys_row(10, 2, 130, 12, 0, 1200, "Description"),
        ese_msys_row(10, 2, 131, 10, 0, 1200, "ClientId"),
        ese_msys_row(1, 1, 11, 6, 0, 0, "tbUpdates"),
        ese_msys_row(11, 2, 1, 4, 4, 0, "IdLocal"),
        ese_msys_row(11, 2, 2, 4, 4, 0, "RevisionNumber"),
        ese_msys_row(11, 2, 128, 9, 16, 0, "UpdateId"),
        ese_msys_row(11, 2, 129, 12, 0, 1200, "KBArticleIds"),
        ese_msys_row(1, 1, 12, 7, 0, 0, "tbUpdateLocalizedProps"),
        ese_msys_row(12, 2, 1, 4, 4, 0, "IdLocal"),
        ese_msys_row(12, 2, 128, 12, 0, 1200, "Title"),
        ese_msys_row(12, 2, 129, 12, 0, 1200, "Description"),
        ese_msys_row(12, 2, 130, 12, 0, 1200, "SupportUrl"),
    ];
    ese_write_leaf_page(&mut buf, 4, 2, 0x2003, &msys);

    let guid = [0x11u8; 16];
    let title = utf16le_nul_bytes("2026-11 Cumulative Update for Windows 11 (KB5048685)");
    let desc = utf16le_nul_bytes("Security and quality improvements.");
    let client = utf16le_nul_bytes("MoUpdateOrchestrator");
    let kb = utf16le_nul_bytes("5048685");
    let url = utf16le_nul_bytes("https://support.microsoft.com/kb/5048685");

    let hist_rows = vec![ese_encode_record(
        &[
            (1, &1i32.to_le_bytes()),
            (2, &2i32.to_le_bytes()),
            (3, &1i32.to_le_bytes()),
            (4, &0i32.to_le_bytes()),
            (5, &0i32.to_le_bytes()),
            (6, &45600.5f64.to_le_bytes()),
        ],
        &[(128, &guid), (129, &title), (130, &desc), (131, &client)],
    )];
    ese_write_leaf_page(&mut buf, 5, 10, 0x2003, &hist_rows);

    let upd_rows = vec![ese_encode_record(
        &[(1, &101i32.to_le_bytes()), (2, &1i32.to_le_bytes())],
        &[(128, &guid), (129, &kb)],
    )];
    ese_write_leaf_page(&mut buf, 6, 11, 0x2003, &upd_rows);

    let loc_rows = vec![ese_encode_record(
        &[(1, &101i32.to_le_bytes())],
        &[(128, &title), (129, &desc), (130, &url)],
    )];
    ese_write_leaf_page(&mut buf, 7, 12, 0x2003, &loc_rows);
    buf
}

pub(crate) fn effective_item_fixture_path(
    it: &ItemSpec,
    fixtures: &MaterializedFixtures,
    nk2_dir: Option<&Path>,
    forensics_dir: Option<&Path>,
) -> std::path::PathBuf {
    if it.workspace == TargetWorkspace::Mail2Rust
        && it.fixture_rel == "outlook.NK2"
        && let Some(dir) = nk2_dir
    {
        return dir.join("staged_outlook.NK2");
    }
    if it.workspace == TargetWorkspace::Forensics2Rust
        && it.fixture_rel.starts_with("staged_")
        && let Some(dir) = forensics_dir
    {
        return dir.join(it.fixture_rel);
    }
    item_fixture_path(it, fixtures)
}

pub(crate) fn stage_sys2rust_gac_root(fixtures: &MaterializedFixtures) -> anyhow::Result<TempDir> {
    let tmp = TempDir::new()?;
    let gac_dir = tmp
        .path()
        .join("Microsoft.NET")
        .join("assembly")
        .join("GAC_MSIL")
        .join("GuapDotNetFixture")
        .join("v4.0_1.2.3.4__0123456789abcdef");
    std::fs::create_dir_all(&gac_dir)?;
    let src_pe = fixtures.sys_fs_dir.join("sample_pe64_dotnet.exe");
    std::fs::copy(&src_pe, gac_dir.join("GuapDotNetFixture.dll"))?;
    Ok(tmp)
}

pub(crate) fn assert_not_clap_usage_error(
    context: &str,
    out: &crate::workspace::CommandOutput,
) -> anyhow::Result<()> {
    ensure!(
        !out.stderr.contains("unexpected argument")
            && !out.stderr.contains("unrecognized subcommand"),
        "{context}: CLI rejected argument/subcommand as unknown (clap exit {:?}): {}",
        out.exit_code,
        truncate_preview(&out.stderr, 300)
    );
    ensure!(
        out.exit_code != Some(2) || out.stderr.is_empty(),
        "{context}: unexpected clap exit code 2: {}",
        truncate_preview(&out.stderr, 300)
    );
    Ok(())
}

pub(crate) fn item_fixture_path(
    it: &ItemSpec,
    fixtures: &MaterializedFixtures,
) -> std::path::PathBuf {
    it.fixture_kind.resolve_dir(fixtures).join(it.fixture_rel)
}

pub(crate) fn build_cli_readonly_args(
    it: &ItemSpec,
    fixtures: &MaterializedFixtures,
    out_dir: Option<&Path>,
    gac_windir: Option<&Path>,
) -> anyhow::Result<Vec<String>> {
    build_cli_readonly_args_ext(it, fixtures, out_dir, gac_windir, None, None)
}

pub(crate) fn build_cli_readonly_args_ext(
    it: &ItemSpec,
    fixtures: &MaterializedFixtures,
    out_dir: Option<&Path>,
    gac_windir: Option<&Path>,
    nk2_dir: Option<&Path>,
    forensics_dir: Option<&Path>,
) -> anyhow::Result<Vec<String>> {
    let mut args: Vec<String> = it.cli_tokens.iter().map(|s| (*s).to_string()).collect();
    if it.workspace == TargetWorkspace::Mail2Rust {
        args.extend(["--log-level".into(), "error".into()]);
    }
    let f_path = effective_item_fixture_path(it, fixtures, nk2_dir, forensics_dir);

    match it.cli_input {
        CliInputStyle::Positional => {
            args.push(f_path.display().to_string());
            if it.workspace == TargetWorkspace::Chrome2Rust {
                args.extend(["-f".into(), "json".into()]);
            } else {
                args.extend(["--format".into(), "json".into()]);
            }
        }
        CliInputStyle::Flag(flag) => {
            let target_str = if flag == "--gac-root" {
                let root = gac_windir
                    .context("missing staged GAC root for --gac-root")?
                    .join("Microsoft.NET")
                    .join("assembly");
                root.display().to_string()
            } else {
                f_path.display().to_string()
            };
            args.extend([
                flag.to_string(),
                target_str,
                "--format".into(),
                "json".into(),
            ]);
        }
        CliInputStyle::FlagOffline(flag) => {
            args.extend([
                "--offline".into(),
                flag.to_string(),
                f_path.display().to_string(),
                "--format".into(),
                "json".into(),
            ]);
        }
        CliInputStyle::FlagOfflineDir(flag) => {
            let parent = f_path.parent().context("fixture has no parent dir")?;
            args.extend([
                "--offline".into(),
                flag.to_string(),
                parent.display().to_string(),
                "--format".into(),
                "json".into(),
            ]);
        }
        CliInputStyle::SourceDirParent => {
            let parent = f_path.parent().context("fixture has no parent dir")?;
            args.extend([
                "--source-dir".into(),
                parent.display().to_string(),
                "--json".into(),
            ]);
        }
        CliInputStyle::OfflineNoFile => {
            args.extend(["--offline".into(), "--format".into(), "json".into()]);
        }
        CliInputStyle::OmitPath => {
            args.extend(["--format".into(), "json".into()]);
        }
        CliInputStyle::ForensicsDiff => {
            let right_hive = fixtures.hive_dir.join("SOFTWARE");
            args.extend([
                "--source".into(),
                f_path.display().to_string(),
                "--right".into(),
                right_hive.display().to_string(),
                "--format".into(),
                "json".into(),
            ]);
        }
        CliInputStyle::FsDataDiff => {
            let left_csv = fixtures.sys_fs_dir.join("sample_data.csv");
            args.extend([
                "--offline".into(),
                "--left".into(),
                left_csv.display().to_string(),
                "--right".into(),
                f_path.display().to_string(),
                "--format".into(),
                "json".into(),
            ]);
        }
        CliInputStyle::InputFlag => {
            args.extend(["--input".into(), f_path.display().to_string()]);
            if let Some(od) = out_dir {
                args.extend(["--output".into(), od.display().to_string()]);
            }
            args.extend(["--format".into(), "json".into()]);
        }
    }
    Ok(args)
}

pub(crate) fn verify_cli_json_output(stdout: &str, it: &ItemSpec) -> anyhow::Result<usize> {
    verify_cli_json_output_mode(stdout, it, it.expects_nonempty_rows)
}

pub(crate) fn verify_cli_json_output_mode(
    stdout: &str,
    it: &ItemSpec,
    require_nonempty_rows: bool,
) -> anyhow::Result<usize> {
    let trimmed = stdout.trim();
    ensure!(
        !trimmed.is_empty(),
        "item {:?} emitted empty stdout",
        it.name
    );
    let val: Value = serde_json::from_str(trimmed).with_context(|| {
        format!(
            "item {:?} CLI stdout is not valid JSON: {}",
            it.name,
            truncate_preview(trimmed, 240)
        )
    })?;

    match &val {
        Value::Array(arr) => {
            if require_nonempty_rows {
                ensure!(
                    !arr.is_empty(),
                    "item {:?} CLI JSON array is empty [] on populated fixture",
                    it.name
                );
            }
            for (idx, elem) in arr.iter().enumerate() {
                ensure!(
                    elem.is_object(),
                    "item {:?} CLI JSON element {} is not an object",
                    it.name,
                    idx
                );
            }
            Ok(arr.len())
        }
        Value::Object(obj) => {
            let arr = obj
                .get("entries")
                .or_else(|| obj.get("rows"))
                .and_then(Value::as_array)
                .with_context(|| {
                    format!(
                        "item {:?} CLI JSON object missing 'entries' or 'rows' array (got {})",
                        it.name,
                        truncate_preview(trimmed, 200)
                    )
                })?;
            if require_nonempty_rows {
                ensure!(
                    !arr.is_empty(),
                    "item {:?} CLI JSON 'entries'/'rows' is empty on populated fixture",
                    it.name
                );
            }
            if !arr.is_empty() {
                ensure!(
                    arr[0].is_object(),
                    "item {:?} CLI JSON first row is not an object",
                    it.name
                );
            }
            Ok(arr.len())
        }
        other => bail!(
            "item {:?} CLI JSON must be array or object with entries/rows, got {}",
            it.name,
            other
        ),
    }
}

pub(crate) fn build_mcp_readonly_args(
    it: &ItemSpec,
    fixtures: &MaterializedFixtures,
) -> anyhow::Result<Value> {
    build_mcp_readonly_args_ext(it, fixtures, None, None)
}

pub(crate) fn build_mcp_readonly_args_ext(
    it: &ItemSpec,
    fixtures: &MaterializedFixtures,
    nk2_dir: Option<&Path>,
    forensics_dir: Option<&Path>,
) -> anyhow::Result<Value> {
    let f_path = effective_item_fixture_path(it, fixtures, nk2_dir, forensics_dir);
    let f_str = f_path.display().to_string();
    Ok(match it.mcp_args {
        McpArgsKind::EmptyObject => json!({}),
        McpArgsKind::Path => json!({ "path": f_str }),
        McpArgsKind::Source => json!({ "source": f_str }),
        McpArgsKind::SourcePath => json!({ "source_path": f_str }),
        McpArgsKind::ForensicsDiff => {
            let right_hive = fixtures.hive_dir.join("SOFTWARE");
            json!({
                "source_path": f_str,
                "right_path": right_hive.display().to_string()
            })
        }
        McpArgsKind::HiveList => json!({ "hives": [f_str] }),
        McpArgsKind::SourceDirParent => {
            let parent = f_path.parent().context("fixture has no parent dir")?;
            json!({ "source_dir": parent.display().to_string() })
        }
    })
}

pub(crate) fn verify_mcp_json_output(
    text: &str,
    tool_name: &str,
    require_nonempty_rows: bool,
) -> anyhow::Result<usize> {
    let trimmed = text.trim();
    let val: Value = serde_json::from_str(trimmed).with_context(|| {
        format!(
            "MCP tool '{tool_name}' content is not valid JSON: {}",
            truncate_preview(trimmed, 240)
        )
    })?;

    match &val {
        Value::Array(arr) => {
            if require_nonempty_rows {
                ensure!(
                    !arr.is_empty(),
                    "MCP tool '{tool_name}' returned empty JSON array []"
                );
            }
            for (idx, elem) in arr.iter().enumerate() {
                ensure!(
                    elem.is_object(),
                    "MCP tool '{tool_name}' element {idx} is not object"
                );
            }
            Ok(arr.len())
        }
        Value::Object(obj) => {
            let table_obj = obj.get("table").and_then(Value::as_object).unwrap_or(obj);
            if let Some(rows) = table_obj.get("rows").and_then(Value::as_array) {
                let has_table_meta = table_obj
                    .get("columns")
                    .and_then(Value::as_array)
                    .is_some_and(|c| !c.is_empty())
                    || table_obj.get("tool_id").and_then(Value::as_str).is_some()
                    || table_obj.get("title").and_then(Value::as_str).is_some();
                ensure!(
                    has_table_meta || !rows.is_empty(),
                    "MCP tool '{tool_name}' returned bare 'rows' without TableData metadata or rows"
                );
                if require_nonempty_rows {
                    ensure!(
                        !rows.is_empty(),
                        "MCP tool '{tool_name}' returned 0 rows in 'rows' array"
                    );
                }
                if !rows.is_empty() {
                    ensure!(
                        rows[0].is_object(),
                        "MCP tool '{tool_name}' row[0] is not an object"
                    );
                }
                return Ok(rows.len());
            }
            if let Some(entries) = obj.get("entries").and_then(Value::as_array) {
                if require_nonempty_rows {
                    ensure!(
                        !entries.is_empty(),
                        "MCP tool '{tool_name}' returned 0 entries"
                    );
                }
                if !entries.is_empty() {
                    ensure!(
                        entries[0].is_object(),
                        "MCP tool '{tool_name}' entry[0] is not an object"
                    );
                }
                return Ok(entries.len());
            }
            bail!(
                "MCP tool '{tool_name}' JSON object missing 'rows' or 'entries' (got {})",
                truncate_preview(trimmed, 200)
            );
        }
        other => bail!("MCP tool '{tool_name}' returned non-object/non-array JSON: {other}"),
    }
}

pub(crate) fn build_mutating_args(spec: MutatingActionSpec, fixture_path: &Path) -> Value {
    let f_str = fixture_path.display().to_string();
    match spec.args_kind {
        MutatingArgsKind::MailNk2Edit => json!({ "path": f_str, "dedup": true }),
        MutatingArgsKind::AndroidWpdDelete => json!({ "device_id": "wpd-0", "object_id": "obj-1" }),
        MutatingArgsKind::SysProcTerminate => json!({ "pid": 4200 }),
        MutatingArgsKind::SysHwServiceControl => {
            json!({ "service_name": "Spooler", "action": "stop" })
        }
        MutatingArgsKind::SysShellPrivacyClean => json!({ "categories": ["Temp"] }),
        MutatingArgsKind::FsBulkTargets => json!({ "targets": [f_str] }),
        MutatingArgsKind::FsAdsDelete => {
            json!({ "file_path": f_str, "stream_name": "Zone.Identifier" })
        }
        MutatingArgsKind::WinctlCmdScript => json!({ "script": "beep 440 100" }),
        MutatingArgsKind::WinctlAudioCtl => {
            json!({ "verb": "SetVolume", "target": "Speakers", "args": ["50"] })
        }
        MutatingArgsKind::WinctlDisplayDdc => {
            json!({ "monitor": "DISPLAY1", "vcp_code": 16, "value": 50 })
        }
        MutatingArgsKind::WinctlDesktopClip => json!({ "operation": "clear" }),
        MutatingArgsKind::NetOsintSetDns => {
            json!({ "interface": "Ethernet", "servers": ["9.9.9.9"], "dry_run": true })
        }
        MutatingArgsKind::NetRadioWifiSetOrder => {
            json!({ "profile_name": "CorpNet-5G", "position": 0, "dry_run": true })
        }
        MutatingArgsKind::NetSocketsClose => {
            json!({
                "local_addr": "192.168.1.50",
                "local_port": 51234,
                "remote_addr": "93.184.216.34",
                "remote_port": 443,
                "dry_run": true
            })
        }
        MutatingArgsKind::NetLanWol => {
            json!({ "mac": "aa:bb:cc:dd:ee:ff", "dry_run": true })
        }
        MutatingArgsKind::PathGeneric => json!({ "path": f_str }),
    }
}

pub(crate) fn mcp_spawn_args_and_env(
    ws: TargetWorkspace,
    gac_tmp: Option<&Path>,
) -> (&'static [&'static str], Vec<(&'static str, String)>) {
    if ws == TargetWorkspace::Sys2Rust {
        let mut envs = Vec::new();
        if let Some(dir) = gac_tmp {
            envs.push(("WINDIR", dir.display().to_string()));
        }
        (&["--offline", "mcp"], envs)
    } else if matches!(ws, TargetWorkspace::Fs2Rust | TargetWorkspace::Net2Rust) {
        (&["--offline", "mcp"], Vec::new())
    } else if ws == TargetWorkspace::Mail2Rust {
        (&["--log-level", "error", "mcp"], Vec::new())
    } else {
        (&["mcp"], Vec::new())
    }
}

pub(crate) fn run_domain_cargo_check_test(
    chk: &CatalogCheckDef,
    cfg: &TierRunConfig,
    session: &mut WorkspaceSession,
) -> anyhow::Result<CheckOutcome> {
    if cfg.skip_cargo_build {
        return Ok(CheckOutcome::Skip(
            "cargo check/test skipped because skip_cargo_build=true".to_string(),
        ));
    }
    let fg = fg_for_check(chk)?;
    let ws_dir = session.workspace_dir(fg.workspace);
    let crate_toml = ws_dir
        .join("crates")
        .join(fg.domain_crate)
        .join("Cargo.toml");
    let pkg_args: Vec<&str> = if crate_toml.is_file() {
        let needs_test_support = fg.domain_crate == "winctl2rust-cmd"
            && std::fs::read_to_string(&crate_toml).is_ok_and(|s| s.contains("test-support"));
        if needs_test_support {
            vec![
                "test",
                "--offline",
                "-p",
                fg.domain_crate,
                "--features",
                "test-support",
            ]
        } else {
            vec!["test", "--offline", "-p", fg.domain_crate]
        }
    } else {
        vec!["test", "--offline", "--workspace"]
    };
    let out = session.run_cargo_cached(&ws_dir, &pkg_args)?;
    ensure!(
        out.success(),
        "cargo test failed in {}: {}",
        ws_dir.display(),
        truncate_preview(&out.stderr, 400)
    );
    Ok(CheckOutcome::Pass(format!(
        "cargo test --offline passed for {}",
        fg.domain_crate
    )))
}

pub(crate) fn help_contains_subcommand_token(help_text: &str, leaf: &str) -> bool {
    let hay = help_text.to_ascii_lowercase();
    let needle = leaf.to_ascii_lowercase();
    if needle.is_empty() {
        return false;
    }
    let is_ident_char = |b: u8| b.is_ascii_alphanumeric() || b == b'-' || b == b'_';
    let bytes = hay.as_bytes();
    let mut pos = 0usize;
    while let Some(rel) = hay[pos..].find(&needle) {
        let start = pos + rel;
        let end = start + needle.len();
        let left_ok = start == 0 || !is_ident_char(bytes[start - 1]);
        let right_ok = end == bytes.len() || !is_ident_char(bytes[end]);
        if left_ok && right_ok {
            return true;
        }
        pos = start + 1;
    }
    false
}

pub(crate) fn run_domain_cli_help(
    chk: &CatalogCheckDef,
    session: &mut WorkspaceSession,
) -> anyhow::Result<CheckOutcome> {
    let fg = fg_for_check(chk)?;
    if let Err(skip) = require_domain_binary(fg.workspace, session)? {
        return Ok(skip);
    }

    let mut prefixes: BTreeMap<Vec<&'static str>, Vec<&'static ItemSpec>> = BTreeMap::new();
    for it in fg.items {
        ensure!(
            !it.cli_tokens.is_empty(),
            "domain item {:?} has empty cli_tokens",
            it.name
        );
        let prefix = &it.cli_tokens[..it.cli_tokens.len().saturating_sub(1)];
        prefixes.entry(prefix.to_vec()).or_default().push(it);
    }

    for (prefix, items) in prefixes {
        let help_text = session
            .cached_help_for_prefix(fg.workspace, &prefix)?
            .context("missing --help output")?;
        for it in items {
            let leaf = it.cli_tokens.last().copied().unwrap_or("");
            ensure!(
                help_contains_subcommand_token(&help_text, leaf),
                "{} {} --help missing leaf subcommand {:?} for item {:?}",
                fg.workspace.dir_name(),
                prefix.join(" "),
                leaf,
                it.name
            );
        }
    }

    Ok(CheckOutcome::Pass(format!(
        "CLI --help discovered all {}/{} leaf subcommands in {}",
        fg.items.len(),
        fg.items.len(),
        fg.name
    )))
}

pub(crate) fn run_domain_mcp_tools(
    chk: &CatalogCheckDef,
    session: &mut WorkspaceSession,
) -> anyhow::Result<CheckOutcome> {
    let fg = fg_for_check(chk)?;
    if let Err(skip) = require_domain_binary(fg.workspace, session)? {
        return Ok(skip);
    }
    let tools = session
        .cached_mcp_tools(fg.workspace)?
        .context("missing mcp --tools output")?;
    ensure!(
        !tools.is_empty(),
        "{} mcp --tools returned 0 tools",
        fg.workspace.dir_name()
    );

    let mut tool_map: BTreeMap<String, &Value> = BTreeMap::new();
    for tool in &tools {
        let name = tool
            .get("name")
            .and_then(|v| v.as_str())
            .with_context(|| format!("mcp --tools entry missing 'name': {tool}"))?;
        ensure!(
            tool.get("description").and_then(|v| v.as_str()).is_some(),
            "mcp --tools '{name}' missing description"
        );
        let schema_type = tool
            .get("inputSchema")
            .and_then(|s| s.get("type"))
            .and_then(|v| v.as_str());
        ensure!(
            schema_type == Some("object"),
            "mcp --tools '{name}' inputSchema.type != \"object\""
        );
        if !is_legacy_no_annotations_tool(fg.workspace, name) {
            let ann = tool
                .get("annotations")
                .and_then(|a| a.as_object())
                .with_context(|| format!("mcp --tools '{name}' missing annotations object"))?;
            ensure!(
                ann.get("readOnlyHint").and_then(|v| v.as_bool()).is_some()
                    && ann
                        .get("destructiveHint")
                        .and_then(|v| v.as_bool())
                        .is_some(),
                "mcp --tools '{name}' missing readOnlyHint/destructiveHint booleans"
            );
        }
        tool_map.insert(name.to_string(), tool);
    }

    for it in fg.items {
        let tool = tool_map.get(it.mcp_tool).with_context(|| {
            format!(
                "{} mcp --tools missing expected tool {:?} for item {:?}",
                fg.workspace.dir_name(),
                it.mcp_tool,
                it.name
            )
        })?;
        let ann = tool
            .get("annotations")
            .and_then(|a| a.as_object())
            .with_context(|| format!("cataloged tool '{}' missing annotations", it.mcp_tool))?;
        ensure!(
            ann.get("readOnlyHint").and_then(|v| v.as_bool()) == Some(true),
            "cataloged read-only tool '{}' readOnlyHint != true",
            it.mcp_tool
        );
    }

    if let Some(mut_spec) = fg.mutating_action {
        let mtool = tool_map.get(mut_spec.tool_id).with_context(|| {
            format!(
                "{} mcp --tools missing expected mutating tool {:?}",
                fg.workspace.dir_name(),
                mut_spec.tool_id
            )
        })?;
        let ann = mtool
            .get("annotations")
            .and_then(|a| a.as_object())
            .with_context(|| format!("mutating tool '{}' missing annotations", mut_spec.tool_id))?;
        ensure!(
            ann.get("readOnlyHint").and_then(|v| v.as_bool()) == Some(false)
                && ann.get("destructiveHint").and_then(|v| v.as_bool()) == Some(true),
            "mutating tool '{}' annotations must have readOnlyHint=false, destructiveHint=true",
            mut_spec.tool_id
        );
    }

    Ok(CheckOutcome::Pass(format!(
        "mcp --tools validated schema & annotations for all {} items in {}",
        fg.items.len(),
        fg.name
    )))
}

pub(crate) fn run_domain_mcp_jsonrpc(
    chk: &CatalogCheckDef,
    cfg: &TierRunConfig,
    session: &mut WorkspaceSession,
) -> anyhow::Result<CheckOutcome> {
    let fg = fg_for_check(chk)?;
    let bin = match require_domain_binary(fg.workspace, session)? {
        Ok(b) => b,
        Err(skip) => return Ok(skip),
    };
    let gac_tmp = if fg.workspace == TargetWorkspace::Sys2Rust {
        Some(stage_sys2rust_gac_root(&cfg.fixtures)?)
    } else {
        None
    };
    let (spawn_args, envs_owned) =
        mcp_spawn_args_and_env(fg.workspace, gac_tmp.as_ref().map(|t| t.path()));
    let env_refs: Vec<(&str, &str)> = envs_owned.iter().map(|(k, v)| (*k, v.as_str())).collect();

    let mut mcp = McpSession::spawn(&bin, spawn_args, &env_refs)?;
    mcp.initialize()?;
    mcp.ping()?;
    let tools = mcp.tools_list()?;
    ensure!(!tools.is_empty(), "MCP tools/list returned empty list");

    let nk2_tmp = if fg.workspace == TargetWorkspace::Mail2Rust {
        Some(stage_mail_nk2_file()?)
    } else {
        None
    };
    let forensics_tmp = if fg.workspace == TargetWorkspace::Forensics2Rust {
        Some(stage_forensics_compat_dir(&cfg.fixtures)?)
    } else {
        None
    };
    let mut called = 0usize;
    let mut total_rows = 0usize;
    for it in fg.items {
        if it.mutating_capable {
            continue;
        }
        let args = build_mcp_readonly_args_ext(
            it,
            &cfg.fixtures,
            nk2_tmp.as_ref().map(|t| t.path()),
            forensics_tmp.as_ref().map(|t| t.path()),
        )?;
        let resp = mcp.tools_call(it.mcp_tool, args)?;
        let text = assert_tool_call_ok(&resp, it.mcp_tool)?;
        let require_nonempty = it.expects_nonempty_rows
            && !(fg.id == "FG-27"
                && matches!(it.mcp_tool, "pe_exports" | "pe_icons" | "pe_dotnet"));
        let rows = verify_mcp_json_output(&text, it.mcp_tool, require_nonempty)?;
        total_rows += rows;
        called += 1;
    }
    ensure!(called > 0, "{} has 0 read-only MCP items to call", fg.name);
    ensure!(
        total_rows > 0,
        "{} MCP tools/call returned 0 total rows across {} items",
        fg.name,
        called
    );

    let _stderr = mcp.close()?;
    Ok(CheckOutcome::Pass(format!(
        "MCP 2024-11-05 tools/call verified all {called} read-only items in {} ({total_rows} total rows)",
        fg.name
    )))
}

pub(crate) fn run_domain_cli_readonly_all(
    chk: &CatalogCheckDef,
    cfg: &TierRunConfig,
    session: &mut WorkspaceSession,
) -> anyhow::Result<CheckOutcome> {
    let fg = fg_for_check(chk)?;
    if let Err(skip) = require_domain_binary(fg.workspace, session)? {
        return Ok(skip);
    }
    let tmp = TempDir::new()?;
    let gac_tmp = if fg.id == "FG-27" {
        Some(stage_sys2rust_gac_root(&cfg.fixtures)?)
    } else {
        None
    };
    let nk2_tmp = if fg.workspace == TargetWorkspace::Mail2Rust {
        Some(stage_mail_nk2_file()?)
    } else {
        None
    };
    let forensics_tmp = if fg.workspace == TargetWorkspace::Forensics2Rust {
        Some(stage_forensics_compat_dir(&cfg.fixtures)?)
    } else {
        None
    };

    let mut total_rows = 0usize;
    for (idx, it) in fg.items.iter().enumerate() {
        let fixture_path = effective_item_fixture_path(
            it,
            &cfg.fixtures,
            nk2_tmp.as_ref().map(|t| t.path()),
            forensics_tmp.as_ref().map(|t| t.path()),
        );
        ensure!(
            fixture_path.exists(),
            "missing materialized fixture {}",
            fixture_path.display()
        );
        let out_dir = tmp.path().join(format!("item_{idx}"));
        std::fs::create_dir_all(&out_dir)?;

        let owned_args = build_cli_readonly_args_ext(
            it,
            &cfg.fixtures,
            Some(&out_dir),
            gac_tmp.as_ref().map(|t| t.path()),
            nk2_tmp.as_ref().map(|t| t.path()),
            forensics_tmp.as_ref().map(|t| t.path()),
        )?;
        let arg_refs: Vec<&str> = owned_args.iter().map(String::as_str).collect();
        let out = session
            .run_cli(fg.workspace, &arg_refs)?
            .context("binary missing unexpectedly")?;
        assert_not_clap_usage_error(&format!("item {:?}", it.name), &out)?;
        ensure!(
            out.success(),
            "item {:?} ({}) exited with {:?}: stdout={} stderr={}",
            it.name,
            arg_refs.join(" "),
            out.exit_code,
            truncate_preview(&out.stdout, 200),
            truncate_preview(&out.stderr, 200)
        );
        total_rows += verify_cli_json_output(&out.stdout, it)?;
    }

    ensure!(
        total_rows > 0,
        "{} CLI returned 0 total JSON rows across {} items",
        fg.name,
        fg.items.len()
    );

    Ok(CheckOutcome::Pass(format!(
        "CLI JSON verified all {}/{} items in {} ({total_rows} total rows)",
        fg.items.len(),
        fg.items.len(),
        fg.name
    )))
}
