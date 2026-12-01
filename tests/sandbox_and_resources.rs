//! 路径沙箱、临时写入原子提交、二维码矩阵与清单/本地化资源一致性测试。
//! @author kongweiguang

use std::{
    collections::BTreeSet,
    fs,
    io::Write,
    net::{IpAddr, Ipv4Addr},
    path::Path,
};

use kerminal_plugin_net_services::{
    logs::{ActivityLog, sanitize_payload_preview},
    manager::ServiceManager,
    net::{ListenAddress, encode_qr_matrix},
    sandbox::{
        ResolveError, TempWriteGuard, WritePrepareError, normalize_rel_path, resolve_existing_path,
        verify_root_dir,
    },
};
use serde_json::{Value, json};
use tempfile::tempdir;

/// 验证相对路径归一化严格拒绝越界、隐藏文件、盘符、反斜杠与控制字符。
#[test]
fn sandbox_normalizer_rejects_unsafe_paths() {
    let bad_cases = [
        "",
        "/",
        "/etc/passwd",
        "\\windows\\system32",
        "C:secret.txt",
        "C:/secret.txt",
        "\\\\server\\share\\file",
        "..",
        "../outside",
        "a/../b",
        "a/./b",
        ".",
        ".env",
        ".git/config",
        "sub/.hidden",
        ".kerminal-tftp-tmp-1.part",
        "dir\\file.bin",
        "bad\0name",
        "bad\nname",
        "a//b",
    ];
    for case in bad_cases {
        assert!(
            normalize_rel_path(case).is_err(),
            "expected path to be rejected: {case:?}"
        );
    }

    let ok = normalize_rel_path("firmware/v1/image.bin").unwrap();
    assert_eq!(ok, vec!["firmware", "v1", "image.bin"]);
}

/// 验证沙箱根目录与文件解析拒绝符号链接 / Windows NTFS 目录联接（重解析点）。
#[test]
fn sandbox_rejects_symlinks_and_reparse_points() {
    let root_dir = tempdir().unwrap();
    let outside_dir = tempdir().unwrap();
    fs::write(outside_dir.path().join("secret.txt"), b"top-secret").unwrap();
    fs::write(root_dir.path().join("normal.txt"), b"hello").unwrap();

    let canonical_root = verify_root_dir(root_dir.path()).unwrap();
    let ok = resolve_existing_path(&canonical_root, &["normal.txt".to_owned()], false).unwrap();
    assert!(ok.starts_with(&canonical_root));

    // 创建一个指向沙箱外目录的链接（Windows 用 NTFS Junction 无需管理员权限，Unix 用 symlink）。
    let link_inside = root_dir.path().join("escape_link");
    create_dir_link(&link_inside, outside_dir.path());

    // 通过链接访问目录或内部文件都必须被禁止。
    assert!(matches!(
        resolve_existing_path(&canonical_root, &["escape_link".to_owned()], true),
        Err(ResolveError::Forbidden)
    ));
    assert!(matches!(
        resolve_existing_path(
            &canonical_root,
            &["escape_link".to_owned(), "secret.txt".to_owned()],
            false
        ),
        Err(ResolveError::Forbidden)
    ));

    // 将链接本身作为根目录同样必须拒绝。
    assert!(verify_root_dir(&link_inside).is_err());
}

/// 验证 TFTP 写入临时文件在取消/丢弃时自动删除，且原子提交绝不覆盖已有文件。
#[test]
fn temp_write_guard_cleans_up_on_drop_and_prevents_overwrite() {
    let dir = tempdir().unwrap();
    let canonical_root = verify_root_dir(dir.path()).unwrap();

    // 1. 未 commit 即丢弃：临时文件必须被自动删除。
    let leaked_temp;
    {
        let (guard, mut file) = TempWriteGuard::prepare(&canonical_root, "aborted.bin").unwrap();
        leaked_temp = guard.temp_path().to_path_buf();
        file.write_all(b"partial-data").unwrap();
        assert!(leaked_temp.exists());
        // 隐藏临时文件前缀必须被沙箱读路径拒绝。
        let temp_name = leaked_temp.file_name().unwrap().to_str().unwrap();
        assert!(normalize_rel_path(temp_name).is_err());
    }
    assert!(!leaked_temp.exists(), "temp file must be deleted on drop");
    assert!(!canonical_root.join("aborted.bin").exists());

    // 2. 正常 commit：写入落盘且临时文件消失。
    let (guard, mut file) = TempWriteGuard::prepare(&canonical_root, "committed.bin").unwrap();
    let temp_path = guard.temp_path().to_path_buf();
    file.write_all(b"final-payload").unwrap();
    drop(file);
    let committed_path = guard.commit().unwrap();
    assert!(!temp_path.exists());
    assert_eq!(fs::read(&committed_path).unwrap(), b"final-payload");

    // 3. 对已存在目标再次 prepare 必须返回 AlreadyExists 且不改原文件。
    assert!(matches!(
        TempWriteGuard::prepare(&canonical_root, "committed.bin"),
        Err(WritePrepareError::AlreadyExists)
    ));
    assert_eq!(fs::read(&committed_path).unwrap(), b"final-payload");

    // 4. 并发竞态模拟：prepare 后外部先创建同名目标，commit 必须拒绝覆盖并删除临时文件。
    let (race_guard, mut race_file) = TempWriteGuard::prepare(&canonical_root, "race.bin").unwrap();
    let race_temp = race_guard.temp_path().to_path_buf();
    race_file.write_all(b"loser-data").unwrap();
    drop(race_file);
    fs::write(canonical_root.join("race.bin"), b"winner-data").unwrap();
    assert!(matches!(
        race_guard.commit(),
        Err(WritePrepareError::AlreadyExists)
    ));
    assert!(!race_temp.exists());
    assert_eq!(
        fs::read(canonical_root.join("race.bin")).unwrap(),
        b"winner-data"
    );
}

/// 验证二维码编码输出符合宿主协议的 0/1 无静区方阵。
#[test]
fn qr_matrix_matches_protocol_square_format() {
    let matrix = encode_qr_matrix("http://192.168.1.10:8080/").unwrap();
    let rows: Vec<&str> = matrix.lines().collect();
    let side = rows.len();
    assert!((21..=177).contains(&side));
    assert_eq!((side - 21) % 4, 0);
    for row in rows {
        assert_eq!(row.len(), side);
        assert!(row.bytes().all(|b| b == b'0' || b == b'1'));
    }
}

/// 验证日志环形缓冲容量上限与二进制/文本脱敏预览逻辑。
#[test]
fn activity_log_is_bounded_and_preview_sanitizes_binary() {
    let mut log = ActivityLog::default();
    for idx in 0..45 {
        log.push("TCP", format!("pkt-{idx}"), "127.0.0.1");
    }
    let items = log.snapshot();
    assert_eq!(items.len(), 30);
    assert_eq!(items[0].summary, "pkt-44");

    assert_eq!(sanitize_payload_preview(b"hello\r\n"), "hello\\r\\n");
    let bin_preview = sanitize_payload_preview(&[0x00, 0x01, 0xfe, 0xff]);
    assert!(bin_preview.starts_with("hex:00 01 fe ff"));
}

/// 验证 `kerminal-plugin.json`、`resources/views/panel.json` 与中英 l10n 字典完全一致。
#[test]
fn l10n_keys_cover_manifest_and_view_with_matching_locales() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let manifest_raw = fs::read_to_string(root.join("kerminal-plugin.json")).unwrap();
    let view_raw = fs::read_to_string(root.join("resources/views/panel.json")).unwrap();
    let en: Value =
        serde_json::from_slice(&fs::read(root.join("resources/l10n/en.json")).unwrap()).unwrap();
    let zh: Value =
        serde_json::from_slice(&fs::read(root.join("resources/l10n/zh-CN.json")).unwrap()).unwrap();

    let en_keys: BTreeSet<String> = en.as_object().unwrap().keys().cloned().collect();
    let zh_keys: BTreeSet<String> = zh.as_object().unwrap().keys().cloned().collect();
    assert_eq!(en_keys, zh_keys, "en.json and zh-CN.json key sets differ");

    for (name, table) in [("en", &en), ("zh-CN", &zh)] {
        for (k, v) in table.as_object().unwrap() {
            assert!(
                v.as_str().is_some_and(|s| !s.trim().is_empty()),
                "{name}.json has empty value for {k}"
            );
        }
    }

    let mut referenced = BTreeSet::new();
    for source in [&manifest_raw, &view_raw] {
        let mut rest = source.as_str();
        while let Some(start) = rest.find('%') {
            let after = &rest[start + 1..];
            let Some(end) = after.find('%') else {
                break;
            };
            let key = &after[..end];
            if !key.is_empty()
                && key
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
            {
                referenced.insert(key.to_owned());
            }
            rest = &after[end + 1..];
        }
    }
    assert!(!referenced.is_empty());
    for key in referenced {
        assert!(
            en_keys.contains(&key),
            "en.json missing referenced key: {key}"
        );
        assert!(
            zh_keys.contains(&key),
            "zh-CN.json missing referenced key: {key}"
        );
    }
}

/// 验证 `panel.json` 中全部按钮内置图标名均在已核实的 `gpui-kit-assets` 允许集合内（绝不含 `trash-2`），
/// 且 `qrcode` 节点具备 `$http_has_qr` 可见性门控，避免空矩阵时宿主渲染红字错误。
#[test]
fn panel_view_icons_and_qrcode_visibility_contract() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let view: Value =
        serde_json::from_slice(&fs::read(root.join("resources/views/panel.json")).unwrap())
            .unwrap();

    assert_eq!(view["data"]["http_has_qr"], json!(false));

    let allowed_icons = ["play", "circle-stop", "external-link", "trash"];
    let mut button_icons = Vec::new();
    let mut qr_nodes = Vec::new();

    fn walk(node: &Value, button_icons: &mut Vec<String>, qr_nodes: &mut Vec<Value>) {
        if let Some(obj) = node.as_object() {
            if obj.get("type").and_then(Value::as_str) == Some("button")
                && let Some(icon) = obj.get("icon").and_then(Value::as_str)
            {
                button_icons.push(icon.to_owned());
            }
            if obj.get("type").and_then(Value::as_str) == Some("qrcode") {
                qr_nodes.push(node.clone());
            }
            for v in obj.values() {
                walk(v, button_icons, qr_nodes);
            }
        } else if let Some(arr) = node.as_array() {
            for item in arr {
                walk(item, button_icons, qr_nodes);
            }
        }
    }

    walk(&view["root"], &mut button_icons, &mut qr_nodes);
    assert!(!button_icons.is_empty());
    for icon in &button_icons {
        assert_ne!(icon, "trash-2", "trash-2 does not exist in gpui-kit-assets");
        assert!(
            allowed_icons.contains(&icon.as_str()),
            "unverified builtin icon in panel.json: {icon}"
        );
    }

    assert_eq!(qr_nodes.len(), 1);
    assert_eq!(qr_nodes[0]["matrix"], json!("$httpQr"));
    assert_eq!(qr_nodes[0]["visible"], json!("$http_has_qr"));
}

/// 验证网卡变化刷新时，停机服务的失效 IP 会回退至新默认地址，而通配/回环/仍存在 IP 保持不变。
#[test]
fn refresh_addresses_resets_stale_stopped_bind_ips_only() {
    let manager = ServiceManager::new();
    let initial = vec![
        ListenAddress {
            ip: IpAddr::V4(Ipv4Addr::new(192, 168, 10, 5)),
            label: "Wi-Fi".to_owned(),
        },
        ListenAddress {
            ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            label: "loopback".to_owned(),
        },
    ];
    manager.refresh_addresses_with(initial);
    manager.restore_drafts(&json!({
        "http_bind_ip": "192.168.10.5",
        "tftp_bind_ip": "0.0.0.0",
        "echo_bind_ip": "127.0.0.1"
    }));

    // 切换到新网段：旧 Wi-Fi IP 消失，新以太网 IP 上线。
    let switched = vec![
        ListenAddress {
            ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 8)),
            label: "Ethernet".to_owned(),
        },
        ListenAddress {
            ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            label: "loopback".to_owned(),
        },
    ];
    manager.refresh_addresses_with(switched);

    let snap = manager.snapshot().unwrap();
    assert_eq!(snap.drafts.http_bind_ip, "10.0.0.8");
    assert_eq!(snap.drafts.tftp_bind_ip, "0.0.0.0");
    assert_eq!(snap.drafts.echo_bind_ip, "127.0.0.1");
}

#[cfg(windows)]
fn create_dir_link(link: &Path, target: &Path) {
    let status = std::process::Command::new("cmd")
        .args([
            "/C",
            "mklink",
            "/J",
            link.to_str().unwrap(),
            target.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(status.success(), "mklink /J failed");
}

#[cfg(unix)]
fn create_dir_link(link: &Path, target: &Path) {
    std::os::unix::fs::symlink(target, link).unwrap();
}
