//! 有界活动日志缓冲与数据预览脱敏。
//! @author kongweiguang
//!
//! 三个微服各自持有固定容量（30 条）的最新日志队列，避免长时间运行导致内存增长
//! 或超过宿主 `flat-copy-list` 的 64 项渲染预算。

use std::collections::VecDeque;

use serde::Serialize;

use crate::config::{ECHO_PREVIEW_MAX_CHARS, MAX_LOG_ENTRIES};

/// 投影到 `flat-copy-list` 的单条活动记录。
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct LogItem {
    /// 递增唯一键，用于行身份与复制高亮。
    pub id: String,
    /// 等宽主文本（如 `GET /fw.bin · 200 · 1.2 MB`）。
    pub summary: String,
    /// 分组标题（按类型/状态归类，如 `200` / `RRQ` / `TCP`）。
    pub group: String,
    /// 悬停提示，承载完整对端地址或补充说明。
    pub hint: String,
}

/// 固定容量的最新活动环形队列（最新记录位于队首）。
#[derive(Clone, Debug, Default)]
pub struct ActivityLog {
    next_id: u64,
    items: VecDeque<LogItem>,
}

impl ActivityLog {
    /// 追加一条记录到队首；超出容量时淘汰最旧记录。
    pub fn push(
        &mut self,
        group: impl Into<String>,
        summary: impl Into<String>,
        hint: impl Into<String>,
    ) {
        self.next_id = self.next_id.saturating_add(1);
        let item = LogItem {
            id: self.next_id.to_string(),
            summary: summary.into(),
            group: group.into(),
            hint: hint.into(),
        };
        self.items.push_front(item);
        while self.items.len() > MAX_LOG_ENTRIES {
            self.items.pop_back();
        }
    }

    /// 清空全部记录，但保持递增 ID 不重置，避免 UI 复制高亮误匹配旧行。
    pub fn clear(&mut self) {
        self.items.clear();
    }

    /// 导出按最新优先排列的快照列表。
    pub fn snapshot(&self) -> Vec<LogItem> {
        self.items.iter().cloned().collect()
    }

    /// 按记录 ID 查找可复制文本（优先返回 `summary`，带 `hint` 详情）。
    pub fn find_copy_text(&self, id: &str) -> Option<String> {
        self.items.iter().find(|item| item.id == id).map(|item| {
            if item.hint.is_empty() || item.hint == item.summary {
                item.summary.clone()
            } else {
                format!("{} ({})", item.summary, item.hint)
            }
        })
    }
}

/// 将原始字节切片转换为安全的单行可打印 ASCII 或十六进制预览。
///
/// 若可打印 ASCII 与常见空白字符占比 >= 70%，输出转义后的文本预览；否则输出
/// 紧凑十六进制预览，防止控制字符、二进制乱码或超长报文破坏 UI 展示。
pub fn sanitize_payload_preview(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return "<empty>".to_owned();
    }
    let sample_len = bytes.len().min(ECHO_PREVIEW_MAX_CHARS);
    let sample = &bytes[..sample_len];
    let printable_count = sample
        .iter()
        .filter(|&&b| (0x20..=0x7e).contains(&b) || matches!(b, b'\r' | b'\n' | b'\t'))
        .count();

    let mut preview = if printable_count * 10 >= sample.len() * 7 {
        let mut out = String::with_capacity(sample.len());
        for &b in sample {
            match b {
                0x20..=0x7e => out.push(b as char),
                b'\r' => out.push_str("\\r"),
                b'\n' => out.push_str("\\n"),
                b'\t' => out.push_str("\\t"),
                _ => out.push('.'),
            }
            if out.len() >= ECHO_PREVIEW_MAX_CHARS {
                break;
            }
        }
        out
    } else {
        let hex_bytes = bytes.len().min(20);
        let mut out = String::from("hex:");
        for (idx, &b) in bytes[..hex_bytes].iter().enumerate() {
            if idx > 0 {
                out.push(' ');
            }
            use std::fmt::Write as _;
            let _ = write!(&mut out, "{b:02x}");
        }
        out
    };

    if (bytes.len() > sample_len || preview.len() >= ECHO_PREVIEW_MAX_CHARS)
        && !preview.ends_with("...")
    {
        preview.push_str("...");
    }
    preview
}
