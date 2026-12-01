//! 有界活动日志缓冲与数据预览脱敏。
//! @author kongweiguang
//!
//! 各服务各自持有固定容量（30 条）的最新日志队列，避免长时间运行导致内存增长
//! 或超过宿主 `flat-copy-list` 的 64 项渲染预算。

use std::collections::VecDeque;

use serde::Serialize;

use crate::config::MAX_LOG_ENTRIES;

/// 投影到 `flat-copy-list` 的单条活动记录。
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct LogItem {
    /// 递增唯一键，用于行身份与复制高亮。
    pub id: String,
    /// 等宽主文本（如 `GET /fw.bin · 200 · 1.2 MB`）。
    pub summary: String,
    /// 分组标题（按类型/状态归类，如 `200` / `RRQ` / `DOWN`）。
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

/// 将二进制或混合字节切片格式化为简洁单行十六进制摘要，避免非文本内容破坏界面。
pub fn format_binary_summary(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return String::new();
    }
    let hex_len = bytes.len().min(32);
    let mut out = format!(
        "[binary {}] hex: ",
        crate::l10n::format_bytes(bytes.len() as u64)
    );
    for (idx, &b) in bytes[..hex_len].iter().enumerate() {
        if idx > 0 {
            out.push(' ');
        }
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    if bytes.len() > hex_len {
        out.push_str(" ...");
    }
    out
}
