/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
 * Global Trust Authority is licensed under the Mulan PSL v2.
 * You may use this software according to the terms and conditions of the Mulan PSL v2.
 * You may obtain a copy of Mulan PSL v2 at:
 *     http://license.coscl.org.cn/MulanPSL2
 * THIS SOFTWARE IS PROVIDED ON AN "AS IS" BASIS, WITHOUT WARRANTIES OF ANY KIND, EITHER EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO NON-INFRINGEMENT, MERCHANTABILITY OR FIT FOR A
 * PARTICULAR PURPOSE.
 * See the Mulan PSL v2 for more details.
 */

//! 请求路径百分号解码（2026-11 百分号编码绕过防护）。
//!
//! 背景：过滤引擎若仅按原始 wire 路径匹配，Agent 可用百分号编码
//!（如 `/%6Fpeneuler`，%6F='o'）逃过 `*openeuler/*` 类规则——符合
//! RFC 3986 的源站解码后路由到同一被禁资源。防护语义（**两形式
//! 匹配**）：规则 path 条件命中 = 命中原始 wire 路径**或**全解码
//! 路径任一（见 [`crate::filter::matcher::UriMatcher`]）。
//!
//! 本模块只做**解码判定视图**，不改写转发字节：上游转发保留客户端
//! 原始 path（过滤判定与转发解耦——源站按自身语义解码路由）。
//!
//! 解码算法（全解码，hex 大小写不敏感）：
//! - `%HH` → 解码字节（保留字符 `%2F`、百分号 `%25` 一并解码——
//!   匹配语义交由两形式匹配收敛；双重编码 `%256F` 解一层得字面
//!   `%6F`，与源站单层解码行为一致，不构成额外绕过面）；
//! - 非法 `%` 序列（后随不足两位 hex）→ [`PathNormError`]；
//! - 解码结果须为合法 UTF-8（截断多字节序列/孤立 `%FF` →
//!   [`PathNormError`]）；
//! - 原始控制字符（< 0x20、0x7F）→ [`PathNormError`]（防御性——
//!   hyper 请求行解析已保证，此处兜底）；
//! - 无 `%` 快路径：原样返回（绝大多数请求不含编码，零分配开销）。
//!
//! 服务层集成：解码失败由 [`crate::server`] fail-closed 拒绝
//!（`Reason::MalformedPath` → 403，审计 url_path 记原始串留证）。

/// 路径解码失败（malformed——服务层映射 `Reason::MalformedPath`）。
///
/// 单变体错误（无错误详情：失败即拒绝，无需细分根因——审计 reason
/// 统一 `malformed_path`，与 `CaError` 单变体先例一致）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PathNormError;

/// 对原始 wire 路径做百分号全解码（两形式匹配的规范化视图）。
///
/// 输入为 query 剥离后的路径（`Uri::path()` 天然不含 query）；输出
/// 可能含解码产生的任意字符（含 `?`/`/`——它们是路径内容的字面
/// 部分，不再具有分隔语义，消费方不得再次切分）。
pub fn normalize_path(raw: &str) -> Result<String, PathNormError> {
    let bytes = raw.as_bytes();
    // 快路径：既无编码也无控制字符 → 原样返回（零分配；单趟扫描）。
    if !bytes.iter().any(|&b| b == b'%' || b < 0x20 || b == 0x7F) {
        return Ok(raw.to_string());
    }

    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'%' {
            // 需要后随两位 hex（i+1、i+2 有效 → i+3 <= len）。
            if i + 3 > bytes.len() {
                return Err(PathNormError);
            }
            let high = hex_val(bytes[i + 1]).ok_or(PathNormError)?;
            let low = hex_val(bytes[i + 2]).ok_or(PathNormError)?;
            out.push((high << 4) | low);
            i += 3;
        } else {
            if b < 0x20 || b == 0x7F {
                return Err(PathNormError);
            }
            out.push(b);
            i += 1;
        }
    }
    // 解码字节集须构成合法 UTF-8（多字节序列被拆散/孤立续字节 → 拒绝）。
    String::from_utf8(out).map_err(|_| PathNormError)
}

/// 单个 hex 字符 → 数值（大小写不敏感；非法字符 None）。
fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // 解码矩阵：非保留字符编码（绕过主变体——%6F='o'/%62='b'）。
    #[test]
    fn decodes_unreserved_escapes() {
        assert_eq!(normalize_path("/%6Fpeneuler/x").unwrap(), "/openeuler/x");
        assert_eq!(normalize_path("/%62locked").unwrap(), "/blocked");
        // 小写 hex 等价。
        assert_eq!(normalize_path("/%6fpeneuler").unwrap(), "/openeuler");
        // 多处编码混合。
        assert_eq!(normalize_path("/%6Fpen%65uler").unwrap(), "/openeuler");
        // 数字与符号（unreserved 集）。
        assert_eq!(normalize_path("/v%31/%2D%2E%5F%7E").unwrap(), "/v1/-._~");
    }

    // 解码矩阵：保留字符编码（%2F='/'、%25='%'、空格）——全解码语义
    //（两形式匹配收敛，见 matcher 单测）。
    #[test]
    fn decodes_reserved_escapes() {
        assert_eq!(
            normalize_path("/openeuler%2Ftrustruntime").unwrap(),
            "/openeuler/trustruntime"
        );
        assert_eq!(normalize_path("/100%25").unwrap(), "/100%");
        assert_eq!(normalize_path("/my%20file").unwrap(), "/my file");
        // 解码产生的 '?' 是路径字面内容（非 query 分隔——消费方不再切分）。
        assert_eq!(normalize_path("/a%3Fb").unwrap(), "/a?b");
    }

    // 解码矩阵：非 ASCII（UTF-8 多字节）合法解码。
    #[test]
    fn decodes_utf8_multibyte() {
        assert_eq!(normalize_path("/%E4%B8%AD%E6%96%87").unwrap(), "/中文");
        assert_eq!(normalize_path("/%e4%b8%ad").unwrap(), "/中");
    }

    // 双重编码：解一层得字面 `%HH` 文本（与源站单层解码一致——
    // 源站路由到字面路径而非二次解码目标，不构成绕过）。
    #[test]
    fn double_encoding_decodes_single_layer() {
        assert_eq!(normalize_path("/%256Fpeneuler").unwrap(), "/%6Fpeneuler");
        assert_eq!(normalize_path("/%252F").unwrap(), "/%2F");
    }

    // 快路径与边界：无 '%' 原样（含空串）；'%' 为字面内容时不可能
    //（合法请求中 '%' 必为转义引导，非法即拒绝）。
    #[test]
    fn passthrough_without_escapes() {
        assert_eq!(normalize_path("/v1/chat/sub").unwrap(), "/v1/chat/sub");
        assert_eq!(normalize_path("").unwrap(), "");
        assert_eq!(normalize_path("/a?query=1").unwrap(), "/a?query=1");
    }

    // 拒绝矩阵：非法 % 序列。
    #[test]
    fn rejects_malformed_escapes() {
        assert_eq!(normalize_path("/%zz"), Err(PathNormError));
        assert_eq!(normalize_path("/%6"), Err(PathNormError)); // 截断
        assert_eq!(normalize_path("/blocked%"), Err(PathNormError)); // 尾部孤立
        assert_eq!(normalize_path("/%G1"), Err(PathNormError));
        assert_eq!(normalize_path("%"), Err(PathNormError));
    }

    // 拒绝矩阵：解码结果非合法 UTF-8（孤立续字节/截断多字节）。
    #[test]
    fn rejects_invalid_utf8_decodes() {
        assert_eq!(normalize_path("/%FF"), Err(PathNormError)); // 孤立续字节
        assert_eq!(normalize_path("/%E4%B8"), Err(PathNormError)); // 三字节序列截断
        assert_eq!(normalize_path("/%C3%28"), Err(PathNormError)); // 非法两字节序列
    }

    // 拒绝矩阵：原始控制字符（防御性——hyper 已保证，此处兜底）。
    #[test]
    fn rejects_raw_control_chars() {
        assert_eq!(normalize_path("/a\u{01}b"), Err(PathNormError));
        assert_eq!(normalize_path("/a\u{7f}b"), Err(PathNormError));
    }

    // 混合矩阵：合法与非法转义共存（首个非法即整体拒绝）。
    #[test]
    fn mixed_valid_and_invalid() {
        assert_eq!(normalize_path("/ok/%62path"), Ok("/ok/bpath".to_string()));
        assert_eq!(normalize_path("/ok/%62path/%zz"), Err(PathNormError));
    }
}
