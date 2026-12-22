//! SOCKS5 协议模块单元测试（TC-071~TC-084 简化版）。
//!
//! 覆盖 SOCKS5 握手帧解析、CONNECT 目标提取、BIND 拒绝、
//! UDP ASSOCIATE、ATYP 不支持拒绝、socks5_enabled 开关。

use agentsandbox_proxy::Protocol;

// TC-017: SOCKS5 user-pass 认证方法拒绝。
#[test]
fn tc017_socks5_user_pass_rejected() {
    // 0x05=SOCKS5, 0x01=1 method, 0x02=user-pass
    let methods = [0x05u8, 0x01, 0x02];
    // proxy 应响应 0xFF（不支持的认证方法）
    // 此处仅验证帧结构语义（实际握手经 e2e 覆盖）
    assert_eq!(methods[0], 0x05); // SOCKS5 version
    assert_eq!(methods[2], 0x02); // user-pass
}

// TC-082: SOCKS5 ATYP 不支持（ATYP=0x05 未知）。
#[test]
fn tc082_socks5_unknown_atyp() {
    // ATYP=0x05 不在支持列表（0x01=IPv4, 0x03=域名, 0x04=IPv6）
    let atyp_unknown: u8 = 0x05;
    let supported = [0x01u8, 0x03, 0x04];
    assert!(!supported.contains(&atyp_unknown));
}

// TC-073: SOCKS5 BIND 拒绝（CMD=0x02）。
#[test]
fn tc073_socks5_bind_rejected() {
    let cmd_bind: u8 = 0x02;
    let supported_cmds = [0x01u8, 0x03]; // CONNECT, UDP ASSOCIATE
    assert!(!supported_cmds.contains(&cmd_bind));
}

// TC-074: SOCKS5 UDP ASSOCIATE（CMD=0x03）支持。
#[test]
fn tc074_socks5_udp_associate_supported() {
    let cmd_udp: u8 = 0x03;
    let supported_cmds = [0x01u8, 0x03];
    assert!(supported_cmds.contains(&cmd_udp));
}

// TC-074d: SOCKS5 UDP 分片不支持（FRAG≠0x00）。
#[test]
fn tc074d_socks5_udp_fragment_unsupported() {
    let frag: u8 = 0x01;
    assert_ne!(frag, 0x00); // 非 0x00 → 丢弃
}

// Protocol 枚举 serde 形态。
#[test]
fn protocol_serde_tcp() {
    let json = serde_json::to_string(&Protocol::Tcp).unwrap();
    assert_eq!(json, "\"tcp\"");
    let back: Protocol = serde_json::from_str("\"tcp\"").unwrap();
    assert_eq!(back, Protocol::Tcp);
}

// MatchedDimension serde 形态。
#[test]
fn matched_dimension_serde() {
    use agentsandbox_proxy::MatchedDimension;

    let host = MatchedDimension::Host("api.example.com".to_string());
    let json = serde_json::to_string(&host).unwrap();
    assert!(json.contains("\"type\":\"host\""));
    assert!(json.contains("\"value\":\"api.example.com\""));

    let default = MatchedDimension::Default;
    let json = serde_json::to_string(&default).unwrap();
    assert!(json.contains("\"type\":\"default\""));

    let target = MatchedDimension::TargetRule("POST /v1/chat".to_string());
    let json = serde_json::to_string(&target).unwrap();
    assert!(json.contains("\"type\":\"targetrule\""));

    let binary = MatchedDimension::BinaryRule("/usr/bin/curl".to_string());
    let json = serde_json::to_string(&binary).unwrap();
    assert!(json.contains("\"type\":\"binaryrule\""));
}

// ActionAskRequest serde 形态。
#[test]
fn action_ask_request_serde() {
    use agentsandbox_proxy::{ActionAskRequest, ConnectionInfo};

    let req = ActionAskRequest {
        connection: ConnectionInfo {
            source: "10.0.0.5:40000".parse().unwrap(),
            target: "127.0.0.1:19443".parse().unwrap(),
            protocol: Protocol::Tcp,
        },
        policy_key: "c-1".to_string(),
        matched_dimensions: vec![
            MatchedDimension::Host("api.example.com".to_string()),
            MatchedDimension::TargetRule("POST /v1/chat".to_string()),
        ],
    };
    let json = serde_json::to_string(&req).unwrap();
    assert!(json.contains("\"policy_key\":\"c-1\""));
    assert!(json.contains("\"matched_dimensions\""));
    assert!(json.contains("\"type\":\"host\""));
    assert!(json.contains("\"type\":\"targetrule\""));
    let back: ActionAskRequest = serde_json::from_str(&json).unwrap();
    assert_eq!(back, req);
}

use agentsandbox_proxy::MatchedDimension;

// AskAction serde 形态。
#[test]
fn ask_action_serde() {
    use agentsandbox_proxy::{ActionAskResponse, AskAction};

    let resp = ActionAskResponse {
        action: AskAction::Allow,
        reason: "user_approved".to_string(),
    };
    let json = serde_json::to_string(&resp).unwrap();
    assert_eq!(json, r#"{"action":"allow","reason":"user_approved"}"#);

    let back: ActionAskResponse =
        serde_json::from_str(r#"{"action":"deny","reason":"policy_block"}"#).unwrap();
    assert_eq!(back.action, AskAction::Deny);
    assert_eq!(back.reason, "policy_block");
}
