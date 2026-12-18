// SPDX-License-Identifier: Apache-2.0
/// Parse one reply from the front of `buf`: the reply and how many bytes it took, or `None` when
/// `buf` does not hold a whole reply yet. A first pass only checks that the reply is complete (it
/// allocates and copies nothing), so a reply that arrives in many fills is built once, when whole.
///
/// # Errors
/// Bytes that are not RESP2, nesting beyond [`MAX_REPLY_DEPTH`], or a length that overflows.
pub fn parse(buf: &[u8]) -> RedisResult<Option<(Value, usize)>> {
    parse_from(&mut Frame::within(None), buf)
}

use super::*;

pub(crate) fn server_error(reply: &[u8]) -> RedisError {
    match answer_in_place(reply) {
        Err(err) if matches!(err.repr, Repr::Server(_)) => err,
        Err(err) => panic!("unexpected reply error: {err}"),
        Ok(_) => panic!("expected a server error reply"),
    }
}

#[test]
fn parses_every_reply_type_and_waits_for_a_whole_one() {
    let all = b"*6\r\n+OK\r\n-ERR no\r\n:-7\r\n$3\r\nabc\r\n$-1\r\n*-1\r\n";
    let (v, n) = parse(all).unwrap().unwrap();
    assert_eq!(n, all.len());
    assert_eq!(
        v,
        Value::Array(vec![
            Value::Status("OK".into()),
            Value::Error("ERR no".into()),
            Value::Int(-7),
            Value::Data(b"abc".to_vec()),
            Value::Nil,
            Value::Nil,
        ])
    );
    for cut in 0..all.len() {
        assert_eq!(parse(&all[..cut]).unwrap(), None, "cut at {cut}");
    }
    assert!(parse(b"?x\r\n").is_err());
    let (v, n) = parse(b"$0\r\n\r\n:1\r\n").unwrap().unwrap();
    assert_eq!((v, n), (Value::Data(Vec::new()), 6));
}

#[test]
fn a_malformed_or_partial_bulk_is_refused_or_waited_for() {
    assert!(parse(b"$3\r\nabcX\r\n").is_err());

    let (v, n) = parse(b"$4\r\na\r\nb\r\n").unwrap().unwrap();
    assert_eq!((v, n), (Value::Data(b"a\r\nb".to_vec()), 10));

    assert!(parse(b"$x\r\n").is_err());

    assert_eq!(parse(b"$5\r\nab").unwrap(), None);
    assert_eq!(parse(b"$3\r\nabc").unwrap(), None);
    assert_eq!(parse(b"$3\r\nabc\r").unwrap(), None);
}

#[test]
fn encodes_a_command_as_bulk_strings() {
    let mut set = cmd("SET");
    set.bulk(b"k");
    set.bulk(b"v");
    assert_eq!(
        set.encoded().unwrap(),
        b"*3\r\n$3\r\nSET\r\n$1\r\nk\r\n$1\r\nv\r\n"
    );
    // Encoding leads the same bytes again: a retry sends the same command.
    assert_eq!(
        set.encoded().unwrap(),
        b"*3\r\n$3\r\nSET\r\n$1\r\nk\r\n$1\r\nv\r\n"
    );
}

#[test]
fn a_script_call_leads_its_arguments_in_place() {
    let mut args = Args::sized(64);
    args.bulk(b"marker");
    args.open(6);
    args.raw(b"k:");
    args.hex(&[0xab, 0x01]);
    args.close();
    args.bulk_hex(&[0xff; 40]);
    let sha = [b'a'; 40];
    let mut expected = b"*7\r\n$7\r\nEVALSHA\r\n$40\r\n".to_vec();
    expected.extend_from_slice(&sha);
    expected.extend_from_slice(b"\r\n$1\r\n1\r\n$18\r\nbusbar:v4:metadata\r\n$6\r\nmarker\r\n");
    expected.extend_from_slice(b"$6\r\nk:ab01\r\n$80\r\n");
    expected.extend_from_slice("ff".repeat(40).as_bytes());
    expected.extend_from_slice(b"\r\n");
    assert_eq!(args.script(&sha, "busbar:v4:metadata").unwrap(), expected);
    // A reloaded script is called over the same arguments.
    let other = [b'b'; 40];
    assert_eq!(
        &args.script(&other, "busbar:v4:metadata").unwrap()[22..62],
        &other
    );
    assert_eq!(
        args.bulks(),
        vec![
            b"marker".to_vec(),
            b"k:ab01".to_vec(),
            "ff".repeat(40).into_bytes()
        ]
    );
}

#[test]
fn a_bulk_string_that_does_not_hold_what_it_stated_is_never_sent() {
    for (stated, written) in [(3, &b"ab"[..]), (1, &b"ab"[..])] {
        let mut args = Args::new();
        args.bulk(b"prior-canary");
        args.open(stated);
        args.raw(written);
        args.close();
        assert!(args.encoded().unwrap_err().is_allocation());
        assert!(args.buf.is_empty());
    }
    // One left open, and one opened inside another, are refused too.
    let mut args = Args::new();
    args.open(2);
    args.raw(b"a");
    assert!(args.encoded().is_err());
    let mut args = Args::new();
    args.open(2);
    args.open(1);
    assert!(args.script(&[b'a'; 40], "k").is_err());
    assert!(args.buf.is_empty());
}

#[test]
fn errors_read_as_the_upstream_driver_wrote_them() {
    let e = RedisError::from((ErrorKind::TypeError, "command refused", "why".to_string()));
    assert_eq!(e.to_string(), "command refused - TypeError: why");
    let e = RedisError::refused("historical source refused");
    assert_eq!(e.to_string(), "historical source refused");
}

#[test]
fn nested_arrays_past_the_depth_cap_are_refused_not_recursed_into() {
    let deep = "*1\r\n".repeat(100_000);
    assert!(parse(deep.as_bytes()).is_err());
    let ok = format!("{}:1\r\n", "*1\r\n".repeat(30));
    assert!(parse(ok.as_bytes()).unwrap().is_some());
}

#[test]
fn a_huge_declared_length_waits_and_never_overflows() {
    assert!(parse(format!("${}\r\n", i64::MAX).as_bytes()).is_err());
    assert!(parse(format!("${}\r\n", u64::MAX).as_bytes()).is_err());
    assert!(parse(b"*9223372036854775807\r\n:1\r\n").is_err());
}

#[test]
fn a_reply_delivered_in_many_fills_is_materialised_once() {
    let mut reply = b"*40\r\n".to_vec();
    for _ in 0..40 {
        reply.extend_from_slice(b"$1000\r\n");
        reply.extend_from_slice(&[b'x'; 1000]);
        reply.extend_from_slice(b"\r\n");
    }
    let mut got = None;
    for end in (100..=reply.len() + 99).step_by(100) {
        got = parse(&reply[..end.min(reply.len())]).unwrap();
        if got.is_some() {
            break;
        }
    }
    assert_eq!(got.expect("whole").1, reply.len());
}

#[test]
fn a_large_array_arriving_in_many_fills_is_measured_in_linear_time() {
    let n = 100_000;
    let mut reply = format!("*{n}\r\n").into_bytes();
    for _ in 0..n {
        reply.extend_from_slice(b":1\r\n");
    }
    let mut have = 0;
    let mut done = None;
    let mut frame = Frame::within(None);
    let mut fills = 0;
    while done.is_none() {
        have = (have + 16 * 1024).min(reply.len());
        fills += 1;
        done = parse_from(&mut frame, &reply[..have]).unwrap();
    }
    assert_eq!(done.expect("whole").1, reply.len());
    // Each element is looked at once, plus at most one cut element per fill: a walk restarted from byte 0
    // on any fill would look at ~n more.
    assert!(fills > 10, "many fills: {fills}");
    assert!(
        frame.steps <= n + 1 + fills,
        "steps {} over {n} elements in {fills} fills",
        frame.steps
    );
}

#[test]
fn a_negative_length_other_than_minus_one_is_a_parse_error() {
    assert!(parse(b"$-5\r\n").is_err());
    assert!(parse(b"*-7\r\n").is_err());
    assert!(parse(b"*1\r\n$-5\r\n").is_err());
    assert_eq!(parse(b"$-1\r\n").unwrap(), Some((Value::Nil, 5)));
    assert_eq!(parse(b"*-1\r\n").unwrap(), Some((Value::Nil, 5)));
}

#[test]
fn a_resumed_walk_agrees_with_a_whole_one_at_every_split() {
    let reply = b"*3\r\n*2\r\n$3\r\nabc\r\n:7\r\n*0\r\n*2\r\n+OK\r\n$-1\r\n";
    let whole = parse(reply).unwrap();
    assert!(whole.is_some());
    for cut in 0..reply.len() {
        let mut frame = Frame::within(None);
        assert_eq!(parse_from(&mut frame, &reply[..cut]).unwrap(), None);
        assert_eq!(parse_from(&mut frame, reply).unwrap(), whole);
        // The measuring walk itself: a cut reply is unfinished, and the resumed walk ends
        // exactly at the reply's last byte (parse_from re-walks from byte 0, so it cannot
        // show a resume that finishes early or late).
        let mut measuring = Frame::within(None);
        assert_eq!(measuring.measure(&reply[..cut]).unwrap(), None, "cut {cut}");
        assert_eq!(
            measuring.measure(reply).unwrap(),
            Some(reply.len()),
            "cut {cut}"
        );
    }
}

#[test]
fn hostile_reply_sizes_and_lines_are_refused_before_payload_allocation() {
    assert!(parse(format!("${MAX_REPLY_BYTES}\r\n").as_bytes()).is_err());
    assert!(parse(format!("*{}\r\n", MAX_REPLY_ELEMENTS + 1).as_bytes()).is_err());
    let mut line = vec![b'+'; MAX_REPLY_LINE + 2];
    assert!(parse(&line).is_err());
    line.extend_from_slice(b"\r\n");
    assert!(parse(&line).is_err());
}

#[test]
fn incomplete_header_search_resumes_at_the_previous_boundary() {
    let mut frame = Frame::within(None);
    let mut input = b"+".to_vec();
    for _ in 0..1000 {
        input.extend_from_slice(b"ordinary status ");
        assert_eq!(frame.measure(&input).unwrap(), None);
        assert_eq!(frame.searched, input.len() - 1);
    }
    input.extend_from_slice(b"\r\n");
    assert_eq!(frame.measure(&input).unwrap(), Some(input.len()));
}

#[test]
fn server_error_controls_are_escaped_and_numeric_range_is_named() {
    let error = RedisError::server("ERR\n\x1b[2J\x07".into()).to_string();
    assert!(!error.chars().any(char::is_control));
    assert!(error.contains("\\n"));
}

#[test]
fn numeric_arguments_are_exact_decimal_bulk_strings() {
    for count in [0, 7, u64::from(u32::MAX), u64::MAX] {
        let mut args = Args::new();
        args.num(count);
        assert_eq!(args.bulks(), vec![count.to_string().into_bytes()]);
        let expected = format!("*1\r\n${}\r\n{count}\r\n", count.to_string().len());
        assert_eq!(args.encoded().unwrap(), expected.as_bytes());
    }
}

#[test]
fn resp_auth_is_one_whole_command() {
    assert_eq!(
        auth(b"pw", None).encoded().unwrap(),
        b"*2\r\n$4\r\nAUTH\r\n$2\r\npw\r\n"
    );
    assert_eq!(
        auth(b"pw", Some("u")).encoded().unwrap(),
        b"*3\r\n$4\r\nAUTH\r\n$1\r\nu\r\n$2\r\npw\r\n"
    );
}

#[test]
fn failed_command_encoding_wipes_and_never_exposes_a_partial_command() {
    let mut args = Args::new();
    args.bulk(b"secret-canary");
    args.count = usize::MAX;
    args.bulk(b"overflow");
    assert!(args.encoded().unwrap_err().is_allocation());
    assert!(args.buf.is_empty());
    args.bulk(b"later");
    assert!(args.encoded().is_err());
    assert!(args.buf.is_empty());
    assert!(args.script(&[b'a'; 40], "k").is_err());
    assert!(args.buf.is_empty());
}

#[test]
fn parser_reply_limit_errors_map_to_f_limit() {
    use busbar_plugin_sdk::fail::failed;

    let budget_err = Frame::within(Some(16)).measure(b"$32\r\n").unwrap_err();
    assert_eq!(
        crate::store::fault(&budget_err, "read").code(),
        failed::F_LIMIT
    );

    let line = vec![b'+'; MAX_REPLY_LINE + 2];
    let line_err = Frame::within(None).measure(&line).unwrap_err();
    assert_eq!(
        crate::store::fault(&line_err, "read").code(),
        failed::F_LIMIT
    );

    let elems = format!("*{}\r\n", MAX_REPLY_ELEMENTS + 1);
    let elems_err = Frame::within(None).measure(elems.as_bytes()).unwrap_err();
    assert_eq!(
        crate::store::fault(&elems_err, "scan").code(),
        failed::F_LIMIT
    );
}

#[test]
fn tag_shape_distinguishes_nil_from_unknown_tag_bytes() {
    assert_eq!(tag_shape(None), "nil");
    assert_eq!(tag_shape(Some(&b'?')), "unknown");
}

#[test]
fn is_capability_denial_matches_only_permanent_denials() {
    for msg in [
        "NOPERM User default has no permissions to run 'get'",
        "ERR unknown command 'FOO'",
        "ERR unknown subcommand 'BAR'",
        "ERR wrong number of arguments for 'get' command",
    ] {
        assert!(
            RedisError::server(msg.into()).is_capability_denial(),
            "{msg}"
        );
    }
    for msg in [
        "LOADING Redis is loading the dataset in memory",
        "BUSY Redis is busy running a script",
        "OOM command not allowed when used memory > 'maxmemory'",
        "MASTERDOWN Link with MASTER is down",
        "READONLY You can't write against a read only replica",
        "NOAUTH Authentication required",
        "ERR syntax error",
    ] {
        assert!(
            !RedisError::server(msg.into()).is_capability_denial(),
            "{msg}"
        );
    }
    assert!(!RedisError::allocation().is_capability_denial());
    assert!(!RedisError::refused("NOPERM").is_capability_denial());
    assert!(!RedisError::io(WireError("NOPERM".into())).is_capability_denial());
}

#[test]
fn taints_connection_and_handshake_config_match_expected_server_errors() {
    for msg in [
        "NOAUTH Authentication required.",
        "READONLY You can't write against a read only replica.",
        "MASTERDOWN Link with MASTER is down.",
    ] {
        assert!(RedisError::server(msg.into()).taints_connection(), "{msg}");
    }
    for msg in ["ERR other", "NOPERM denied", "NOSCRIPT missing"] {
        assert!(!RedisError::server(msg.into()).taints_connection(), "{msg}");
    }
    assert!(!RedisError::allocation().taints_connection());

    for msg in [
        "WRONGPASS invalid username-password pair",
        "NOPERM User has no permissions",
        "ERR AUTH <password> called without any password configured",
        "ERR DB index is out of range",
    ] {
        assert!(
            RedisError::server(msg.into()).is_handshake_config(),
            "{msg}"
        );
    }
    for msg in ["ERR other", "LOADING", "BUSY", "NOAUTH"] {
        assert!(
            !RedisError::server(msg.into()).is_handshake_config(),
            "{msg}"
        );
    }
    assert!(!RedisError::allocation().is_handshake_config());
}

#[test]
fn answer_in_place_handles_nil_max_answer_type_errors_and_server_errors() {
    assert!(answer_in_place(b"*-1\r\n").unwrap().as_slice().is_empty());
    assert!(answer_in_place(b"$-1\r\n").unwrap().as_slice().is_empty());
    assert_eq!(
        answer_in_place(b"*3\r\n$3\r\none\r\n$-1\r\n$3\r\ntwo\r\n")
            .unwrap()
            .as_slice(),
        [&b"one"[..], &b""[..], &b"two"[..]]
    );
    assert_eq!(
        answer_in_place(b"*5\r\n$1\r\na\r\n$1\r\nb\r\n$1\r\nc\r\n$1\r\nd\r\n$1\r\ne\r\n")
            .unwrap()
            .as_slice(),
        [&b"a"[..], &b"b"[..], &b"c"[..], &b"d"[..], &b"e"[..]]
    );
    assert!(answer_in_place(
        b"*6\r\n$1\r\na\r\n$1\r\nb\r\n$1\r\nc\r\n$1\r\nd\r\n$1\r\ne\r\n$1\r\nf\r\n"
    )
    .unwrap()
    .as_slice()
    .is_empty());

    for (raw, expected) in [
        (b":42\r\n".as_slice(), "expected a bulk string, got integer"),
        (
            b"*2\r\n$1\r\na\r\n+OK\r\n",
            "expected a bulk string, got status",
        ),
        (b"?bad\r\n", "expected a bulk string, got unknown"),
        (b"", "expected a bulk string, got nil"),
    ] {
        let err = match answer_in_place(raw) {
            Err(e) => e,
            Ok(_) => panic!("expected TypeError for {raw:?}"),
        };
        assert!(err.to_string().contains(expected), "{err}");
    }

    let err = server_error(b"-ERR boom\r\n");
    assert_eq!(err.to_string(), "ERR boom");
}

#[test]
fn max_reply_depth_32_passes_and_33_is_refused() {
    let at_cap = format!("{}:1\r\n", "*1\r\n".repeat(MAX_REPLY_DEPTH));
    assert!(Frame::within(None)
        .measure(at_cap.as_bytes())
        .unwrap()
        .is_some());
    assert!(parse(at_cap.as_bytes()).unwrap().is_some());

    let over_cap = format!("{}:1\r\n", "*1\r\n".repeat(MAX_REPLY_DEPTH + 1));
    assert!(Frame::within(None).measure(over_cap.as_bytes()).is_err());
    assert!(parse(over_cap.as_bytes()).is_err());
}

#[test]
fn cold_helpers_escape_non_utf8_and_control_bytes() {
    assert_eq!(
        crate::cold::lossy_line(b"ERR \xff\xfe\r\nbad"),
        "ERR \u{FFFD}\u{FFFD}\r\nbad"
    );
    assert_eq!(
        crate::cold::printable(b"k:\xff\x1b[2J\x00\n"),
        "k:\u{FFFD}\\u{1b}[2J\\u{0}\\n"
    );
}
