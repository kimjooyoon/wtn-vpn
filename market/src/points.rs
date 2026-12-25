use async_graphql::Result;
use serde::Deserialize;
use serde_json::{Value, json, value::RawValue};
use sha2::{Digest, Sha256};

fn account(value: &Value) -> Result<&str> {
    value
        .as_str()
        .filter(|s| {
            (1..=64).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        .ok_or_else(|| "invalid_agent_account".into())
}

pub fn allocation(spec: &Value) -> Result<Value> {
    let team = account(&spec["team"])?;
    let pool = account(&spec["pool"])?;
    let total = spec["supply"].as_u64().ok_or("integer_supply_required")?;
    if team == pool || !(2..=2_000_000_000).contains(&total) || !total.is_multiple_of(2) {
        return Err("distinct_accounts_and_even_supply_required".into());
    }
    let half = total / 2;
    Ok(
        json!({"unit":"WTN","issued":false,"supply":total,"team":{"account":team,"points":half},"pool":{"account":pool,"points":half},
        "events":[format!("deposit {team} {half}"),format!("deposit {pool} {half}")],
        "_links":{"seal":{"command":"wtn-chain","operation":"init-agents","argv_template":["wtn-chain","{node}","init-agents","{market}",team,"{team_public_key}",pool,"{pool_public_key}","{validator_public_keys...}"],"requires":["signed_initial_market","distinct_registered_wallet_keys","3..64 distinct validators"]}}}),
    )
}

pub fn opportunities(spec: &Value) -> Result<Value> {
    let agent = account(&spec["agent"])?;
    let budget = spec["budget"].as_u64().ok_or("point_budget_required")?;
    let options = spec["options"]
        .as_array()
        .filter(|a| (1..=256).contains(&a.len()))
        .ok_or("expected_1_to_256_options")?;
    let mut costs = Vec::with_capacity(options.len());
    let mut limits = Vec::with_capacity(options.len());
    for option in options {
        let cost = option["cost"]
            .as_u64()
            .filter(|&n| n <= 256_000_000_000)
            .ok_or("invalid_group_cost")?;
        let capacity = option["capacity"]
            .as_u64()
            .filter(|n| (1..=50).contains(n))
            .ok_or("invalid_capacity")?;
        let limit = capacity.min(budget.checked_div(cost).unwrap_or(capacity));
        if limit == 0 {
            return Err("option_exceeds_point_budget".into());
        }
        costs.push(cost);
        limits.push(limit);
    }
    Ok(
        json!({"unit":"WTN","decision":"scan","settled":false,"access_granted":false,
        "_links":{"next":{"method":"tools/call","params":{"name":"demand","arguments":{
        "who":agent,"cost":costs[0],"costs":costs,"limit":limits,"screened":true,"assigned_only":true,
        "winner_only":true,"curve_only":true,"include_groups":true,"since":"start","delta":true,"save_policy":true},"_meta":{"io.github.kimjooyoon/links":true,"io.github.kimjooyoon/structuredOnly":true}}}}}),
    )
}

#[test]
fn seller_screen_bounds_every_option_and_never_grants_access() {
    let mut spec = json!({"agent":"provider","budget":100,"options":[{"cost":0,"capacity":50},{"cost":17,"capacity":20},{"cost":100,"capacity":1}]});
    let plan = opportunities(&spec).unwrap();
    let params = &plan["_links"]["next"]["params"];
    assert_eq!(params["name"], "demand");
    assert_eq!(params["_meta"]["io.github.kimjooyoon/links"], true);
    assert_eq!(params["arguments"]["limit"], json!([50, 5, 1]));
    assert_eq!(params["arguments"]["costs"], json!([0, 17, 100]));
    for flag in [
        "assigned_only",
        "screened",
        "winner_only",
        "include_groups",
        "delta",
        "save_policy",
    ] {
        assert_eq!(params["arguments"][flag], true);
    }
    assert_eq!(plan["access_granted"], false);
    for (path, bad) in [
        ("/agent", json!("x y")),
        ("/budget", json!(99)),
        ("/options/0/cost", json!(-1)),
        ("/options/0/capacity", json!(51)),
        ("/options/0/capacity", json!(0)),
        ("/options", json!([])),
    ] {
        let mut altered = spec.clone();
        *altered.pointer_mut(path).unwrap() = bad;
        assert!(opportunities(&altered).is_err());
    }
    spec["options"] = json!(vec![spec["options"][0].clone(); 256]);
    assert!(opportunities(&spec).is_ok());
    spec["options"].as_array_mut().unwrap().push(Value::Null);
    assert!(opportunities(&spec).is_err());
}

fn identifier(s: &str) -> bool {
    !s.is_empty()
        && !s.contains(['#', '"'])
        && !s.chars().any(|c| c.is_whitespace() || c.is_control())
}

type Candidate<'a> = (&'a Value, Option<&'a RawValue>, Option<&'a str>);

fn verified(
    (q, raw, source): Candidate<'_>,
    agent: &str,
    sellers: &[Value],
    need: &str,
    cost: u64,
    stake: u64,
) -> Option<()> {
    let free = q["spend"]["free"].as_u64()?;
    if free.checked_add(q["spend"]["earned"].as_u64()?)? != cost {
        return None;
    }
    let mut digest = Sha256::new();
    digest.update(format!("wtn quote v2\n{free}"));
    let (mut total, mut bond) = (0u64, 0u64);
    let proof = |word: &str| word.starts_with("check-") || word.starts_with("sha256-");
    let decoded;
    let offers = if let Some(raw) = raw {
        decoded = serde_json::from_str::<Value>(raw.get()).ok()?;
        &decoded
    } else {
        &q["offers"]
    };
    if source.is_none() && q.get("offer_source").is_some() {
        return None;
    }
    let mut rebound = String::new();
    for line in offers.as_array()? {
        let line = line.as_str()?;
        if line.contains(['\n', '\r']) {
            return None;
        }
        let line = if let Some(original) = source {
            let suffix = line
                .strip_prefix("offer ")?
                .strip_prefix(original)?
                .strip_prefix('.')?;
            rebound.clear();
            rebound.push_str("offer ");
            rebound.push_str(need);
            rebound.push('.');
            rebound.push_str(suffix);
            rebound.as_str()
        } else {
            line
        };
        digest.update(b"\n");
        digest.update(line);
        if line.starts_with("# ") {
            continue;
        }
        let mut words = line.split(' ');
        if words.next()? != "offer"
            || words
                .next()?
                .strip_prefix(need)?
                .strip_prefix('.')?
                .is_empty()
            || words.next()? != agent
        {
            return None;
        }
        let amount = words.next()?.parse::<u64>().ok()?;
        let seller = words.next()?;
        if amount == 0 || seller == agent || !sellers.iter().any(|s| s == seller) {
            return None;
        }
        total = total.checked_add(amount)?;
        match words.next() {
            None if !proof(seller) => bond = bond.checked_add(amount)?,
            Some(p) if proof(p) && words.next().is_none() => (),
            _ => return None,
        }
    }
    (total == cost && bond == stake && q["quote_id"] == format!("{:x}", digest.finalize()))
        .then_some(())
}

fn rows(quotes: &Value) -> Result<&[Value]> {
    if let Some(items) = quotes.as_array() {
        return if items.len() <= 256 {
            Ok(items)
        } else {
            Err("expected_up_to_256_wtn_quotes".into())
        };
    }
    if quotes.get("error").is_some() || quotes.get("isError").is_some_and(|v| v != false) {
        return Err("failed_wtn_result".into());
    }
    let page = quotes.get("structuredContent").unwrap_or(quotes);
    let items = page["items"]
        .as_array()
        .filter(|a| (1..=64).contains(&a.len()))
        .ok_or("expected_wtn_quote_page")?;
    if let Some(positions) = page.get("positions") {
        let indices = positions
            .as_array()
            .filter(|a| a.len() <= 64)
            .ok_or("invalid_quote_positions")?;
        let mut seen = 0;
        for index in indices {
            let i = index
                .as_u64()
                .filter(|&i| i <= seen)
                .ok_or("invalid_quote_order")?;
            if i == seen {
                seen += 1;
            }
        }
        if seen != items.len() as u64 {
            return Err("incomplete_quote_positions".into());
        }
    }
    Ok(items)
}

pub fn route(policy: &Value, quotes: &Value) -> Result<Value> {
    let batch: Vec<_> = rows(quotes)?.iter().map(|q| (q, None, None)).collect();
    decide(policy, Some(&batch))
}

fn decide(policy: &Value, quotes: Option<&[Candidate<'_>]>) -> Result<Value> {
    let agent = account(&policy["agent"])?;
    let budget = policy["budget"].as_u64().ok_or("point_budget_required")?;
    let reserve = policy["reserve"].as_u64().ok_or("reserve_required")?;
    let stake_cap = policy["max_stake"].as_u64().ok_or("stake_limit_required")?;
    let sellers = policy["sellers"]
        .as_array()
        .filter(|s| {
            (1..=256).contains(&s.len()) && s.iter().all(|v| v.as_str().is_some_and(identifier))
        })
        .ok_or("pinned_sellers_required")?;
    let needs = policy["values"]
        .as_object()
        .ok_or("agent_values_required")?;
    let Some(quotes) = quotes else {
        if !(1..=64).contains(&needs.len())
            || !needs.iter().all(|(id, v)| identifier(id) && v.is_u64())
        {
            return Err("expected_1_to_64_valued_wtn_needs".into());
        }
        return Ok(json!({"decision":"quote","agent":agent,"unit":"WTN",
            "_links":{"next":{"method":"tools/call","params":{"name":"quotes","arguments":{"needs":needs.keys().collect::<Vec<_>>(),"compact":true},"_meta":{"io.github.kimjooyoon/structuredOnly":true}}}}}));
    };
    let mut candidates = Vec::new();
    for &(q, raw, source) in quotes {
        let (Some(need), Some(hash), Some(cost), Some(stake), Some(balance)) = (
            q["need"].as_str(),
            q["quote_id"].as_str(),
            q["cost"].as_u64(),
            q["stake"].as_u64(),
            q["balance"].as_u64(),
        ) else {
            continue;
        };
        let Some(value) = needs.get(need).and_then(Value::as_u64) else {
            continue;
        };
        let Some(exposure) = cost.checked_add(stake) else {
            continue;
        };
        if !identifier(need)
            || q.get("error").is_some()
            || q["payer"] != agent
            || hash.len() != 64
            || q.get("refused") != Some(&Value::Null)
            || q["shortfall"] != 0
            || !q["warnings"].as_array().is_some_and(Vec::is_empty)
            || stake > stake_cap
            || cost == 0
            || value <= cost
            || exposure > budget
            || balance.checked_sub(exposure).is_none_or(|n| n < reserve)
        {
            continue;
        }
        candidates.push((value - cost, need, cost, stake, hash, (q, raw, source)));
    }
    candidates.sort_by_key(|c| std::cmp::Reverse(c.0));
    let Some((best_surplus, need, cost, stake, hash, _)) =
        candidates
            .into_iter()
            .find(|&(_, need, cost, stake, _, q)| {
                verified(q, agent, sellers, need, cost, stake).is_some()
            })
    else {
        return Ok(json!({"decision":"hold","agent":agent,"unit":"WTN"}));
    };
    let guard = json!({"reserve":reserve,"cost":cost,"stake":stake,"sellers":sellers});
    Ok(
        json!({"decision":"buy","agent":agent,"need":need,"unit":"WTN","cost":cost,"stake":stake,"estimated_surplus":best_surplus,
        "_links":{"next":{"method":"tools/call","params":{"name":"buy","arguments":{"need":need,"quote_id":hash,"guard":guard}}}}}),
    )
}

fn reject_error<'de, D: serde::Deserializer<'de>>(_: D) -> std::result::Result<(), D::Error> {
    Err(serde::de::Error::custom("failed_wtn_result"))
}

fn page_entries<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    input: D,
) -> std::result::Result<Vec<T>, D::Error> {
    struct Entries<T>(std::marker::PhantomData<T>);
    impl<'de, T: Deserialize<'de>> serde::de::Visitor<'de> for Entries<T> {
        type Value = Vec<T>;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("at most 64 entries")
        }
        fn visit_seq<A: serde::de::SeqAccess<'de>>(
            self,
            mut seq: A,
        ) -> std::result::Result<Vec<T>, A::Error> {
            let mut entries = Vec::new();
            while let Some(item) = seq.next_element()? {
                if entries.len() == 64 {
                    return Err(serde::de::Error::invalid_length(65, &self));
                }
                entries.push(item);
            }
            Ok(entries)
        }
    }
    input.deserialize_seq(Entries(std::marker::PhantomData))
}

#[derive(Deserialize)]
struct Reply<'a> {
    jsonrpc: String,
    id: Value,
    #[serde(borrow)]
    result: Call<'a>,
    #[serde(default, rename = "error", deserialize_with = "reject_error")]
    _error: (),
}

#[derive(Deserialize)]
struct Call<'a> {
    #[serde(borrow, rename = "structuredContent")]
    page: Page<'a>,
    #[serde(default, rename = "isError")]
    failed: bool,
    #[serde(default, rename = "error", deserialize_with = "reject_error")]
    _error: (),
}

#[derive(Deserialize)]
struct Page<'a> {
    #[serde(default)]
    unchanged: bool,
    revision: Option<String>,
    #[serde(default, borrow, deserialize_with = "page_entries")]
    items: Vec<Item<'a>>,
    #[serde(default, deserialize_with = "page_entries")]
    positions: Vec<u8>,
}

#[derive(Deserialize)]
struct Item<'a> {
    #[serde(borrow)]
    offers: Option<&'a RawValue>,
    #[serde(flatten)]
    fields: Value,
}

pub fn exchange(
    mut input: impl std::io::BufRead,
    mut output: impl std::io::Write,
    stream: bool,
) -> Result<()> {
    use std::io::{BufRead, Read};
    let mut frame = Vec::new();
    let mut read = |limit: u64, data: &mut Vec<u8>| -> Result<bool> {
        data.clear();
        let n = input.by_ref().take(limit + 1).read_until(b'\n', data)?;
        if n as u64 > limit {
            return Err("wtn_frame_limit_exceeded".into());
        }
        Ok(n > 0)
    };
    let mut sequence = 0u64;
    let mut hold: Option<([u8; 32], String)> = None;
    loop {
        if !read(65536, &mut frame)? {
            return if stream {
                Ok(())
            } else {
                Err("missing_policy".into())
            };
        }
        let policy: Value = serde_json::from_slice(&frame)?;
        let watch = stream && policy["watch"] == true;
        let key = watch.then(|| <[u8; 32]>::from(Sha256::digest(&frame)));
        let mut request = decide(&policy, None)?;
        let next = &mut request["_links"]["next"];
        if stream && policy["factor"] == true {
            next["params"]["arguments"]["factor"] = true.into();
        }
        if let Some(key) = key {
            let since = hold
                .as_ref()
                .filter(|(old, _)| *old == key)
                .map_or("start", |(_, token)| token.as_str());
            next["params"]["arguments"]["since"] = since.into();
        }
        if stream {
            sequence = sequence.checked_add(1).ok_or("route_sequence_exhausted")?;
            next["jsonrpc"] = "2.0".into();
            next["id"] = format!("wtn-route-{sequence}").into();
        }
        writeln!(output, "{request}")?;
        output.flush()?;
        if !read(1024 * 1024 + 65536, &mut frame)? {
            return if stream {
                Err("missing_wtn_reply".into())
            } else {
                Ok(())
            };
        }
        let reply: Reply<'_> = serde_json::from_slice(&frame)?;
        if stream && reply.id != request["_links"]["next"]["id"] {
            return Err("unexpected_wtn_reply_id".into());
        }
        let revision = reply.result.page.revision.as_deref();
        if watch
            && !revision.is_some_and(|r| r.len() == 64 && r.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            return Err("expected_quote_revision".into());
        }
        let token = key.zip(reply.result.page.revision.clone());
        let decision = answer(&policy, &request, reply)?;
        hold = token.filter(|_| decision["decision"] == "hold");
        if hold.is_some() && frame.capacity() > 65536 {
            frame = Vec::new();
        }
        writeln!(output, "{decision}")?;
        output.flush()?;
        if !stream {
            return Ok(());
        }
    }
}

fn answer(policy: &Value, request: &Value, reply: Reply<'_>) -> Result<Value> {
    if reply.jsonrpc != "2.0"
        || !(reply.id.is_string() || reply.id.is_number())
        || reply.result.failed
    {
        return Err("expected_successful_mcp_response".into());
    }
    let page = reply.result.page;
    if page.unchanged {
        let since = &request["_links"]["next"]["params"]["arguments"]["since"];
        if !page.items.is_empty()
            || !page.positions.is_empty()
            || !since
                .as_str()
                .is_some_and(|s| s.len() == 64 && Some(s) == page.revision.as_deref())
        {
            return Err("unexpected_unchanged_reply".into());
        }
        return decide(policy, Some(&[]));
    }
    let ids = request["_links"]["next"]["params"]["arguments"]["needs"]
        .as_array()
        .unwrap();
    if page.items.len() != ids.len() || page.positions.into_iter().ne(0..ids.len() as u8) {
        return Err("quote_page_does_not_match_requested_needs".into());
    }
    let mut batch = Vec::with_capacity(ids.len());
    for (item, id) in page.items.iter().zip(ids) {
        let q = &item.fields;
        if q.get("error").is_some() {
            if q["id"] != *id || q.get("need").is_some() {
                return Err("mismatched_wtn_error".into());
            }
        } else if q["need"] != *id {
            return Err("mismatched_wtn_need".into());
        }
        if let Some(index) = q.get("offer_source") {
            let source = index
                .as_u64()
                .and_then(|n| usize::try_from(n).ok())
                .filter(|&i| i < batch.len())
                .and_then(|i| page.items.get(i))
                .ok_or("expected_earlier_offer_source")?;
            if request["_links"]["next"]["params"]["arguments"]["factor"] != true
                || item.offers.is_some()
                || q.get("error").is_some()
                || source.fields.get("offer_source").is_some()
                || source.fields.get("error").is_some()
                || id.as_str().is_none_or(|s| s.len() > 100)
            {
                return Err("invalid_offer_source".into());
            }
            let name = source.fields["need"]
                .as_str()
                .filter(|s| s.len() <= 100)
                .ok_or("invalid_source_need")?;
            let raw = source.offers.ok_or("missing_source_offers")?;
            batch.push((q, Some(raw), Some(name)));
        } else {
            batch.push((q, item.offers, None));
        }
    }
    decide(policy, Some(&batch))
}

#[test]
fn agent_budget_and_allocation_are_bounded() {
    let split = allocation(&json!({"team":"team","pool":"pool","supply":1000})).unwrap();
    assert_eq!(
        split["events"],
        json!(["deposit team 500", "deposit pool 500"])
    );
    let seal = &split["_links"]["seal"];
    assert_eq!(seal["operation"], "init-agents");
    assert_eq!(seal["argv_template"][4], "team");
    assert_eq!(seal["argv_template"][6], "pool");
    assert_eq!(split["issued"], false);
    for (name, total) in [
        ("pool", 200),
        ("a", 3),
        ("a\n", 200),
        ("a", 0),
        ("a", 2_000_000_002),
    ] {
        assert!(allocation(&json!({"team":name,"pool":"pool","supply":total})).is_err());
    }
    let policy = json!({"agent":"a","sellers":["b"],"values":{"n":40,"k":41},"budget":20,"reserve":10,"max_stake":10});
    let q = json!({"need":"n","payer":"a","shortfall":0,"warnings":[],"refused":null,"balance":30,"cost":10,"stake":10,"offers":["offer n.x a 10 b"],"spend":{"free":0,"earned":10},"quote_id":"9d19bf8480cdcb3d7424a99429f95f15d9a8e9688056749215c4bfe6c064a953"});
    let mut k = q.clone();
    k["need"] = "k".into();
    k["offers"] = json!(["offer k.x a 10 b"]);
    assert_eq!(route(&policy, &json!([k, q])).unwrap()["need"], "n");
    k["quote_id"] = "d618058da57d7387c4fe89486c1f00bb6445f21b3ff5b25eda4d8a7007efe3fd".into();
    let buy = route(&policy, &json!([q, k])).unwrap();
    assert_eq!(buy["need"], "k");
    assert_eq!(
        buy["_links"]["next"]["params"]["arguments"]["guard"],
        json!({"reserve":10,"stake":10,"cost":10,"sellers":["b"]})
    );
    k["offers"] = json!(["offer k.x a 6 b check-code", "offer k.y a 4 b"]);
    k["quote_id"] = "99330e3dbe574f01c1c2847b5fc857c9d9196281e30337c0ce2fafda264a2aaa".into();
    k["stake"] = json!(4);
    assert_eq!(route(&policy, &json!([k])).unwrap()["stake"], 4);
    for line in [
        "offer n.x a 10 c",
        "offer n.x a 10 a",
        "offer k.x a 10 b",
        "offer n.x a 10 b extra",
        "offer n.x a 10 b check-code",
        "offer n.x a 11 b",
    ] {
        let mut invalid = q.clone();
        invalid["offers"] = json!([line]);
        invalid["quote_id"] =
            format!("{:x}", Sha256::digest(format!("wtn quote v2\n0\n{line}"))).into();
        assert_eq!(
            route(&policy, &json!([invalid])).unwrap()["decision"],
            "hold"
        );
        assert_eq!(route(&policy, &json!([invalid, q])).unwrap()["need"], "n");
    }
    for (key, bad) in [
        ("balance", json!(29)),
        ("stake", json!(0)),
        ("quote_id", json!("a".repeat(64))),
        ("offers", json!([null])),
        ("spend", json!({"free":1,"earned":9})),
        ("spend", json!({"free":0,"earned":9})),
        ("need", json!("k")),
        ("payer", json!("b")),
        ("stake", json!(11)),
        ("warnings", json!(["risk"])),
        ("offers", json!(["offer n.x a 10 c"])),
        ("cost", json!(1)),
        ("quote_id", Value::Null),
    ] {
        let mut altered = q.clone();
        altered[key] = bad;
        assert_eq!(
            route(&policy, &json!([altered])).unwrap()["decision"],
            "hold"
        );
    }
}

#[test]
fn compact_route_preserves_ties_and_skips_invalid_high_bids() {
    let mut policy = json!({"agent":"a","sellers":["b"],"values":{"n":40,"k":40},"budget":20,"reserve":10,"max_stake":10});
    let quote = |id: &str| {
        let line = format!("offer {id}.x a 10 b");
        let hash = format!("{:x}", Sha256::digest(format!("wtn quote v2\n0\n{line}")));
        json!({"need":id,"payer":"a","shortfall":0,"warnings":[],"refused":null,"balance":30,"cost":10,"stake":10,"offers":[line],"spend":{"free":0,"earned":10},"quote_id":hash})
    };
    let mut page = json!({"items":[quote("n"),quote("k")],"positions":[0,0,1,0,1]});
    let first = route(&policy, &page).unwrap();
    assert_eq!(first["need"], "n");
    assert_eq!(first, route(&policy, &page["items"]).unwrap());
    assert_eq!(
        first,
        route(&policy, &json!({"structuredContent":page})).unwrap()
    );
    policy["values"]["k"] = 50.into();
    assert_eq!(route(&policy, &page).unwrap()["need"], "k");
    page["items"][1]["quote_id"] = "a".repeat(64).into();
    assert_eq!(route(&policy, &page).unwrap(), first);
    page["items"][0]["error"] = "retracted".into();
    assert_eq!(route(&policy, &page).unwrap()["decision"], "hold");
    for bad in [
        json!([1, 0]),
        json!([0, 2, 1]),
        json!([0]),
        json!([0, -1]),
        json!([0, "1"]),
        json!(vec![0; 65]),
        Value::Null,
    ] {
        page["positions"] = bad;
        assert!(route(&policy, &page).is_err());
    }
}

#[test]
fn exchange_binds_order_and_rejects_oversized_or_failed_frames() {
    let policy = json!({"agent":"a","sellers":["b"],"values":{"n":40},"budget":20,"reserve":10,"max_stake":10});
    let mut reply = json!({"jsonrpc":"2.0","id":1,"result":{"structuredContent":{"items":[{"id":"n","error":"missing"}],"positions":[0]}}});
    let run = |text: String| {
        let mut out = Vec::new();
        let result = exchange(text.as_bytes(), &mut out, false);
        let lines = String::from_utf8(out)
            .unwrap()
            .lines()
            .map(|s| serde_json::from_str::<Value>(s).unwrap())
            .collect::<Vec<_>>();
        if result.is_err() {
            assert!(lines.len() <= 1);
        }
        result.map(|_| lines)
    };
    let frames = run(format!("{policy}\n{reply}\n")).unwrap();
    assert_eq!(
        frames[0]["_links"]["next"]["params"]["arguments"],
        json!({"compact":true,"needs":["n"]})
    );
    assert_eq!(frames[1]["decision"], "hold");
    for (pointer, bad) in [
        ("/result/structuredContent/items/0/id", json!("other")),
        ("/result/structuredContent/positions", json!([0, 0])),
        ("/jsonrpc", json!("1.0")),
        ("/id", Value::Null),
    ] {
        let mut altered = reply.clone();
        *altered.pointer_mut(pointer).unwrap() = bad;
        assert!(run(format!("{policy}\n{altered}\n")).is_err());
    }
    let pad = |value: &Value, limit: usize| {
        let raw = value.to_string();
        format!("{raw}{}\n", " ".repeat(limit - 1 - raw.len()))
    };
    let exact = pad(&policy, 65536) + &pad(&reply, 1114112);
    assert_eq!(run(exact.clone()).unwrap(), frames);
    assert!(run(format!(" {exact}")).is_err());
    assert!(run(exact.replacen('\n', "\n ", 1)).is_err());
    reply["result"]["isError"] = true.into();
    assert!(run(format!("{policy}\n{reply}\n")).is_err());
}

#[test]
fn exchange_checks_deferred_offers_before_buy_and_limits_page_entries() {
    let policy = json!({"agent":"a","sellers":["b"],"values":{"a":60,"b":50},"budget":20,"reserve":10,"max_stake":10});
    let item = |need: &str| {
        let line = format!("offer {need}.p a 10 b");
        let hash = format!("{:x}", Sha256::digest(format!("wtn quote v2\n0\n{line}")));
        json!({"need":need,"payer":"a","quote_id":hash,"cost":10,"stake":10,"balance":30,"shortfall":0,"refused":null,"warnings":[],"spend":{"free":0,"earned":10},"offers":[line]})
    };
    let mut reply = json!({"jsonrpc":"2.0","id":"1","result":{"structuredContent":{"items":[item("a"),item("b")],"positions":[0,1]}}});
    let run = |frame: &Value| {
        let mut out = Vec::new();
        exchange(format!("{policy}\n{frame}\n").as_bytes(), &mut out, false)?;
        Ok::<Value, async_graphql::Error>(
            serde_json::from_str(std::str::from_utf8(&out).unwrap().lines().nth(1).unwrap())
                .unwrap(),
        )
    };
    assert_eq!(run(&reply).unwrap()["need"], "a");
    for invalid in [
        Value::Null,
        json!([1]),
        json!(["offer a.p a 10 c"]),
        json!({"x":"bad"}),
    ] {
        reply["result"]["structuredContent"]["items"][0]["offers"] = invalid;
        assert_eq!(run(&reply).unwrap()["need"], "b");
    }
    reply["result"]["structuredContent"]["items"][1]["offers"] = json!([]);
    assert_eq!(run(&reply).unwrap()["decision"], "hold");
    for pointer in ["/error", "/result/error"] {
        let mut failed = reply.clone();
        if pointer == "/error" {
            failed["error"] = Value::Null;
        } else {
            failed["result"]["error"] = json!({});
        }
        assert!(run(&failed).is_err());
    }
    for key in ["items", "positions"] {
        let mut large = reply.clone();
        large["result"]["structuredContent"][key] = if key == "items" {
            json!(vec![json!({}); 65])
        } else {
            json!(vec![0; 65])
        };
        assert!(run(&large).unwrap_err().message.contains("at most 64"));
    }
}

#[test]
fn stream_rechecks_each_policy_and_stops_on_stale_or_missing_replies() {
    let policy = json!({"agent":"a","sellers":["b"],"values":{"n":40},"budget":20,"reserve":10,"max_stake":10});
    let item = json!({"need":"n","payer":"a","shortfall":0,"warnings":[],"refused":null,"balance":30,"cost":10,"stake":10,"offers":["offer n.x a 10 b"],"spend":{"free":0,"earned":10},"quote_id":"9d19bf8480cdcb3d7424a99429f95f15d9a8e9688056749215c4bfe6c064a953"});
    let reply = |id: usize| json!({"jsonrpc":"2.0","id":format!("wtn-route-{id}"),"result":{"structuredContent":{"items":[item],"positions":[0]}}});
    let mut input = String::new();
    for (i, (key, value)) in [
        ("budget", json!(20)),
        ("sellers", json!(["c"])),
        ("reserve", json!(11)),
        ("budget", json!(19)),
        ("agent", json!("d")),
        ("max_stake", json!(9)),
        ("budget", json!(20)),
    ]
    .into_iter()
    .enumerate()
    {
        let mut next = policy.clone();
        next[key] = value;
        input += &format!("{next}\n{}\n", reply(i + 1));
    }
    let mut out = Vec::new();
    exchange(input.as_bytes(), &mut out, true).unwrap();
    let lines = std::str::from_utf8(&out)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(lines.len(), 14);
    for (i, pair) in lines.as_chunks::<2>().0.iter().enumerate() {
        let next = &pair[0]["_links"]["next"];
        assert_eq!(next["id"], reply(i + 1)["id"]);
        assert_eq!(next["jsonrpc"], "2.0");
        assert_eq!(
            pair[1]["decision"],
            if i == 0 || i == 6 { "buy" } else { "hold" }
        );
    }
    for bad in [
        String::new(),
        reply(7).to_string(),
        reply(9).to_string(),
        "x".repeat(1114113),
    ] {
        let mut bytes = Vec::new();
        let data = format!("{input}{policy}\n{bad}");
        assert!(exchange(data.as_bytes(), &mut bytes, true).is_err());
        assert!(bytes.starts_with(&out));
        assert_eq!(std::str::from_utf8(&bytes).unwrap().lines().count(), 15);
    }
}

#[test]
fn watch_only_repeats_a_hold_for_the_same_policy_and_revision() {
    let policy = json!({"watch":true,"agent":"a","sellers":["b"],"values":{"n":40},"budget":20,"reserve":10,"max_stake":10});
    let rev = "a".repeat(64);
    let full = json!({"revision":rev,"items":[{"id":"n","error":"no product"}],"positions":[0]});
    let same = json!({"revision":rev,"unchanged":true});
    let run = |rounds: &[(&Value, &Value)]| {
        let mut input = String::new();
        for (i, (p, q)) in rounds.iter().enumerate() {
            let reply = json!({"jsonrpc":"2.0","id":format!("wtn-route-{}",i+1),"result":{"structuredContent":q}});
            input += &format!("{p}\n{reply}\n");
        }
        let mut output = Vec::new();
        exchange(input.as_bytes(), &mut output, true)?;
        Ok::<_, async_graphql::Error>(
            std::str::from_utf8(&output)
                .unwrap()
                .lines()
                .map(|s| serde_json::from_str::<Value>(s).unwrap())
                .collect::<Vec<_>>(),
        )
    };
    let first = (&policy, &full);
    let poll = (&policy, &same);
    let mut changed = policy.clone();
    changed["budget"] = 19.into();
    let rows = run(&[first, poll, poll, (&changed, &full)]).unwrap();
    for (i, pair) in rows.as_chunks::<2>().0.iter().enumerate() {
        assert_eq!(
            pair[0]["_links"]["next"]["params"]["arguments"]["since"],
            if i == 0 || i == 3 { "start" } else { &rev }
        );
        assert_eq!(pair[1]["decision"], "hold");
    }
    assert!(run(&[poll]).is_err());
    assert!(run(&[first, (&changed, &same)]).is_err());
    for bad in [
        json!({"unchanged":true,"revision":"b".repeat(64)}),
        json!({"unchanged":true,"revision":rev,"positions":[0]}),
        json!({"unchanged":true}),
        json!({"revision":rev}),
    ] {
        assert!(run(&[first, (&policy, &bad)]).is_err());
    }
    let mut buy = full.clone();
    buy["items"][0] = json!({"need":"n","payer":"a","shortfall":0,"warnings":[],"refused":null,"balance":30,"cost":10,"stake":10,"offers":["offer n.x a 10 b"],"spend":{"free":0,"earned":10},"quote_id":"9d19bf8480cdcb3d7424a99429f95f15d9a8e9688056749215c4bfe6c064a953"});
    assert_eq!(run(&[(&policy, &buy)]).unwrap()[1]["decision"], "buy");
    assert!(run(&[(&policy, &buy), poll]).is_err());
}

#[test]
fn factored_stream_checks_the_selected_offer_and_rejects_invalid_sources() {
    let policy = json!({"factor":true,"agent":"a","budget":20,"reserve":10,"max_stake":10,"sellers":["b"],"values":{"m":0,"n":40,"z":0}});
    let source = json!({"need":"m","offers":["offer m.x a 10 b"]});
    let target = json!({"need":"n","payer":"a","shortfall":0,"warnings":[],"refused":null,"balance":30,"cost":10,"stake":10,"offer_source":0,"spend":{"free":0,"earned":10},"quote_id":"9d19bf8480cdcb3d7424a99429f95f15d9a8e9688056749215c4bfe6c064a953"});
    let page = json!({"items":[source,target,{"need":"z","offer_source":0}],"positions":[0,1,2]});
    let run = |p: &Value, page: &Value| {
        let reply = json!({"jsonrpc":"2.0","id":"wtn-route-1","result":{"structuredContent":page}});
        let mut output = Vec::new();
        exchange(format!("{p}\n{reply}\n").as_bytes(), &mut output, true)?;
        let mut lines = std::str::from_utf8(&output).unwrap().lines();
        let query: Value = serde_json::from_str(lines.next().unwrap()).unwrap();
        assert_eq!(
            query["_links"]["next"]["params"]["arguments"]["factor"],
            true
        );
        Ok::<Value, async_graphql::Error>(serde_json::from_str(lines.next().unwrap()).unwrap())
    };
    let buy = run(&policy, &page).unwrap();
    assert_eq!(buy["decision"], "buy");
    assert_eq!(
        buy["_links"]["next"]["params"]["arguments"]["quote_id"],
        target["quote_id"]
    );
    for line in [
        "offer n.x a 10 b",
        "offer m.x a 10 c",
        "offer m.x a 9 b",
        "offer m.x a 10 b check-bad",
    ] {
        let mut changed = page.clone();
        changed["items"][0]["offers"][0] = line.into();
        assert_eq!(run(&policy, &changed).unwrap()["decision"], "hold");
    }
    for bad in [json!(1), json!(2), json!(-1), json!(null), json!("0")] {
        let mut changed = page.clone();
        changed["items"][1]["offer_source"] = bad;
        assert!(run(&policy, &changed).is_err());
    }
    let mut changed = page.clone();
    changed["items"][2]["offer_source"] = 1.into();
    assert!(run(&policy, &changed).is_err());
    changed = page.clone();
    changed["items"][1]["offers"] = json!([]);
    assert!(run(&policy, &changed).is_err());
    let mut disabled = policy.clone();
    disabled["factor"] = false.into();
    assert!(run(&disabled, &page).is_err());
}

pub fn issuance(value: &Value) -> Result<Value> {
    use bech32::{Bech32, primitives::decode::CheckedHrpstring};
    let terms: wtn_issuer::Terms = serde_json::from_value(value.clone())?;
    for wallet in [&terms.team, &terms.pool] {
        let checked = CheckedHrpstring::new::<Bech32>(wallet.as_str())?;
        if checked.hrp().as_str() != "osmo"
            || !matches!(checked.byte_iter().len(), 20 | 32)
            || wallet.as_str().bytes().any(|b| b.is_ascii_uppercase())
        {
            return Err("canonical_osmo_wallet_required".into());
        }
    }
    if terms.team == terms.pool
        || !(2..=2_000_000_000).contains(&terms.supply)
        || !terms.supply.is_multiple_of(2)
        || terms.expires_height == 0
        || !(1..=50).contains(&terms.chain_id.len())
        || !terms
            .chain_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    {
        return Err("invalid_issuance_terms".into());
    }
    Ok(
        json!({"issued":false,"signed":false,"per_wallet":terms.supply/2,"instantiate":{"sender":terms.team,"admin":null,"funds":[],"msg":terms},"_links":{"artifact":{"argv":["cargo","escrow"],"file":"target/wtn_issuer.wasm"},"state":{"contract":"{issuer}","query":{"state":{}}},"next":{"contract":"{issuer}","query":{"next":{}},"signer":terms.pool,"requires":["verify chain, code checksum, immutable issuer address and exact terms"]}}}),
    )
}

#[test]
fn wallet_intent_rejects_wrong_network_and_duplicate_roles() {
    use bech32::{Bech32, Hrp, encode};
    let wallet = |prefix: &str, b| encode::<Bech32>(Hrp::parse(prefix).unwrap(), &[b; 20]).unwrap();
    let mut value = json!({"team":wallet("osmo",1),"pool":wallet("osmo",2),"supply":500,"fee_limit":"0","chain_id":"test-1","expires_height":300});
    let plan = issuance(&value).unwrap();
    assert_eq!(plan["instantiate"]["msg"], value);
    assert_eq!(plan["per_wallet"], 250);
    for bad in [
        wallet("osmo", 1),
        wallet("cosmos", 2),
        wallet("osmo", 2) + "x",
    ] {
        value["pool"] = bad.into();
        assert!(issuance(&value).is_err());
    }
}
