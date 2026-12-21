use async_graphql::Result;
use serde_json::{Value, json};

fn account(value: &Value) -> Result<&str> {
    value
        .as_str()
        .filter(|s| {
            (1..=64).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        .ok_or_else(|| "invalid agent account".into())
}

pub fn allocation(spec: &Value) -> Result<Value> {
    let team = account(&spec["team"])?;
    let pool = account(&spec["pool"])?;
    let total = spec["supply"].as_u64().ok_or("integer supply required")?;
    if team == pool || !(2..=2_000_000_000).contains(&total) || !total.is_multiple_of(2) {
        return Err("distinct accounts and even supply required".into());
    }
    let half = total / 2;
    Ok(
        json!({"unit":"WTN","issued":false,"supply":total,"team":{"account":team,"points":half},"pool":{"account":pool,"points":half},
        "events":[format!("deposit {team} {half}"),format!("deposit {pool} {half}")],
        "_links":{"seal":{"command":"wtn-chain","operation":"init-fixed","requires":["signed_initial_market","distinct_validators"]}}}),
    )
}

pub fn route(policy: &Value, quotes: &Value) -> Result<Value> {
    let agent = account(&policy["agent"])?;
    let budget = policy["budget"].as_u64().ok_or("point budget required")?;
    let reserve = policy["reserve"].as_u64().ok_or("reserve required")?;
    let stake_cap = policy["max_stake"].as_u64().ok_or("stake limit required")?;
    let sellers = policy["sellers"]
        .as_array()
        .ok_or("pinned sellers required")?;
    let needs = policy["values"]
        .as_object()
        .ok_or("agent values required")?;
    let mut best = None;
    for q in quotes
        .as_array()
        .filter(|a| a.len() <= 256)
        .ok_or("expected up to 256 WTN quotes")?
    {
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
        if q["payer"] != agent
            || hash.len() != 64
            || !hash
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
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
        let mut sum = Some(0u64);
        for line in q["offers"].as_array().ok_or("missing offers")? {
            let mut words = line
                .as_str()
                .ok_or("invalid offer")?
                .split_ascii_whitespace();
            if words.next() != Some("offer") {
                continue;
            }
            let (_, payer, amount, seller) =
                (words.next(), words.next(), words.next(), words.next());
            if payer != Some(agent)
                || seller == Some(agent)
                || !sellers
                    .iter()
                    .any(|s| s.as_str().is_some() && s.as_str() == seller)
            {
                sum = None;
                break;
            }
            sum = sum.and_then(|n| n.checked_add(amount?.parse().ok()?));
        }
        if sum != Some(cost) {
            continue;
        }
        let surplus = value - cost;
        if best.as_ref().is_none_or(|(prior, _)| surplus > *prior) {
            best = Some((
                surplus,
                json!({"decision":"buy","agent":agent,"need":need,"unit":"WTN","cost":cost,"stake":stake,"estimated_surplus":surplus,
                "_links":{"next":{"method":"tools/call","params":{"name":"buy","arguments":{"need":need,"quote_id":hash}}}}}),
            ));
        }
    }
    Ok(best.map_or_else(
        || json!({"decision":"hold","agent":agent,"unit":"WTN"}),
        |(_, decision)| decision,
    ))
}

#[test]
fn agent_budget_and_allocation_are_bounded() {
    let split = allocation(&json!({"team":"team","pool":"pool","supply":1000})).unwrap();
    assert_eq!(
        split["events"],
        json!(["deposit team 500", "deposit pool 500"])
    );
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
    let q = json!({"need":"n","payer":"a","shortfall":0,"warnings":[],"refused":null,"balance":30,"cost":10,"stake":10,"offers":["offer n.x a 10 b"],"quote_id":"a".repeat(64)});
    let mut k = q.clone();
    k["need"] = "k".into();
    k["offers"] = json!(["offer k.x a 10 b"]);
    assert_eq!(route(&policy, &json!([q, k])).unwrap()["need"], "k");
    for (key, bad) in [
        ("balance", json!(29)),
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
