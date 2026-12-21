use async_graphql::Result;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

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

fn identifier(s: &str) -> bool {
    !s.is_empty()
        && !s.contains(['#', '"'])
        && !s.chars().any(|c| c.is_whitespace() || c.is_control())
}

fn verified(
    q: &Value,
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
    for line in q["offers"].as_array()? {
        let line = line.as_str()?;
        if line.contains(['\n', '\r']) {
            return None;
        }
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

pub fn route(policy: &Value, quotes: &Value) -> Result<Value> {
    let agent = account(&policy["agent"])?;
    let budget = policy["budget"].as_u64().ok_or("point budget required")?;
    let reserve = policy["reserve"].as_u64().ok_or("reserve required")?;
    let stake_cap = policy["max_stake"].as_u64().ok_or("stake limit required")?;
    let sellers = policy["sellers"]
        .as_array()
        .filter(|s| {
            (1..=256).contains(&s.len()) && s.iter().all(|v| v.as_str().is_some_and(identifier))
        })
        .ok_or("pinned sellers required")?;
    let needs = policy["values"]
        .as_object()
        .ok_or("agent values required")?;
    let mut best = None;
    let mut best_surplus = 0;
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
        if !identifier(need)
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
        let surplus = value - cost;
        if surplus > best_surplus && verified(q, agent, sellers, need, cost, stake).is_some() {
            best_surplus = surplus;
            best = Some((need, cost, stake, hash));
        }
    }
    let Some((need, cost, stake, hash)) = best else {
        return Ok(json!({"decision":"hold","agent":agent,"unit":"WTN"}));
    };
    let guard = json!({"reserve":reserve,"cost":cost,"stake":stake,"sellers":sellers});
    Ok(
        json!({"decision":"buy","agent":agent,"need":need,"unit":"WTN","cost":cost,"stake":stake,"estimated_surplus":best_surplus,
        "_links":{"next":{"method":"tools/call","params":{"name":"buy","arguments":{"need":need,"quote_id":hash,"guard":guard}}}}}),
    )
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
