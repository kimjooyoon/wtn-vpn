use access_escrow::{Access, Action, Plan};
use async_graphql::{
    EmptyMutation, EmptySubscription, Json, Object, Result as Field, Schema, SimpleObject,
};
use serde_json::{Value, json};
use std::{
    env,
    io::{self, Read},
};

#[derive(SimpleObject)]
struct Task {
    id: String,
    operation: String,
    requires: Vec<String>,
    uses: Vec<String>,
    guards: Vec<String>,
    outputs: Vec<String>,
}
#[derive(SimpleObject)]
struct Quote {
    denom: String,
    gross: String,
    provider_net: String,
    fee: String,
    access_seconds: String,
    hold_seconds: String,
    provider: String,
    treasury: String,
}
struct Root {
    graph: Value,
    input: Value,
}
impl Root {
    fn plan(&self) -> Field<Plan> {
        Ok(serde_json::from_value(self.input["plan"].clone())?)
    }
    fn access(&self) -> Field<Access> {
        let view: Access = serde_json::from_value(self.input["access"].clone())?;
        if view.state != view.pass.state(view.as_of) {
            return Err("inconsistent access state".into());
        }
        Ok(view)
    }
}

#[Object]
impl Root {
    async fn tasks(&self, id: Option<String>) -> Vec<Task> {
        self.graph["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|n| id.as_ref().is_none_or(|id| n["id"] == *id))
            .map(|n| {
                let items = |k: &str| serde_json::from_value(n[k].clone()).unwrap_or_default();
                Task {
                    id: n["id"].as_str().unwrap().into(),
                    operation: n["op"].as_str().unwrap_or_default().into(),
                    requires: items("in"),
                    uses: items("uses"),
                    guards: items("guard"),
                    outputs: items("out"),
                }
            })
            .collect()
    }
    async fn quote(&self) -> Field<Quote> {
        let p = self.plan()?;
        let (net, fee) = p.split().map_err(|e| e.to_string())?;
        Ok(Quote {
            denom: p.price.denom,
            gross: p.price.amount.to_string(),
            provider_net: net.amount.to_string(),
            fee: fee.amount.to_string(),
            access_seconds: p.access_seconds.to_string(),
            hold_seconds: p.hold_seconds.to_string(),
            provider: p.provider,
            treasury: p.treasury,
        })
    }
    async fn next(&self) -> Field<Json<Value>> {
        let view = self.access()?;
        let pass = view.pass;
        let order = pass.order;
        let mut funds = json!([]);
        let state = view.state;
        let action = match state.as_str() {
            "idle" => {
                let peer = self.input["peer"].as_str().ok_or("peer required")?;
                if peer.len() != 64
                    || !peer
                        .bytes()
                        .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
                {
                    return Err("invalid peer".into());
                }
                let plan = self.plan()?;
                if view.buyer == plan.provider || view.buyer == plan.treasury {
                    return Err("self purchase".into());
                }
                plan.split().map_err(|e| e.to_string())?;
                funds = json!([plan.price]);
                Action::Fund {
                    order: order.checked_add(1).ok_or("order overflow")?,
                    peer: peer.into(),
                }
            }
            "funded" => {
                if self.input["peer"] != pass.peer {
                    return Err("pinned peer mismatch".into());
                }
                Action::Activate { order }
            }
            "refundable" => Action::Refund { order },
            "active" => {
                return Ok(Json(
                    json!({"state":state,"peer":pass.peer,"until":pass.active_until,"_links":{"access":{"argv":["wtn-vpn","graph","access"]}}}),
                ));
            }
            _ => return Err("unknown state".into()),
        };
        Ok(Json(
            json!({"state":state,"as_of":view.as_of,"signer":view.buyer,"execute":action,"funds":funds,"requires_review":true,"broadcast":false}),
        ))
    }
}
fn schema(input: Value) -> Schema<Root, EmptyMutation, EmptySubscription> {
    let graph = serde_json::from_str(include_str!("../../spec/graph.json")).unwrap();
    Schema::build(Root { graph, input }, EmptyMutation, EmptySubscription)
        .limit_depth(6)
        .limit_complexity(96)
        .finish()
}
fn main() -> Result<(), Box<dyn std::error::Error>> {
    match env::args().nth(1).as_deref() {
        Some("schema") => print!("{}", schema(Value::Null).sdl()),
        Some("query") => {
            let mut data = Vec::new();
            io::stdin().take(65537).read_to_end(&mut data)?;
            if data.len() > 65536 {
                return Err("64KiB request limit".into());
            }
            let input: Value = serde_json::from_slice(&data)?;
            let query = input["query"].as_str().ok_or("missing query")?.to_owned();
            let res = futures_lite::future::block_on(schema(input).execute(query));
            println!("{}", serde_json::to_string(&res)?);
            if !res.errors.is_empty() {
                std::process::exit(2);
            }
        }
        _ => println!(
            "{}",
            json!({"_links":{"schema":{"argv":["access-market","schema"]},"tasks":{"argv":["access-market","query"],"stdin":{"query":"{tasks{id operation requires uses}}"}}}})
        ),
    }
    Ok(())
}
#[test]
fn query_and_action_share_contract_types() {
    let mut input = json!({"plan":{"price":{"denom":"utest","amount":"1001"},"fee_bps":500,"provider":"v","treasury":"t","hold_seconds":60,"access_seconds":3600},
        "peer":"aa".repeat(32),"access":{"buyer":"b","state":"idle","as_of":1,"pass":{"order":0,"peer":"","held_until":0,"active_until":0}}});
    let res = futures_lite::future::block_on(
        schema(input.clone()).execute("{ quote{providerNet fee} next tasks{id} }"),
    );
    assert!(res.errors.is_empty(), "{:?}", res.errors);
    let data = res.data.into_json().unwrap();
    assert_eq!(data["quote"], json!({"providerNet":"951","fee":"50"}));
    assert_eq!(data["next"]["execute"]["fund"]["order"], 1);
    assert_eq!(data["next"]["funds"][0]["amount"], "1001");
    assert_eq!(data["next"]["broadcast"], false);
    input["access"]["state"] = json!("active");
    assert!(
        !futures_lite::future::block_on(schema(input).execute("{next}"))
            .errors
            .is_empty()
    );
}
