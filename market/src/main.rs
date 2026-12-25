mod points;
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
    periods: u16,
    full_term_executions: u16,
    separate_executions: u16,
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
    fn periods(&self) -> Field<u16> {
        Ok(match self.input.get("periods") {
            None => 1,
            Some(value) => serde_json::from_value(value.clone())?,
        })
    }
    fn plan(&self) -> Field<Plan> {
        Ok(serde_json::from_value(self.input["plan"].clone())?)
    }
    fn access(&self) -> Field<Access> {
        let view: Access = serde_json::from_value(self.input["access"].clone())?;
        if view.state != view.pass.state(view.as_of) {
            return Err("inconsistent_access_state".into());
        }
        Ok(view)
    }
}

#[Object]
impl Root {
    async fn opportunities(&self) -> Field<Json<Value>> {
        Ok(Json(points::opportunities(&self.input["seller"])?))
    }
    async fn issuance(&self) -> Field<Json<Value>> {
        Ok(Json(points::issuance(&self.input["terms"])?))
    }
    async fn allocation(&self) -> Field<Json<Value>> {
        Ok(Json(points::allocation(&self.input["genesis"])?))
    }
    async fn route(&self) -> Field<Json<Value>> {
        Ok(Json(points::route(
            &self.input["policy"],
            &self.input["quotes"],
        )?))
    }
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
        let periods = self.periods()?;
        let (gross, net, fee, duration) = p.terms(periods).map_err(|e| e.to_string())?;
        Ok(Quote {
            denom: p.price.denom,
            gross: gross.amount.to_string(),
            periods,
            full_term_executions: if periods == 1 { 2 } else { 3 },
            separate_executions: periods * 2,
            provider_net: net.amount.to_string(),
            fee: fee.amount.to_string(),
            access_seconds: duration.to_string(),
            hold_seconds: p.hold_seconds.to_string(),
            provider: p.provider,
            treasury: p.treasury,
        })
    }
    async fn settle(&self) -> Field<Json<Value>> {
        let view = self.access()?;
        if view.pass.periods.is_none() || !matches!(view.state.as_str(), "active" | "settleable") {
            return Err("no_active_or_expired_series".into());
        }
        let action = Action::Settle {
            buyer: view.buyer.clone(),
            order: view.pass.order,
        };
        Ok(Json(
            json!({"state":view.state,"as_of":view.as_of,"signer":view.buyer,"execute":action,"funds":[],"authorization":"agent_policy","broadcast":false}),
        ))
    }
    async fn next(&self) -> Field<Json<Value>> {
        let view = self.access()?;
        let pass = view.pass;
        let order = pass.order;
        let mut funds = json!([]);
        let state = view.state;
        let action = match state.as_str() {
            "idle" => {
                let peer = self.input["peer"].as_str().ok_or("peer_required")?;
                if peer.len() != 64
                    || !peer
                        .bytes()
                        .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
                {
                    return Err("invalid_peer".into());
                }
                let plan = self.plan()?;
                if view.buyer == plan.provider || view.buyer == plan.treasury {
                    return Err("self_purchase".into());
                }
                let periods = self.periods()?;
                let (gross, _, _, _) = plan.terms(periods).map_err(|e| e.to_string())?;
                funds = json!([gross]);
                let order = order.checked_add(1).ok_or("order_overflow")?;
                if periods == 1 {
                    Action::Fund {
                        order,
                        peer: peer.into(),
                    }
                } else {
                    Action::FundSeries {
                        order,
                        peer: peer.into(),
                        periods,
                    }
                }
            }
            "funded" => {
                if self.input["peer"] != pass.peer {
                    return Err("pinned_peer_mismatch".into());
                }
                let requested = self.periods()?;
                match pass.periods {
                    Some(periods) if periods == requested && periods >= 2 => {
                        Action::ActivateSeries { order, periods }
                    }
                    None if requested == 1 => Action::Activate { order },
                    _ => return Err("period_mismatch".into()),
                }
            }
            "settleable" => Action::Settle {
                buyer: view.buyer.clone(),
                order,
            },
            "refundable" => Action::Refund { order },
            "active" => {
                let mut result = json!({"state":state,"peer":pass.peer,"until":pass.active_until,"_links":{"access":{"argv":["wtn-vpn","graph","access"]}}});
                if let Some(n) = pass.periods {
                    result["periods"] = n.into();
                    result["_links"]["close"] = json!({"query":"{settle}","charges":"started periods","refund":"unstarted periods"});
                }
                return Ok(Json(result));
            }
            _ => return Err("unknown_state".into()),
        };
        Ok(Json(
            json!({"state":state,"as_of":view.as_of,"signer":view.buyer,"execute":action,"funds":funds,"authorization":"agent_policy","broadcast":false}),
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
fn main() -> std::process::ExitCode {
    let Err(error) = run() else {
        return std::process::ExitCode::SUCCESS;
    };
    eprintln!("{}", fault(&error.to_string()));
    std::process::ExitCode::FAILURE
}
// Own errors are codes, what others say is in `said`.
fn fault(text: &str) -> Value {
    let is_code = text
        .bytes()
        .all(|b| b == b'_' || b.is_ascii_lowercase() || b.is_ascii_digit());
    let mut fault = json!({"error":if is_code { text } else { "failed" },"_links":{"home":{"argv":["access-market"]}}});
    if !is_code {
        fault["said"] = text.into();
    }
    fault
}
fn run() -> Result<(), Box<dyn std::error::Error>> {
    match env::args().nth(1).as_deref() {
        Some("route") => {
            let stream = match env::args().nth(2).as_deref() {
                None => false,
                Some("--stream") if env::args().nth(3).is_none() => true,
                _ => return Err("no_call".into()),
            };
            points::exchange(io::stdin().lock(), io::stdout().lock(), stream)
                .map_err(|e| e.message)?
        }
        Some("schema") => print!("{}", schema(Value::Null).sdl()),
        Some("query") => {
            let mut data = Vec::new();
            io::stdin().take(65537).read_to_end(&mut data)?;
            if data.len() > 65536 {
                return Err("request_over_64_kib".into());
            }
            let input: Value = serde_json::from_slice(&data)?;
            let query = input["query"].as_str().ok_or("missing_query")?.to_owned();
            let res = futures_lite::future::block_on(schema(input).execute(query));
            println!("{}", serde_json::to_string(&res)?);
            if !res.errors.is_empty() {
                std::process::exit(2);
            }
        }
        _ => println!(
            "{}",
            json!({"_links":{"issuance":{"argv":["access-market","query"],"stdin":{"query":"{issuance}","terms":{"team":"{osmo_address}","pool":"{osmo_address}","chain_id":"{chain_id}","supply":"{even_integer}","expires_height":"{height}","fee_limit":"{uosmo}"}}},"opportunities":{"argv":["access-market","query"],"stdin":{"query":"{opportunities}","seller":{"agent":"provider","budget":100,"options":[{"cost":10,"capacity":5},{"cost":20,"capacity":10}]}}},"route_stream":{"argv":["access-market","route","--stream"],"repeat":["policy","relay _links.next unchanged","decision"],"in_flight":1,"policy":{"factor":{"default":false,"requires":"quotes.factor"},"watch":{"default":false,"requires":"quotes.since","reuse":"hold"}}},"route":{"argv":["access-market","route"],"stdin":["policy","quotes.jsonrpc"],"stdout":["quotes._links.next","buy|hold"]},"schema":{"argv":["access-market","schema"]},"tasks":{"argv":["access-market","query"],"stdin":{"query":"{tasks{id operation requires uses}}"}}}})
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

#[test]
fn series_requires_matching_intent_and_explicit_close() {
    let mut input = json!({"plan":{"price":{"denom":"utest","amount":"1001"},"fee_bps":500,"provider":"v","treasury":"t","hold_seconds":60,"access_seconds":3600},
        "periods":150,"peer":"aa".repeat(32),"access":{"buyer":"b","state":"idle","as_of":1,"pass":{"order":0,"peer":"","held_until":0,"active_until":0}}});
    let run = |v: &Value, q: &str| {
        futures_lite::future::block_on(schema(v.clone()).execute(q.to_string()))
    };
    let data=run(&input,"{quote{gross fee providerNet accessSeconds periods separateExecutions fullTermExecutions} next}").data.into_json().unwrap();
    assert_eq!(
        data["quote"],
        json!({"gross":"150150","fee":"7500","providerNet":"142650","accessSeconds":"540000","periods":150,"separateExecutions":300,"fullTermExecutions":3})
    );
    assert_eq!(data["next"]["execute"]["fund_series"]["periods"], 150);
    assert_eq!(data["next"]["funds"][0]["amount"], "150150");
    input["access"]["pass"] =
        json!({"peer":input["peer"],"order":1,"held_until":61,"active_until":0,"periods":150});
    input["access"]["state"] = "funded".into();
    assert_eq!(
        run(&input, "{next}").data.into_json().unwrap()["next"]["execute"],
        json!({"activate_series":{"periods":150,"order":1}})
    );
    input["periods"] = 149.into();
    assert!(!run(&input, "{next}").errors.is_empty());
    input["access"]["pass"]["held_until"] = 0.into();
    input["access"]["pass"]["active_until"] = 3601.into();
    input["access"]["state"] = "active".into();
    let data = run(&input, "{next settle}").data.into_json().unwrap();
    assert!(data["next"].get("execute").is_none());
    assert_eq!(
        data["settle"]["execute"],
        json!({"settle":{"buyer":"b","order":1}})
    );
    assert_eq!(data["settle"]["broadcast"], false);
}
