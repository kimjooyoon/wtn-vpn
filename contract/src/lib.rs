use cosmwasm_std::{
    ensure, entry_point, to_json_binary, Addr, BankMsg, Binary, Coin, Deps, DepsMut, Env,
    MessageInfo, Response, StdError, StdResult,
};
use cw_storage_plus::{Item, Map};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Plan {
    pub provider: String,
    pub treasury: String,
    pub price: Coin,
    pub fee_bps: u16,
    pub hold_seconds: u64,
    pub access_seconds: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Action {
    Fund {
        order: u64,
        peer: String,
    },
    FundSeries {
        order: u64,
        peer: String,
        periods: u16,
    },
    Activate {
        order: u64,
    },
    ActivateSeries {
        order: u64,
        periods: u16,
    },
    Settle {
        buyer: String,
        order: u64,
    },
    Refund {
        order: u64,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Query {
    Plan {},
    Pass { buyer: String },
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct Pass {
    pub order: u64,
    pub peer: String,
    pub held_until: u64,
    pub active_until: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub periods: Option<u16>,
}

impl Pass {
    pub fn state(&self, now: u64) -> &'static str {
        if self.held_until != 0 {
            if now >= self.held_until {
                "refundable"
            } else {
                "funded"
            }
        } else if now < self.active_until {
            "active"
        } else if self.periods.is_some() {
            "settleable"
        } else {
            "idle"
        }
    }
}

impl Plan {
    pub fn terms(&self, periods: u16) -> StdResult<(Coin, Coin, Coin, u64)> {
        ensure!(
            (1..=365).contains(&periods)
                && (60..=31536000).contains(&self.access_seconds)
                && self.access_seconds * u64::from(periods) <= 31536000,
            StdError::msg("invalid periods")
        );
        let (net, fee) = self.split()?;
        Ok((
            scaled(self.price.clone(), periods)?,
            scaled(net, periods)?,
            scaled(fee, periods)?,
            self.access_seconds * u64::from(periods),
        ))
    }

    pub fn split(&self) -> StdResult<(Coin, Coin)> {
        ensure!(
            self.fee_bps <= 1000 && !self.price.amount.is_zero(),
            StdError::msg("invalid terms")
        );
        let mut fee = self.price.clone();
        fee.amount = fee
            .amount
            .checked_multiply_ratio(self.fee_bps as u128, 10_000u128)?;
        let mut net = self.price.clone();
        net.amount = net.amount.checked_sub(fee.amount)?;
        Ok((net, fee))
    }
}
fn scaled(mut coin: Coin, n: u16) -> StdResult<Coin> {
    coin.amount = coin.amount.checked_mul(u128::from(n).into())?;
    Ok(coin)
}

fn send(res: Response, to_address: String, coin: Coin) -> Response {
    if coin.amount.is_zero() {
        res
    } else {
        res.add_message(BankMsg::Send {
            to_address,
            amount: vec![coin],
        })
    }
}

fn started(end: u64, now: u64, seconds: u64, periods: u16) -> u16 {
    periods
        - ((end.saturating_sub(now).saturating_sub(1) / seconds).min(u64::from(periods - 1)) as u16)
}

const PLAN: Item<Plan> = Item::new("plan");
const PASSES: Map<&Addr, Pass> = Map::new("passes");

#[entry_point]
pub fn instantiate(deps: DepsMut, env: Env, info: MessageInfo, msg: Plan) -> StdResult<Response> {
    ensure!(info.funds.is_empty(), StdError::msg("unexpected funds"));
    for recipient in [&msg.provider, &msg.treasury] {
        let addr = deps.api.addr_validate(recipient)?;
        ensure!(
            addr != env.contract.address,
            StdError::msg("invalid recipient")
        );
    }
    let denom = msg.price.denom.as_bytes();
    ensure!(
        (3..=128).contains(&denom.len())
            && denom[0].is_ascii_alphabetic()
            && denom
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || b"/:._-".contains(b)),
        StdError::msg("invalid denomination")
    );
    ensure!(
        (60..=86400).contains(&msg.hold_seconds) && (60..=31536000).contains(&msg.access_seconds),
        StdError::msg("invalid period")
    );
    msg.split()?;
    PLAN.save(deps.storage, &msg)?;
    Ok(Response::new())
}

#[entry_point]
pub fn execute(deps: DepsMut, env: Env, info: MessageInfo, msg: Action) -> StdResult<Response> {
    let plan = PLAN.load(deps.storage)?;
    let now = env.block.time.seconds();
    let buyer = match &msg {
        Action::Settle { buyer, .. } => deps.api.addr_validate(buyer)?,
        _ => info.sender.clone(),
    };
    let buyer = &buyer;
    let series = match &msg {
        Action::FundSeries { periods, .. } | Action::ActivateSeries { periods, .. } => {
            ensure!(*periods >= 2, StdError::msg("expected multiple periods"));
            Some(*periods)
        }
        _ => None,
    };
    let mut pass = PASSES.may_load(deps.storage, buyer)?.unwrap_or_default();
    let mut res = Response::new();
    match msg {
        Action::Fund { order, peer } | Action::FundSeries { order, peer, .. } => {
            ensure!(
                pass.state(now) == "idle" && pass.order.checked_add(1) == Some(order),
                StdError::msg("order unavailable")
            );
            ensure!(
                buyer.as_str() != plan.provider && buyer.as_str() != plan.treasury,
                StdError::msg("self purchase")
            );
            ensure!(
                info.funds.as_slice() == std::slice::from_ref(&plan.terms(series.unwrap_or(1))?.0),
                StdError::msg("exact price required")
            );
            ensure!(
                peer.len() == 64
                    && peer
                        .bytes()
                        .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
                StdError::msg("expected lowercase certificate fingerprint")
            );
            pass = Pass {
                order,
                peer,
                held_until: now
                    .checked_add(plan.hold_seconds)
                    .ok_or_else(|| StdError::msg("time overflow"))?,
                active_until: 0,
                periods: series,
            };
        }
        Action::Activate { order } | Action::ActivateSeries { order, .. } => {
            ensure!(series == pass.periods, StdError::msg("period mismatch"));
            ensure!(
                info.funds.is_empty() && pass.order == order && pass.state(now) == "funded",
                StdError::msg("not activatable")
            );
            pass.held_until = 0;
            let (_, net, fee, duration) = plan.terms(series.unwrap_or(1))?;
            pass.active_until = now
                .checked_add(duration)
                .ok_or_else(|| StdError::msg("time overflow"))?;
            if series.is_none() {
                res = send(send(res, plan.provider, net), plan.treasury, fee);
            }
        }
        Action::Settle { order, .. } => {
            let periods = pass.periods.ok_or_else(|| StdError::msg("no series"))?;
            ensure!(
                info.funds.is_empty()
                    && pass.order == order
                    && pass.held_until == 0
                    && (now >= pass.active_until || info.sender == *buyer),
                StdError::msg("not closable")
            );
            let used = started(pass.active_until, now, plan.access_seconds, periods);
            let left = periods - used;
            let (_, net, fee, _) = plan.terms(used)?;
            let refund = scaled(plan.price, left)?;
            pass.active_until -= u64::from(left) * plan.access_seconds;
            pass.periods = None;
            res = send(
                send(send(res, plan.provider, net), plan.treasury, fee),
                buyer.to_string(),
                refund,
            )
            .add_attribute("charged_periods", used.to_string())
            .add_attribute("refunded_periods", left.to_string());
        }
        Action::Refund { order } => {
            ensure!(
                info.funds.is_empty() && pass.order == order && pass.state(now) == "refundable",
                StdError::msg("not refundable")
            );
            pass.held_until = 0;
            pass.peer.clear();
            res = send(
                res,
                buyer.to_string(),
                scaled(plan.price, pass.periods.take().unwrap_or(1))?,
            );
        }
    }
    PASSES.save(deps.storage, buyer, &pass)?;
    Ok(res
        .add_attribute("state", pass.state(now))
        .add_attribute("order", pass.order.to_string()))
}

#[entry_point]
pub fn query(deps: Deps, env: Env, msg: Query) -> StdResult<Binary> {
    match msg {
        Query::Plan {} => to_json_binary(&PLAN.load(deps.storage)?),
        Query::Pass { buyer } => {
            let addr = deps.api.addr_validate(&buyer)?;
            let mut pass = PASSES.may_load(deps.storage, &addr)?.unwrap_or_default();
            let now = env.block.time.seconds();
            if let Some(periods) = pass.periods {
                if pass.state(now) == "active" {
                    let seconds = PLAN.load(deps.storage)?.access_seconds;
                    let used = started(pass.active_until, now, seconds, periods);
                    pass.active_until -= u64::from(periods - used) * seconds;
                }
            }
            to_json_binary(&Access {
                state: pass.state(env.block.time.seconds()).into(),
                pass,
                as_of: env.block.time.seconds(),
                buyer,
            })
        }
    }
}

#[derive(Serialize, Deserialize, Debug)]
pub struct Access {
    pub buyer: String,
    pub state: String,
    pub pass: Pass,
    pub as_of: u64,
}
