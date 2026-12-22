use cosmwasm_std::{
    ensure, entry_point, to_json_binary, Addr, AnyMsg, BankMsg, Binary, Coin, Deps, DepsMut, Env,
    MessageInfo, Reply, Response, StdError, StdResult, SubMsg, Uint256,
};
use cw_storage_plus::Item;
use prost::Message;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Terms {
    pub chain_id: String,
    pub team: Addr,
    pub pool: Addr,
    pub supply: u64,
    pub expires_height: u64,
    pub fee_limit: Uint256,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Action {
    VerifyCreator {},
    Issue(Terms),
    Cancel {},
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Query {
    State {},
    Next {},
}

#[derive(Serialize, Deserialize)]
pub struct Intent {
    pub sender: Addr,
    pub contract: Addr,
    pub msg: Action,
    pub funds: Vec<Coin>,
}

fn fees(t: &Terms) -> Vec<Coin> {
    if t.fee_limit.is_zero() {
        vec![]
    } else {
        vec![Coin {
            denom: "uosmo".into(),
            amount: t.fee_limit,
        }]
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    Pending,
    Minting { starting_balance: Uint256 },
    Issued,
    Cancelled,
    Expired,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct State {
    pub terms: Terms,
    pub denom: String,
    pub phase: Phase,
    pub receipt: Option<Receipt>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Receipt {
    pub height: u64,
    pub per_wallet: Uint256,
    pub fee_uosmo: Uint256,
}

const STATE: Item<State> = Item::new("issuance");
const CREATE: &str = "/osmosis.tokenfactory.v1beta1.MsgCreateDenom";
const MINT: &str = "/osmosis.tokenfactory.v1beta1.MsgMint";

#[derive(Clone, PartialEq, Message)]
struct Create {
    #[prost(string, tag = "1")]
    sender: String,
    #[prost(string, tag = "2")]
    subdenom: String,
}
#[derive(Clone, PartialEq, Message)]
struct Amount {
    #[prost(string, tag = "1")]
    denom: String,
    #[prost(string, tag = "2")]
    amount: String,
}
#[derive(Clone, PartialEq, Message)]
struct Mint {
    #[prost(string, tag = "1")]
    sender: String,
    #[prost(message, required, tag = "2")]
    amount: Amount,
    #[prost(string, tag = "3")]
    recipient: String,
}

fn message(url: &str, body: impl Message) -> AnyMsg {
    AnyMsg {
        type_url: url.to_owned(),
        value: body.encode_to_vec().into(),
    }
}

#[entry_point]
pub fn instantiate(
    deps: DepsMut,
    env: Env,
    info: MessageInfo,
    terms: Terms,
) -> StdResult<Response> {
    ensure!(
        info.funds.is_empty() && info.sender == terms.team,
        StdError::msg("team only without funds")
    );
    ensure!(
        terms.chain_id == env.block.chain_id && env.block.height < terms.expires_height,
        StdError::msg("invalid chain or expiry")
    );
    ensure!(
        (2..=2_000_000_000).contains(&terms.supply) && terms.supply.is_multiple_of(2),
        StdError::msg("invalid supply")
    );
    let pool = deps.api.addr_validate(terms.pool.as_str())?;
    ensure!(
        pool != terms.team && pool != env.contract.address,
        StdError::msg("distinct wallets required")
    );
    let denom = format!("factory/{}/wtn", env.contract.address);
    STATE.save(
        deps.storage,
        &State {
            terms,
            denom: denom.clone(),
            phase: Phase::Pending,
            receipt: None,
        },
    )?;
    Ok(Response::new()
        .add_attribute("denom", denom)
        .add_message(cosmwasm_std::WasmMsg::Execute {
            contract_addr: env.contract.address.into(),
            msg: to_json_binary(&Action::VerifyCreator {})?,
            funds: vec![],
        }))
}

#[entry_point]
pub fn execute(deps: DepsMut, env: Env, info: MessageInfo, action: Action) -> StdResult<Response> {
    let mut state = STATE.load(deps.storage)?;
    let t = &state.terms;
    ensure!(
        state.phase == Phase::Pending
            && env.block.height < t.expires_height
            && env.block.chain_id == t.chain_id,
        StdError::msg("inactive issuance")
    );
    if !matches!(action, Action::Cancel {}) {
        let meta = deps
            .querier
            .query_wasm_contract_info(&env.contract.address)?;
        ensure!(
            meta.admin.is_none() && meta.creator == t.team,
            StdError::msg("require original creator and no migration admin")
        );
    }
    match action {
        Action::VerifyCreator {} => {
            ensure!(
                info.sender == env.contract.address && info.funds.is_empty(),
                StdError::msg("issuer callback only")
            );
            Ok(Response::new())
        }

        Action::Cancel {} => {
            ensure!(
                info.funds.is_empty() && (info.sender == t.team || info.sender == t.pool),
                StdError::msg("wallet required without funds")
            );
            state.phase = Phase::Cancelled;
            STATE.save(deps.storage, &state)?;
            Ok(Response::new().add_attribute("phase", "cancelled"))
        }
        Action::Issue(accepted) => {
            ensure!(
                info.sender == t.pool && accepted == *t,
                StdError::msg("pool must accept exact terms")
            );
            let fees = fees(t);
            ensure!(info.funds == fees, StdError::msg("unexpected fee funds"));
            state.phase = Phase::Minting {
                starting_balance: deps
                    .querier
                    .query_balance(&env.contract.address, "uosmo")?
                    .amount,
            };
            STATE.save(deps.storage, &state)?;
            let sender = env.contract.address.to_string();
            let mint = |wallet: &Addr| {
                message(
                    MINT,
                    Mint {
                        sender: sender.clone(),
                        recipient: wallet.to_string(),
                        amount: Amount {
                            denom: state.denom.clone(),
                            amount: (t.supply / 2).to_string(),
                        },
                    },
                )
            };
            Ok(Response::new()
                .add_message(message(
                    CREATE,
                    Create {
                        sender: sender.clone(),
                        subdenom: "wtn".into(),
                    },
                ))
                .add_message(mint(&t.team))
                .add_submessage(SubMsg::reply_on_success(mint(&t.pool), 1))
                .add_attribute("denom", state.denom)
                .add_attribute("supply", t.supply.to_string()))
        }
    }
}

#[entry_point]
pub fn reply(deps: DepsMut, env: Env, msg: Reply) -> StdResult<Response> {
    ensure!(
        msg.id == 1 && msg.result.is_ok(),
        StdError::msg("unexpected reply")
    );
    let mut state = STATE.load(deps.storage)?;
    let Phase::Minting { starting_balance } = state.phase else {
        return Err(StdError::msg("no issuance in progress"));
    };
    let t = &state.terms;
    let supply = deps.querier.query_supply(&state.denom)?;
    ensure!(
        supply.denom == state.denom && supply.amount == Uint256::from(t.supply),
        StdError::msg("issuance supply mismatch")
    );
    let per_wallet = Uint256::from(t.supply / 2);
    for wallet in [&t.team, &t.pool] {
        let paid = deps.querier.query_balance(wallet, &state.denom)?;
        ensure!(
            paid.denom == state.denom && paid.amount == per_wallet,
            StdError::msg("issuance split mismatch")
        );
    }
    let mut refund = deps.querier.query_balance(env.contract.address, "uosmo")?;
    let fee_uosmo = starting_balance.checked_sub(refund.amount)?;
    refund.amount = t.fee_limit.checked_sub(fee_uosmo)?;
    state.phase = Phase::Issued;
    state.receipt = Some(Receipt {
        height: env.block.height,
        per_wallet,
        fee_uosmo,
    });
    STATE.save(deps.storage, &state)?;
    let mut response = Response::new().add_attribute("fee_uosmo", fee_uosmo.to_string());
    if !refund.amount.is_zero() {
        response = response.add_message(BankMsg::Send {
            to_address: state.terms.pool.into(),
            amount: vec![refund],
        });
    }
    Ok(response)
}

#[entry_point]
pub fn query(deps: Deps, env: Env, query: Query) -> StdResult<Binary> {
    let mut state = STATE.load(deps.storage)?;
    if state.phase == Phase::Pending && env.block.height >= state.terms.expires_height {
        state.phase = Phase::Expired;
    }
    match query {
        Query::State {} => to_json_binary(&state),
        Query::Next {} => to_json_binary(
            &(state.phase == Phase::Pending && env.block.chain_id == state.terms.chain_id).then(
                || Intent {
                    sender: state.terms.pool.clone(),
                    contract: env.contract.address,
                    funds: fees(&state.terms),
                    msg: Action::Issue(state.terms),
                },
            ),
        ),
    }
}

#[cfg(test)]
mod tests;
