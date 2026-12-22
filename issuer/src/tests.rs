use super::*;
use access_escrow as escrow;
use cosmwasm_std::{coin, Api, BlockInfo, CustomMsg, CustomQuery, Storage};
use cw_multi_test::{
    AppBuilder, AppResponse, BankSudo, ContractWrapper, CosmosRouter, Executor, Stargate, SudoMsg,
};
use serde::de::DeserializeOwned;

struct Factory {
    reject_pool: bool,
}
impl Stargate for Factory {
    fn execute_any<
        E: CustomMsg + DeserializeOwned + 'static,
        Q: CustomQuery + DeserializeOwned + 'static,
    >(
        &self,
        api: &dyn Api,
        storage: &mut dyn Storage,
        router: &dyn CosmosRouter<ExecC = E, QueryC = Q>,
        block: &BlockInfo,
        sender: Addr,
        msg: AnyMsg,
    ) -> StdResult<AppResponse> {
        let denom = format!("factory/{sender}/wtn");
        let key = denom.as_bytes();
        match msg.type_url.as_str() {
            CREATE => {
                let create = Create::decode(msg.value.as_slice()).unwrap();
                assert_eq!(create.sender, sender.as_str());
                assert_eq!(create.subdenom, "wtn");
                assert!(storage.get(key).is_none());
                storage.set(key, b"created");
                Ok(AppResponse::default())
            }
            MINT => {
                let mint = Mint::decode(msg.value.as_slice()).unwrap();
                assert_eq!(mint.sender, sender.as_str());
                assert_eq!(mint.amount.denom, denom);
                let previous = storage.get(key).unwrap();
                if self.reject_pool && previous == b"minted" {
                    return Err(StdError::msg("pool unavailable"));
                }
                storage.set(key, b"minted");
                router.sudo(
                    api,
                    storage,
                    block,
                    SudoMsg::Bank(BankSudo::Mint {
                        to_address: mint.recipient,
                        amount: vec![coin(mint.amount.amount.parse::<u128>().unwrap(), denom)],
                    }),
                )
            }
            _ => Err(StdError::msg("unsupported")),
        }
    }
}

#[test]
fn authenticated_issue_rolls_back_or_settles_native_escrow() {
    for reject_pool in [true, false] {
        let mut app = AppBuilder::new()
            .with_stargate(Factory { reject_pool })
            .build(|r, api, s| {
                for role in ["team", "pool", "other"] {
                    r.bank
                        .init_balance(s, &api.addr_make(role), vec![coin(10, "uosmo")])
                        .unwrap();
                }
            });
        let [team, pool, other] = ["team", "pool", "other"].map(|s| app.api().addr_make(s));
        let code = app.store_code(Box::new(
            ContractWrapper::new(execute, instantiate, query).with_reply(reply),
        ));
        let terms = Terms {
            chain_id: app.block_info().chain_id,
            team: team.clone(),
            pool: pool.clone(),
            supply: 2000,
            expires_height: app.block_info().height + 10,
            fee_limit: Uint256::from(5u64),
        };
        let mut deploy =
            |t: &Terms| app.instantiate_contract(code, team.clone(), t, &[], "wtn", None);

        for bad in [
            Terms {
                team: other.clone(),
                ..terms.clone()
            },
            Terms {
                pool: team.clone(),
                ..terms.clone()
            },
            Terms {
                supply: 3,
                ..terms.clone()
            },
            Terms {
                chain_id: "other".into(),
                ..terms.clone()
            },
        ] {
            assert!(deploy(&bad).is_err());
        }
        let issuer = deploy(&terms).unwrap();
        let cancel = deploy(&terms).unwrap();
        let expired = deploy(&terms).unwrap();
        assert!(app
            .instantiate_contract(
                code,
                team.clone(),
                &terms,
                &[],
                "mutable",
                Some(team.to_string())
            )
            .is_err());
        let next: Intent = app
            .wrap()
            .query_wasm_smart(&issuer, &Query::Next {})
            .unwrap();
        assert_eq!(next.sender, pool);
        assert_eq!(next.contract, issuer);
        assert_eq!(next.funds, [coin(5, "uosmo")]);
        for sender in [&other, &team] {
            assert!(app
                .execute_contract(sender.clone(), issuer.clone(), &next.msg, &next.funds)
                .is_err());
        }
        assert!(app
            .execute_contract(
                pool.clone(),
                issuer.clone(),
                &Action::Issue(Terms {
                    supply: 4000,
                    ..terms.clone()
                }),
                &next.funds
            )
            .is_err());
        assert!(app
            .execute_contract(pool.clone(), issuer.clone(), &next.msg, &[])
            .is_err());
        assert!(app
            .execute_contract(other.clone(), cancel.clone(), &Action::Cancel {}, &[])
            .is_err());
        app.execute_contract(team.clone(), cancel.clone(), &Action::Cancel {}, &[])
            .unwrap();
        assert!(app
            .execute_contract(pool.clone(), cancel, &next.msg, &next.funds)
            .is_err());
        let result = app.execute_contract(pool.clone(), issuer.clone(), &next.msg, &next.funds);
        let state: State = app
            .wrap()
            .query_wasm_smart(&issuer, &Query::State {})
            .unwrap();
        assert_eq!(
            app.wrap().query_balance(&pool, "uosmo").unwrap(),
            coin(10, "uosmo")
        );
        for wallet in [&team, &pool] {
            assert_eq!(
                app.wrap().query_balance(wallet, &state.denom).unwrap(),
                coin(if reject_pool { 0 } else { 1000 }, &state.denom)
            );
        }
        if reject_pool {
            assert!(result.is_err());
            assert_eq!(state.phase, Phase::Pending);
            continue;
        }
        result.unwrap();
        assert_eq!(state.phase, Phase::Issued);
        assert!(app
            .wrap()
            .query_wasm_smart::<Option<Intent>>(&issuer, &Query::Next {})
            .unwrap()
            .is_none());
        assert!(app
            .execute_contract(pool.clone(), issuer, &next.msg, &next.funds)
            .is_err());
        let id = app.store_code(Box::new(ContractWrapper::new(
            escrow::execute,
            escrow::instantiate,
            escrow::query,
        )));
        let plan = escrow::Plan {
            provider: other.to_string(),
            treasury: team.to_string(),
            price: coin(100, &state.denom),
            fee_bps: 500,
            hold_seconds: 60,
            access_seconds: 3600,
        };
        let access = app
            .instantiate_contract(id, other.clone(), &plan, &[], "access", None)
            .unwrap();
        app.execute_contract(
            pool.clone(),
            access.clone(),
            &escrow::Action::Fund {
                order: 1,
                peer: "ab".repeat(32),
            },
            &[plan.price],
        )
        .unwrap();
        app.execute_contract(
            pool.clone(),
            access,
            &escrow::Action::Activate { order: 1 },
            &[],
        )
        .unwrap();
        for (wallet, amount) in [(&team, 1005), (&pool, 900), (&other, 95)] {
            assert_eq!(
                app.wrap().query_balance(wallet, &state.denom).unwrap(),
                coin(amount, &state.denom)
            );
        }
        app.update_block(|b| b.height = terms.expires_height);
        assert!(app
            .execute_contract(pool, expired.clone(), &next.msg, &next.funds)
            .is_err());
        assert_eq!(
            app.wrap()
                .query_wasm_smart::<State>(expired, &Query::State {})
                .unwrap()
                .phase,
            Phase::Expired
        );
    }
}
